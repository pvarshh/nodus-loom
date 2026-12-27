/*
 * openssl_bench.c, OpenSSL 4.1.1 TLS 1.3 baseline harness (client+server
 * in one process, forked server role, TCP loopback) for the t3s comparison
 * matrix rows that Go's crypto/tls cannot measure:
 *
 *   -mode early   TLS 1.3 0-RTT: resumption + SSL_write_early_data
 *   -mode resume  TLS 1.3 PSK resumption via in-memory SSL_SESSION (1-RTT)
 *   -mode full    full handshake (cross-check against the Go harness)
 *   -mode bulk    established-connection echo throughput (cross-check)
 *
 * Both ends use the same OpenSSL build; the negotiated group is pinned with
 * SSL_CTX_set1_groups_list (X25519MLKEM768 = the deployed PQ hybrid group),
 * and a successful handshake under the pin is the proof of negotiation.
 * Timings: clock_gettime(CLOCK_MONOTONIC) around SSL_connect only (TCP
 * connect is timed separately), reported as min/p50/p95 over -n runs after
 * -warmup un-timed runs. bulk echoes -total MiB of -size payloads and
 * reports payload bytes/s.
 *
 * Build (see run-openssl-bench.sh):
 *   cc -O2 -Wno-deprecated-declarations -I$(brew --prefix openssl@4)/include \
 *      openssl_bench.c -L$(brew --prefix openssl@4)/lib -lssl -lcrypto -o openssl_bench
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

static double now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void die(const char *msg) {
	fprintf(stderr, "FATAL: %s\n", msg);
	ERR_print_errors_fp(stderr);
	exit(1);
}

static int cmp_ns(const void *a, const void *b) {
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

static void report(const char *label, double *ns, int n) {
	double *s = malloc(sizeof(double) * n);
	memcpy(s, ns, sizeof(double) * n);
	qsort(s, n, sizeof(double), cmp_ns);
	double sum = 0;
	for (int i = 0; i < n; i++) sum += s[i];
	printf("%s n=%d min=%.0fns p50=%.0fns p95=%.0fns mean=%.0fns\n",
	       label, n, s[0], s[n / 2], s[(n * 95) / 100], sum / n);
	free(s);
}

static SSL_CTX *server_ctx(const char *cert, const char *key, const char *group, const char *suite, int early) {
	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
	if (!ctx) die("server ctx");
	if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) die("cert");
	if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) die("key");
	if (SSL_CTX_set1_groups_list(ctx, group) != 1) die("groups");
	if (SSL_CTX_set_ciphersuites(ctx, suite) != 1) die("suites");
	if (early) {
		if (SSL_CTX_set_max_early_data(ctx, 16384) != 1) die("max early");
		/* the receive limit defaults to 0: without this the server
		 * rejects every early-data record */
		if (SSL_CTX_set_recv_max_early_data(ctx, 16384) != 1) die("recv max early");
		/* in-memory ticket anti-replay filter rejects a ticket's first
		 * re-observation; with one fresh ticket per connection the
		 * filter still trips in this tight loop, disable it (documented
		 * in RESULTS.md; real deployments accept the first use) */
		SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
	}
	return ctx;
}

static SSL_CTX *client_ctx(const char *group, const char *suite) {
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx) die("client ctx");
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	if (SSL_CTX_set1_groups_list(ctx, group) != 1) die("groups");
	if (SSL_CTX_set_ciphersuites(ctx, suite) != 1) die("suites");
	/* required for the client to be WILLING to write early data; without
	 * it SSL_connect runs the handshake to completion and the early-data
	 * call errors ("called a function you should not call") */
	if (SSL_CTX_set_max_early_data(ctx, 16384) != 1) die("client max early");
	return ctx;
}

/* server role: accept loop; early-data aware; echoes in bulk mode */
static void server_loop(int port, SSL_CTX *ctx, int mode) {
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: starting bind\n");
	struct sockaddr_in a = {0};
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	a.sin_port = htons(port);
	if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 16) != 0) die("bind/listen");
	/* tell the parent the real port */
	struct sockaddr_in got;
	socklen_t gl = sizeof(got);
	getsockname(lfd, (struct sockaddr *)&got, &gl);
	FILE *pf = fopen(getenv("PORT_FILE"), "w");
	fprintf(pf, "%d\n", ntohs(got.sin_port));
	fclose(pf);

	for (;;) {
		if (getppid() == 1) _exit(0); /* parent died: no zombie servers */
		int cfd = accept(lfd, NULL, NULL);
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: accepted cfd=%d\n", cfd);
		if (cfd < 0) continue;
		int one = 1;
		setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		SSL *ssl = SSL_new(ctx);
		SSL_set_fd(ssl, cfd);
		if (mode == 3) { /* early: read early data, then complete the accept */
			char early[16384];
			size_t nread = 0, total = 0;
			for (;;) {
				int r = SSL_read_early_data(ssl, early, sizeof(early), &nread);
				if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: early read r=%d nread=%zu\n", r, nread);
				if (r == SSL_READ_EARLY_DATA_ERROR) { ERR_print_errors_fp(stderr); SSL_free(ssl); close(cfd); goto next; }
				total += nread;
				if (r == SSL_READ_EARLY_DATA_FINISH) break;
			}
			if (SSL_accept(ssl) != 1) { ERR_print_errors_fp(stderr); SSL_free(ssl); close(cfd); goto next; }
			if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: early status=%d total=%zu (1=accepted)\n", SSL_get_early_data_status(ssl), total);
			(void)total;
		} else if (SSL_accept(ssl) != 1) {
			ERR_print_errors_fp(stderr);
			SSL_free(ssl);
			close(cfd);
			goto next;
		}
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: SSL_accept done\n");
		/* drain until EOF (bulk echoes; timing modes just close) */
		char buf[16384];
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: reading\n");
		for (;;) {
			int r = SSL_read(ssl, buf, sizeof(buf));
			if (r <= 0) break;
			if (mode == 4 && SSL_write(ssl, buf, r) != r) break;
		}
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "srv: read done, shutdown\n");
		SSL_shutdown(ssl);
		SSL_free(ssl);
		close(cfd);
	next:;
	}
}

int main(int argc, char **argv) {
	const char *cert = NULL, *key = NULL, *group = "X25519MLKEM768", *suite = "TLS_AES_128_GCM_SHA256", *portfile = "/tmp/obench.port";
	int mode = 1, n = 500, warmup = 50, size = 1500, total = 32; /* MiB */
	int window = 1;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-mode")) {
			const char *m = argv[++i];
			mode = !strcmp(m, "full") ? 1 : !strcmp(m, "resume") ? 2 : !strcmp(m, "early") ? 3 : !strcmp(m, "bulk") ? 4 : 0;
		}
		else if (!strcmp(argv[i], "-group")) group = argv[++i];
		else if (!strcmp(argv[i], "-suite")) suite = argv[++i];
		else if (!strcmp(argv[i], "-cert")) cert = argv[++i];
		else if (!strcmp(argv[i], "-key")) key = argv[++i];
		else if (!strcmp(argv[i], "-portfile")) portfile = argv[++i];
		else if (!strcmp(argv[i], "-n")) n = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-warmup")) warmup = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-size")) size = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-total")) total = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-window")) window = atoi(argv[++i]);
	}
	if (!cert || !key) die("need -cert and -key");
	setenv("PORT_FILE", portfile, 1);
	unlink(portfile); /* no stale port from a previous run */

	pid_t pid = fork();
	if (pid == 0) {
		SSL_CTX *sc = server_ctx(cert, key, group, suite, mode == 3);
		server_loop(0, sc, mode); /* port 0: ephemeral, reported via portfile */
		_exit(0);
	}
	/* wait for the server's port */
	int port = -1;
	for (int i = 0; i < 100 && port < 0; i++) {
		FILE *pf = fopen(portfile, "r");
		if (pf) { if (fscanf(pf, "%d", &port) != 1) port = -1; fclose(pf); }
		if (port < 0) usleep(10000);
	}
	if (port < 0) die("server did not report port");

	SSL_CTX *cc = client_ctx(group, suite);
	SSL_SESSION *sess = NULL;
	double *connect_ns = calloc(n, sizeof(double));
	double *dial_ns = calloc(n, sizeof(double));
	int reuses = 0, early_ok = 0;
	char *payload = malloc(size);
	memset(payload, 'x', size);

	int iters = warmup + n;
	for (int i = 0; i < iters; i++) {
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "iter %d: connect\n", i);
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in a = {0};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		a.sin_port = htons(port);
		int one = 1;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		/* short receive timeout: used only to drain the server's
		 * post-handshake flight (NewSessionTickets) so sessions are
		 * complete for resume/early modes and close() is clean */
		struct timeval tv = {0, 20000};
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		double t0 = now_ns();
		if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) die("connect");
		double t1 = now_ns();
		SSL *ssl = SSL_new(cc);
		SSL_set_fd(ssl, fd);
		SSL_set_tlsext_host_name(ssl, "t3s-bench");
		if ((mode == 2 || mode == 3) && sess) SSL_set_session(ssl, sess);
		if (getenv("OBENCH_TRACE") && mode == 3 && sess)
			fprintf(stderr, "iter %d: sess max_early=%u\n", i, SSL_SESSION_get_max_early_data(sess));
		if (getenv("OBENCH_TRACE")) fprintf(stderr, "iter %d: SSL_connect\n", i);
		if (mode == 3 && sess) {
			/* 0-RTT path: per SSL_write_early_data(3) this must be
			 * the FIRST IO call on the connection, it starts the
			 * handshake itself; SSL_connect afterwards completes. */
			size_t sent = 0;
			while (sent < (size_t)size) {
				size_t wrote = 0;
				int r = SSL_write_early_data(ssl, payload + sent, size - sent, &wrote);
				if (r == 0) {
					int err = SSL_get_error(ssl, 0);
					if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
						die("early write");
				}
				sent += wrote;
				if (wrote == 0) break;
			}
			if (sent < (size_t)size) die("early write incomplete");
		}
		if (SSL_connect(ssl) != 1) {
			fprintf(stderr, "SSL_connect failed: ret=1? err=%d\n", SSL_get_error(ssl, -1));
			ERR_print_errors_fp(stderr);
			die("SSL_connect");
		}
		if (mode == 3 && sess && i >= warmup && SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED) early_ok++;
		double t2 = now_ns();
		/* drain the server's post-handshake flight (NSTs) without
		 * blocking past the timeout; sessions complete when read */
		for (;;) {
			char drain[256];
			int r = SSL_read(ssl, drain, sizeof(drain));
			if (r > 0) continue;
			break; /* WANT_READ (timeout), ZERO_RETURN, or EOF */
		}
		/* keep the LATEST session: each connection's server flight
		 * carries fresh tickets, so the next iteration resumes against
		 * a never-before-used ticket (OpenSSL's ticket anti-replay
		 * rejects a reused ticket for early data) */
		SSL_SESSION *old = sess;
		sess = SSL_get1_session(ssl);
		if (old) SSL_SESSION_free(old);
		if (SSL_session_reused(ssl)) reuses++;
		/* settle: quiet shutdown (no close_notify roundtrip, no RST
		 * drama); the server's read loop breaks on EOF either way */
		SSL_set_quiet_shutdown(ssl, 1);
		SSL_shutdown(ssl);
		SSL_free(ssl);
		close(fd);
		if (i >= warmup) {
			dial_ns[i - warmup] = t1 - t0;
			connect_ns[i - warmup] = t2 - t1;
		}
	}

	const char *labels[] = {NULL, "full-handshake", "resumed (PSK, 1-RTT, no early data)", "0-RTT resumption + early data", "bulk"};
	char label[256];
	snprintf(label, sizeof(label), "OPENSSL-TLS1.3 %s group=%s suite=%s handshake-only", labels[mode], group, suite);
	report(label, connect_ns, n);
	snprintf(label, sizeof(label), "OPENSSL-TLS1.3 %s group=%s suite=%s connect+handshake", labels[mode], group, suite);
	report(label, dial_ns, n);
	if (mode == 2) printf("resume-proof: %d/%d connections reused the session\n", reuses - warmup, n);
	if (mode == 3) printf("early-data-proof: %d/%d connections had early data ACCEPTED (of timed)\n", early_ok, n);

	if (mode == 4) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in a = {0};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		a.sin_port = htons(port);
		if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) die("connect bulk");
		SSL *ssl = SSL_new(cc);
		SSL_set_fd(ssl, fd);
		if (SSL_connect(ssl) != 1) die("SSL_connect bulk");
		long iters_bulk = (long)total * 1024 * 1024 / size;
		char *back = malloc(size);
		double t0 = now_ns();
		if (window <= 1) {
			for (long i = 0; i < iters_bulk; i++) {
				if (SSL_write(ssl, payload, size) != size) die("bulk write");
				int got = 0;
				while (got < size) {
					int r = SSL_read(ssl, back + got, size - got);
					if (r <= 0) die("bulk read");
					got += r;
				}
			}
		} else {
			/* Windowed pump (methodology parity with the t3s and Go
			   harnesses): fill the window, slide one-for-one, drain. */
			long fill = window < iters_bulk ? window : iters_bulk;
			for (long i = 0; i < fill; i++) {
				if (SSL_write(ssl, payload, size) != size) die("bulk write");
			}
			for (long i = fill; i < iters_bulk; i++) {
				int got = 0;
				while (got < size) {
					int r = SSL_read(ssl, back + got, size - got);
					if (r <= 0) die("bulk read");
					got += r;
				}
				if (SSL_write(ssl, payload, size) != size) die("bulk write");
			}
			for (long i = 0; i < fill; i++) {
				int got = 0;
				while (got < size) {
					int r = SSL_read(ssl, back + got, size - got);
					if (r <= 0) die("bulk read");
					got += r;
				}
			}
		}
		double el = now_ns() - t0;
		printf("OPENSSL-TLS1.3 bulk size=%dB iters=%ld elapsed=%.3fms payload-echo-rate=%.3g B/s (%.3g MiB/s per direction-equivalent)\n",
		       size, iters_bulk, el / 1e6, (double)iters_bulk * size / (el / 1e9), (double)iters_bulk * size / (el / 1e9) / 1048576.0);
		SSL_shutdown(ssl);
		SSL_free(ssl);
		close(fd);
	}
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	return 0;
}
