// TLS 1.3 baseline harness, the deployed-reality comparator for the t3s
// benchmark-comparison matrix (benches/compare/RESULTS.md).
//
// stdlib-only (no third-party deps) so the numbers depend on exactly one
// pinned thing: the installed Go toolchain. X25519MLKEM768 (the hybrid PQ
// group 73% of top sites negotiate, per the 2026 TLS telemetry dashboards)
// is Go crypto/tls's DEFAULT preferred key-exchange group since Go 1.24, so
// an unrestricted handshake here reproduces the deployed reality on this
// Mac. The `group` flag restricts both sides to one CurveID, a successful
// handshake under the restriction is the proof the group was negotiated
// (crypto/tls does not expose the negotiated group on ConnectionState).
//
// Modes:
//   handshake  N fresh full handshakes over loopback TCP, split into the
//              TCP-dial cost and the TLS-handshake cost (min/p50/p95).
//   resume     N resumed handshakes via the client session cache (TLS 1.3
//              PSK resumption, 1-RTT, no early data; Go stream TLS has no
//              0-RTT path, that row is measured by openssl_bench.c).
//   bulk       established connection, payload echoed through the TLS layer
//              (client→server→client) until -total MiB; prints payload
//              bytes/sec for the full echo (both directions on wire).
//   wire       raw bytes that leave the TCP socket for one known payload
//              (record framing overhead, measured, not computed).
//
// Run: go run tls_bench.go -mode handshake -group X25519MLKEM768 -n 1500
package main

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type stats struct {
	min, p50, p95, mean time.Duration
	n                   int
}

func summarize(ds []time.Duration) stats {
	if len(ds) == 0 {
		return stats{}
	}
	s := make([]time.Duration, len(ds))
	copy(s, ds)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	return stats{min: s[0], p50: s[len(s)/2], p95: s[(len(s)*95)/100], mean: sum / time.Duration(len(s)), n: len(s)}
}

func (s stats) String() string {
	return fmt.Sprintf("n=%d min=%s p50=%s p95=%s mean=%s", s.n, s.min, s.p50, s.p95, s.mean)
}

func selfSignedCert() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "t3s-bench"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func groupID(name string) tls.CurveID {
	switch strings.ToUpper(name) {
	case "X25519MLKEM768":
		return tls.X25519MLKEM768
	case "X25519":
		return tls.X25519
	case "", "DEFAULT":
		return 0
	}
	panic("unknown group: " + name)
}

// countingConn counts raw bytes crossing the TCP socket in both directions.
type countingConn struct {
	net.Conn
	n      *atomic.Int64
	window atomic.Bool
	writes atomic.Int64
}

func (c countingConn) Write(b []byte) (int, error) {
	if c.window.Load() {
		c.n.Add(int64(len(b)))
	}
	if os.Getenv("T3S_BENCH_DEBUG") != "" && c.writes.Add(1) <= 2 {
		// first two underlying writes per connection: ClientHello + flight-2
		fmt.Fprintf(os.Stderr, "handshakeW:%d\n", len(b))
	}
	return c.Conn.Write(b)
}

func (c countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.window.Load() && n > 0 {
		c.n.Add(int64(n))
		if os.Getenv("T3S_BENCH_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "R:%d hdr=% x\n", n, b[:min(8, n)])
		}
	}
	return n, err
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// deterministic LRU client session cache for the resume mode.
type sessionCache struct {
	mu  sync.Mutex
	m   map[string]*list.Element
	l   *list.List
	cap int
}

func newSessionCache(capacity int) *sessionCache {
	return &sessionCache{m: map[string]*list.Element{}, l: list.New(), cap: capacity}
}

func (c *sessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[key]; ok {
		c.l.MoveToFront(e)
		return e.Value.(*tls.ClientSessionState), true
	}
	return nil, false
}

func (c *sessionCache) Put(key string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[key]; ok {
		e.Value = cs
		return
	}
	c.m[key] = c.l.PushFront(cs)
	if c.l.Len() > c.cap {
		e := c.l.Back()
		if e != nil {
			c.l.Remove(e)
			delete(c.m, key)
		}
	}
}

var (
	addr     = flag.String("addr", "127.0.0.1:0", "server address (port 0 = ephemeral)")
	group    = flag.String("group", "DEFAULT", "X25519MLKEM768 | X25519 | DEFAULT")
	suite    = flag.String("suite", "DEFAULT", "aes128gcm | chacha20 | aes256gcm | DEFAULT")
	mode     = flag.String("mode", "handshake", "handshake | resume | bulk | wire")
	n        = flag.Int("n", 1000, "iterations (handshake/resume)")
	size     = flag.Int("size", 1500, "payload bytes per write (bulk/wire)")
	totalMiB = flag.Int("total", 256, "total payload MiB (bulk)")
	window    = flag.Int("window", 1, "frames sent ahead in bulk (1 = strict ping-pong)")
	warmup   = flag.Int("warmup", 100, "warmup iterations before timing (handshake/resume)")
)

func suiteIDs() []uint16 {
	switch *suite {
	case "aes128gcm":
		return []uint16{tls.TLS_AES_128_GCM_SHA256}
	case "chacha20":
		return []uint16{tls.TLS_CHACHA20_POLY1305_SHA256}
	case "aes256gcm":
		return []uint16{tls.TLS_AES_256_GCM_SHA384}
	default:
		return nil // Go's default preference (AES-128-GCM first)
	}
}

func clientConfig(cert tls.Certificate) *tls.Config {
	_ = cert
	conf := &tls.Config{
		InsecureSkipVerify: true, // localhost bench peer; no real CA chain
		ServerName:         "t3s-bench",
		CipherSuites:       suiteIDs(),
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	}
	if id := groupID(*group); id != 0 {
		conf.CurvePreferences = []tls.CurveID{id}
	}
	return conf
}

func serverConfig(cert tls.Certificate) *tls.Config {
	conf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: suiteIDs(),
	}
	if id := groupID(*group); id != 0 {
		conf.CurvePreferences = []tls.CurveID{id}
	}
	return conf
}

func main() {
	flag.Parse()
	cert := selfSignedCert()
	switch *mode {
	case "handshake":
		runHandshake(cert, false)
	case "resume":
		runHandshake(cert, true)
	case "bulk":
		runBulk(cert)
	case "wire":
		runWire(cert)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

func runHandshake(cert tls.Certificate, resume bool) {
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	serverErr := make(chan error, 1)
	go func() {
		sconf := serverConfig(cert)
		sconf.ClientSessionCache = tls.NewLRUClientSessionCache(4096)
		for {
			conn, err := ln.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			s := tls.Server(conn, sconf)
			if err := s.Handshake(); err != nil {
				serverErr <- err
				return
			}
			if resume {
				// wake: forces the client to process the NewSessionTicket
				// so the NEXT connection can resume against it.
				s.Write([]byte{0})
			}
			io.Copy(io.Discard, s) // drain until client closes
			s.Close()
		}
	}()

	var cache *sessionCache
	if resume {
		cache = newSessionCache(4096)
	}
	dials := make([]time.Duration, 0, *n)
	hs := make([]time.Duration, 0, *n)
	total := make([]time.Duration, 0, *n)
	resumedOK := 0
	niter := *warmup + *n
	for i := 0; i < niter; i++ {
		conf := clientConfig(cert)
		if resume {
			conf.ClientSessionCache = cache
		}
		t0 := time.Now()
		tcp, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			panic(err)
		}
		t1 := time.Now()
		c := tls.Client(tcp, conf)
		if err := c.Handshake(); err != nil {
			panic(err)
		}
		t2 := time.Now()
		cs := c.ConnectionState()
		if cs.Version != tls.VersionTLS13 {
			panic("not TLS 1.3")
		}
		if resume && cs.DidResume {
			resumedOK++
		}
		if resume {
			one := make([]byte, 1)
			if _, err := io.ReadFull(c, one); err != nil {
				panic(err)
			}
		}
		c.Close()
		if i >= *warmup {
			dials = append(dials, t1.Sub(t0))
			hs = append(hs, t2.Sub(t1))
			total = append(total, t2.Sub(t0))
		}
	}
	label := "full-handshake"
	if resume {
		label = "resumed (PSK, 1-RTT, no early data)"
	}
	fmt.Printf("TLS1.3 %s group=%s suite=%s dial %s\n", label, *group, *suite, summarize(dials))
	fmt.Printf("TLS1.3 %s group=%s suite=%s handshake-only %s\n", label, *group, *suite, summarize(hs))
	fmt.Printf("TLS1.3 %s group=%s suite=%s dial+handshake %s\n", label, *group, *suite, summarize(total))
	if resume {
		fmt.Printf("resume-proof: %d/%d connections reported DidResume=true\n", resumedOK, *n)
	}
}

func echoServer(ln net.Listener, cert tls.Certificate) {
	sconf := serverConfig(cert)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			s := tls.Server(conn, sconf)
			if err := s.Handshake(); err != nil {
				return
			}
			buf := make([]byte, 256*1024)
			for {
				nr, rerr := s.Read(buf)
				if nr > 0 {
					if _, werr := s.Write(buf[:nr]); werr != nil {
						break
					}
				}
				if rerr != nil {
					break
				}
			}
			s.Close()
		}()
	}
}

func dialTLS(ln net.Listener, cert tls.Certificate, counting bool) (*tls.Conn, *countingConn) {
	tcp, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	var raw *countingConn
	var underlying net.Conn = tcp
	if counting {
		raw = &countingConn{Conn: tcp, n: &atomic.Int64{}}
		underlying = raw
	}
	c := tls.Client(underlying, clientConfig(cert))
	if err := c.Handshake(); err != nil {
		panic(err)
	}
	return c, raw
}

func runBulk(cert tls.Certificate) {
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	go echoServer(ln, cert)

	c, _ := dialTLS(ln, cert, false)
	cs := c.ConnectionState()
	suiteName := "default-pref"
	if cs.CipherSuite != 0 {
		suiteName = fmt.Sprintf("%#x", cs.CipherSuite)
	}
	fmt.Printf("TLS1.3 bulk group=%s suite=%s version=%#x\n", *group, suiteName, cs.Version)

	buf := make([]byte, *size)
	back := make([]byte, *size)
	for i := range buf {
		buf[i] = byte(i)
	}
	iterations := *totalMiB * 1024 * 1024 / *size
	warmIters := 512
	if warmIters*(*size) > 4*1024*1024 {
		warmIters = 4 * 1024 * 1024 / *size
	}
	echo := func(iters int) time.Duration {
		t0 := time.Now()
		for i := 0; i < iters; i++ {
			if _, err := c.Write(buf); err != nil {
				panic(err)
			}
			if _, err := io.ReadFull(c, back); err != nil {
				panic(err)
			}
			if string(back) != string(buf) {
				panic("echo mismatch")
			}
		}
		return time.Since(t0)
	}
	var d time.Duration
	echo(warmIters) // warm caches, ticket rotation, allocator
	if *window <= 1 {
		d = echo(iterations)
	} else {
		// Windowed pump (methodology parity with the t3s harness): fill the
		// window, slide one-for-one, then drain. Reads the record path's
		// pipelined throughput rather than the strict ping-pong RTT.
		t0 := time.Now()
		for i := 0; i < *window && i < iterations; i++ {
			if _, err := c.Write(buf); err != nil {
				panic(err)
			}
		}
		for i := *window; i < iterations; i++ {
			if _, err := io.ReadFull(c, back); err != nil {
				panic(err)
			}
			if string(back) != string(buf) {
				panic("echo mismatch")
			}
			if _, err := c.Write(buf); err != nil {
				panic(err)
			}
		}
		for i := 0; i < *window && i < iterations; i++ {
			if _, err := io.ReadFull(c, back); err != nil {
				panic(err)
			}
			if string(back) != string(buf) {
				panic("echo mismatch")
			}
		}
		d = time.Since(t0)
	}
	payload := int64(iterations) * int64(*size)
	rate := float64(payload) / (float64(d) / 1e9) // payload bytes/sec, echoed once
	fmt.Printf("TLS1.3 bulk size=%dB iters=%d elapsed=%s payload-echo-rate=%.3g B/s (%.3g MiB/s per direction-equivalent payload, 2×%d MiB on wire)\n",
		*size, iterations, d, rate, rate/1024/1024, *totalMiB)
	c.Close()
}

func echoFullServer(ln net.Listener, cert tls.Certificate, size int) {
	sconf := serverConfig(cert)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			s := tls.Server(conn, sconf)
			if err := s.Handshake(); err != nil {
				return
			}
			buf := make([]byte, size)
			back := make([]byte, size)
			for {
				if _, err := io.ReadFull(s, buf); err != nil {
					break
				}
				copy(back, buf)
				if _, err := s.Write(back); err != nil {
					break
				}
			}
			s.Close()
		}()
	}
}

// runWire counts exactly what crosses the TCP socket for ONE known payload
// in ONE direction (client→server, echo deferred until the full payload is
// read so nothing interleaves with the counted write), the measured
// record-framing overhead. TLS 1.3 math check: 5-byte legacy header +
// 1-byte inner content type + 16-byte AEAD tag = 22 B per record.
func runWire(cert tls.Certificate) {
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	go echoFullServer(ln, cert, *size)

	c, raw := dialTLS(ln, cert, true)
	if raw == nil {
		panic("counting conn missing")
	}
	raw.window.Store(false) // warm round below must not count
	buf := make([]byte, *size)
	for i := range buf {
		buf[i] = byte(i)
	}
	tmp := make([]byte, *size)
	round := func() {
		if _, err := c.Write(buf); err != nil {
			panic(err)
		}
		got := 0
		for got < *size {
			nr, err := c.Read(tmp[got:])
			if err != nil {
				panic(err)
			}
			got += nr
		}
	}
	round() // warm: record writer converges after the first round trip
	raw.window.Store(true)
	before := raw.n.Load()
	if os.Getenv("T3S_BENCH_DEBUG") != "" {
		fmt.Fprintln(os.Stderr, "MARK-BEFORE-WRITE")
	}
	round()
	if os.Getenv("T3S_BENCH_DEBUG") != "" {
		fmt.Fprintln(os.Stderr, "MARK-AFTER-WRITE")
	}
	after := raw.n.Load()
	raw.window.Store(false)
	c.Close()
	fmt.Printf("TLS1.3 wire: payload=%dB counted-window(both directions)=%d framing-overhead-vs-2xpayload=%+d (TLS1.3 math: 22 B/record/direction)\n",
		*size, after-before, (after-before)-2*int64(*size))
}
