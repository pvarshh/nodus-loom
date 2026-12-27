# benches/compare: the side-by-side baseline harnesses

`CARGO_TARGET_DIR` is a local convention of the bench sessions, not a
requirement: a fresh clone needs no env vars. The Go and OpenSSL legs of
`run-all.sh` need only the Go toolchain and homebrew `openssl@4` (see the
script header).

Same-machine comparators for `docs/benchmark-comparison.md`: t3s's implemented
data path vs the deployed TLS 1.3 stack with the PQ-hybrid group
(X25519MLKEM768, what ~73% of top sites negotiate). Raw numbers and proofs:
[`RESULTS.md`](RESULTS.md). Everything here is local and free: no installs, no
network beyond the toolchains already present (Go 1.26.5 stdlib `crypto/tls`,
homebrew OpenSSL 4.1.1, the repo's own crates via the shared
`CARGO_TARGET_DIR`).

| File | measures |
|---|---|
| `tls_bench.go` (+`go.mod`) | Go TLS 1.3: full handshake / PSK resumption (min/p50/p95 over N), bulk echo throughput per cipher suite, counted wire framing per record, ClientHello sizes (debug mode). Group pinned via `CurvePreferences`; success under the pin is the negotiation proof. |
| `openssl_bench.c` + `run-openssl-bench.sh` | OpenSSL 4.1.1 TLS 1.3 against an in-process forked server: full / resumption / **0-RTT with early data accepted** (the row Go's stream TLS cannot do) + bulk echo cross-check. Client and server roles in one binary, `clock_gettime` ns timings, min/p50/p95. |
| `t3s_e2e.rs` (bench `compare_e2e`) | the t3s REAL record path over TCP loopback (ring establish → positional carve → Session OTP seal + WC-MAC sign/verify + link framing): bulk echo rate (3 passes in run-all.sh) and counted wire framing per frame. The CarveLayout is sized to the pumped payload (the tape deployment shape, 04 §5) so the bench measures the record path, not pad refill. |
| `mls_fanout.rs` (bench `mls_fanout`) | OpenMLS 0.10 group fan-out comparator: per-member key packages, group create, add-members commit+merge at 100/1000, in the classical suite 0x0001 AND the PQ suite 0x0010 (MLKEM768X25519, the same hybrid family the TLS baseline negotiates). libcrux crypto provider. |
| `run-all.sh` | the whole matrix in one df-gated run (~15 min), the command the doc's numbers came from. |

Conventions carried from the repo: scratch logs live OUTSIDE the tree
(`compare-logs/`), shared `CARGO_TARGET_DIR`, and the 1 GiB
dispersal bench stays disk-gated (2.5 GiB of temp shares; run only with
> 6 GiB free; the numbers first recorded in `docs/benchmarks.md` stand).
