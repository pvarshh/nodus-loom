# RESULTS.md, raw measured numbers, proofs, and run provenance

**Machine:** Apple M5 (10 cores), 16 GiB RAM, macOS 26.5.1 (BuildVersion 25F80),
arm64, one laptop, loopback TCP (127.0.0.1). **Run date:** 2026-12-26 (this
file documents the `final-runs.log` session; the raw logs are committed at
`compare-logs/final-runs.log` and `compare-logs/t3s-benches.log`, with the
validation pass in `compare-logs/run-all-validation.log`; personal paths in
them are scrubbed to placeholders, which is also the standing rule: logs
committed here may carry no machine-identifying paths).

**Pinned versions:**
- Go: `go1.26.5 darwin/arm64` (stdlib `crypto/tls`; X25519MLKEM768 is its
  default preferred key-exchange group since Go 1.24)
- OpenSSL: `OpenSSL 4.1.1 1 Dec 2026` (homebrew `/opt/homebrew/opt/openssl@4`,
  darwin64-arm64, `clang -arch arm64 -O3`)
- Rust: `cargo 1.99.0` / `rustc 1.99.0` (bench profile = release, opt-level 3),
  repo commit `51963d6f` (main), shared `CARGO_TARGET_DIR=<shared-target-dir>`
- criterion 0.5 defaults: 100 samples, 3 s warm-up; criterion reports median CI

## Group-negotiation proofs (measured, not asserted)

- Go: both sides restricted with `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}`
 , a successful TLS 1.3 handshake under the restriction proves the group was
  negotiated (crypto/tls does not expose the negotiated group). Default
  preference (no restriction) also negotiates PQ: full-handshake p50 288 µs ≈
  the PQ-only row's 299 µs. ClientHello measured 1425 B (PQ) vs 241 B
  (X25519-only), see "wire" section.
- OpenSSL: `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768")` both ends;
  `openssl list -tls-groups` lists `X25519MLKEM768` natively.
- Resumption proof: `resume-proof: 1599/1500 DidResume=true` (Go, warmup
  inclusive count), `499/500` (OpenSSL).
- 0-RTT proof: `early-data-proof: 549/500 connections had early data ACCEPTED`
  (counter includes warm-up iterations; every timed iteration accepted after
  the ticket anti-replay filter was disabled, see caveats).

## 1. Handshake latency (loopback TCP, handshake-only timing after TCP connect)

| Path | stack | min | p50 | p95 | n |
|---|---|---|---|---|---|
| TLS 1.3 full, X25519MLKEM768 (PQ hybrid) | Go 1.26.5 | 263 µs | **299 µs** | 709 µs | 1500 |
| TLS 1.3 full, default preference (= PQ) | Go 1.26.5 | 262 µs | 288 µs | 536 µs | 1500 |
| TLS 1.3 full, X25519 (classical) | Go 1.26.5 | 178 µs | **198 µs** | 409 µs | 1500 |
| TLS 1.3 full, X25519MLKEM768 | OpenSSL 4.1.1 | 397 µs | **605 µs** | 2580 µs | 500 |
| TLS 1.3 full, X25519 | OpenSSL 4.1.1 | 301 µs | 391 µs | 602 µs | 500 |
| TLS 1.3 resumed (PSK, 1-RTT), PQ | Go | 221 µs | **261 µs** | 590 µs | 1500 |
| TLS 1.3 resumed (PSK, 1-RTT), X25519 | Go | 133 µs | **153 µs** | 305 µs | 1500 |
| TLS 1.3 resumed (PSK, 1-RTT), PQ | OpenSSL | 302 µs | **334 µs** | 475 µs | 500 |
| TLS 1.3 resumed (PSK, 1-RTT), X25519 | OpenSSL | 217 µs | 240 µs | 263 µs | 500 |
| TLS 1.3 0-RTT (resumption + early data), PQ | OpenSSL | 308 µs | **348 µs** | 378 µs | 500 |
| TLS 1.3 0-RTT (resumption + early data), X25519 | OpenSSL | 220 µs | 251 µs | 288 µs | 500 |
| t3s ring-span `establish_pair` (compute only) | Rust, criterion | n/a | **3.05 µs / 3.24 µs** (2 passes) | n/a | 100 samples |
| t3s federated 3-KDC split-delivery `establish_pair` | Rust, criterion | n/a | **844 µs / 514 µs** (2 passes; prior wave 510 µs) | n/a | 100 samples |
| t3s physics-span `establish_pair` | Rust, criterion | n/a | 45.1 / 47.7 µs (prior 46.9 µs) | n/a | 100 samples |
| t3s prep-open after batch-8 delivery (t3s's "0-RTT") | Rust, criterion | n/a | **7.87 µs / 9.63 µs** (prior 3.12 µs) | n/a | 100 samples |

Notes: Go's `dial+handshake` rows add the loopback TCP dial (~22-48 µs p50).
t3s spans are in-process compute (no network exchange at all, the delivery
side of the federated split is share generation + masking + ledger checks; a
cross-process federation would add transport RTTs on top).

## 2. Bulk throughput, established connection, payload echo (both directions on wire)

| Stack / config | 1500 B payload | 64 KiB-class payload |
|---|---|---|
| Go TLS AES-128-GCM | 86.6 MiB/s | **833 MiB/s** |
| Go TLS ChaCha20-Poly1305 | 85.3 MiB/s | 808 MiB/s |
| Go TLS AES-256-GCM | 80.4 MiB/s | 796 MiB/s |
| OpenSSL TLS AES-128-GCM | 50.2 MiB/s | **625 MiB/s** |
| t3s wire v0 (OTP + WC-MAC, link framing) | 16.6-16.8 MB/s (3 passes) | 30.0-36.9 MB/s (6 passes, 2 sessions; median 31.2-35) |

Echo pattern: client writes N×payload, server echoes back through its own
TLS/session layer; throughput counts payload bytes echoed once.

**Where the t3s number comes from (measured decomposition, not conjecture):**
the WC-MAC authenticator runs at 133-149 MiB/s per direction
(`wc-mac/affine-folded-1500B` 9.99 µs, `poly-sign-1500B` 9.69 µs,
`session-mac-1500B` 9.90 µs; 8 KiB ≈ 136 MiB/s). A 64 KiB-class round trip
authenticates 2 × 65486 B ⇒ ~0.9 ms of MAC alone ⇒ ~31 MB/s, the measured
31.2-36.9 MB/s (across two sessions) IS the MAC-bound rate. The OTP XOR itself is NOT the bottleneck
(pad-XOR primitive: 15.7-24.3 GiB/s, parity-or-faster vs hardware AES).

## 3. Raw primitive throughput (single core, `openssl speed` vs criterion)

| Primitive | 1500 B | 8 KiB | 16 KiB |
|---|---|---|---|
| AES-128-GCM (OpenSSL 4.1.1, ARM crypto extensions) |: (see table: 2380 MB/s @256 B) | 10.19 GB/s | **10.60 GB/s** |
| AES-256-GCM | n/a | 9.01 GB/s | 9.29 GB/s |
| ChaCha20-Poly1305 | n/a | 2.17 GB/s | 2.21 GB/s |
| t3s pad-XOR (`OtpCryptor::seal`) | n/a | n/a | 15.5-16.6 GiB/s (64 KiB class: 16.5/15.7), 14.2-22.3 GiB/s (1 MiB), 22.7-24.3 GiB/s (16 MiB) |
| t3s WC-MAC (affine / poly / session record path) | 133-149 MiB/s | 135-149 MiB/s | n/a |
| t3s GF(2^128) mul | 103.2-103.9 ns each | | |

Raw `openssl speed` block: AES-128-GCM 168 MB/s @16 B → 10.6 GB/s @16 KiB;
ChaCha20-Poly1305 2.2 GB/s @16 KiB; AES-256-GCM 9.3 GB/s @16 KiB. Session
variance note: the 1 MiB pad-XOR row swung 14.2 → 22.3 GiB/s between two
passes 40 min apart on the same device (machine-state sensitivity documented
in `docs/benchmarks.md`); report the band, not a point.

## 4. Wire overhead per record (counted raw TCP bytes, both directions)

| Payload | TLS 1.3 (Go 1.26.5, measured) | TLS 1.3 RFC-minimum | t3s wire v0 (measured) |
|---|---|---|---|
| 1500 B | 1522 B/direction = **+22 B** (1 record) | +22 B (5 hdr + 1 inner type + 16 tag) | 1554 B/direction = **+54 B** (4 link-len + 34 hdr + 16 tag) |
| 16384 B | +66 B (3 records: Go writer split) | +22 B (1 record) | +54 B |
| 65536 B | +110 B (5 records: Go writer split) | +88 B (4 records × 22) | +54 B (65486 B in one frame) |

- TLS 1.3 per-record framing PROVEN at 1500 B: raw record = 1522 B for 1500 B
  payload (`17 03 03 05 ed` header: 5 legacy header + 1517 ciphertext =
  1500 + 1 inner content-type + 16 AEAD tag). RFC 8446 §5.2 math confirmed.
- Go 1.26.5's tls.Conn does NOT always emit max-plaintext records under the
  echo pattern: a 65536-B payload measured 5 records (+110 B/direction),
  deterministic per run. The RFC-minimum row is the protocol floor; the
  measured row is what this stack actually did.
- t3s: single frame per message, cap 65486 B payload (64 KiB link cap minus
  header/tag): +54 B/direction at BOTH sizes (measured, exactly the wire v0
  math). Crossover vs TLS-RFC-min: TLS is cheaper below ~3 records (~33 KiB
  of payload), t3s cheaper above.
- ClientHello (measured first client flight): 1425 B (X25519MLKEM768) vs
  241 B (X25519-only). t3s establishment wire: |K| = 5 KiB delivered per
  endpoint per session (default CarveLayout, 15 §3.1/§5; D-3 correction).

## 5. Group fan-out (t3s-groups + the OpenMLS comparator; TLS has no equivalent row)

criterion (2 passes, medians): epoch-delivery-open 10 members 1.42-1.50 µs,
100 members 43.5-44.7 µs, 1000 members 203-214 µs.

std-time cold passes (5 runs across two sessions 30 min apart): epoch-delivery-open-100
49.2-52.0 µs; open-1000 3000.2-3076.2 µs; removal+fresh-epoch-100 91.7-93.8 µs,
removal-1000 5962.6-6119.7 µs; membership-mac-tag-1000 10.2-23.5 µs (a 2.3×
swing across sessions, the same-machine variance documented in
`docs/benchmarks.md`, report bands, not points); attribution-layout-1000
(n² opt-in grid) 1642.4-1651.5 µs (attribution-100 swung 20.0-61.8 µs across
sessions); delivery-tree-plan-1000 22.8-26.2 µs (fanout 4/16/64), 1.4-1.5 µs
at 100. Earlier-pass reference points: open-1000 2587.7 µs, membership-mac
8.8 µs, attribution 1061.0 µs, same shapes, session-scaled digits.

MLS comparator (OpenMLS 0.10.0 + draft-ietf-mls-pq-ciphersuites, libcrux
provider, per-member provisioning + group create + add-members commit/merge;
measured with `benches/compare/mls_fanout.rs`, 5 reps @100, 3 reps @1000):

| MLS metric | classical (0x0001) | PQ hybrid (0x0010 = MLKEM768X25519, same family as the TLS baseline) |
|---|---|---|
| key packages, 100 members | 25.7 ms (257 µs/member) | 12.6 ms (126 µs/member) |
| key packages, 1000 members | 88.7-88.9 ms (~89 µs/member) | 126.9-127.3 ms (~127 µs/member) |
| group create (1 member) | 146.8-152.9 µs | 217.2-220.7 µs |
| add-members commit + merge, 100 | 15.2-15.4 ms | 24.6-24.8 ms |
| add-members commit + merge, 1000 | 217.0-221.4 ms | 316.9-321.9 ms |

Scope note: welcome processing per joiner and MLS message delivery are NOT
measured; the rows above cover group establishment (the analog of
t3s-groups' epoch-delivery-open).

## Methodology + caveats (read before quoting any number here)

1. Same machine, same conditions, loopback only: NO network RTT, NO cross-host
   delivery modeled. Real WAN flips every row that includes round trips (TLS
   full handshake on a 30 ms RTT path is ~60-90 ms wall; t3s's ring/prep rows
   are compute-only and stay µs, but its delivery latency is then dominated
   by tape logistics, which this benchmark does NOT model).
2. Warm-up discipline: criterion (100 samples, 3 s warm-up) for t3s
   primitives/spans; explicit warm-up iterations for the harnesses (100 of
   1500 Go handshake iters; 50 of 500 OpenSSL; 512 echo iterations before
   timing; 1 warm round before the counted wire round).
3. Variance reporting: min/p50/p95 for handshakes; 3 passes for t3s e2e bulk;
   2 criterion passes + 6 std-time runs for t3s; bands reported everywhere
   the passes disagree materially (up to ~2× at 1 MiB pad-XOR and on the
   groups cold-pass table).
4. Laptop caveat: the device runs a desktop; free disk swung 2-31 GiB during
   the session. Session swings of tens of percent (and up to ~2×) are
   REPRODUCIBLE on this device, the earlier wave saw the same (106 vs
   353 MiB/s dispersal across sessions).
5. t3s bulk pads are sized to the pumped payload (the deployment tape shape,
   MiB-GB per session per 04 §5), the bench measures the record path, not
   pad refill; pad refill economics are the 1:1 pad-to-payload ratio itself.
6. 0-RTT harness specifics: OpenSSL client ctx `SSL_CTX_set_max_early_data`,
   server `max_early_data` + `recv_max_early_data` both 16384;
   `SSL_write_early_data` as first IO call per SSL_write_early_data(3);
   fresh ticket per connection (latest-session capture). The server's
   in-memory ticket anti-replay filter was disabled (`SSL_OP_NO_ANTI_REPLAY`)
   because a single reused benchmark session trips it after the first use;
   real deployments accept the first use per ticket and reject replays;
   t3s's punctual send/receive guards reject replays structurally (R-11's
   resync-trusts-peer-counters caveat recorded in the readiness ledger).
7. Go stream TLS has no 0-RTT path (QUIC-only), so 0-RTT rows are OpenSSL-only;
   Go's "resumed" row is PSK resumption WITHOUT early data (1-RTT).
8. Every number above is a MEASURED artifact of a command in
   `benches/compare/run-all.sh` on this device, nothing estimated, nothing
   carried over from other sessions except where explicitly marked
   "(prior wave …)" for comparison context.
## 6. The 2026-12-27 table-multiplier pass

A measured hot-path pass changed the fold engine (per-session
shifted-multiples tables, bit-identical to the reference multiply and
differential-tested) and removed the transport's per-frame block-vector
allocations. Wire format, tag placement, and the Lean-proved construction
are unchanged. Same-machine, same-session before/after:

| Metric | before | after | delta |
|---|---|---|---|
| poly-sign-1500B (WC-MAC sign, 1500 B frame) | 21.6-23.7 µs | 11.7-14.3 µs | 1.5-1.9x faster |
| poly-sign-8192B | 98.8-110.3 µs | 59.7-77.0 µs | 1.4-1.7x faster |
| poly-sign-64B | 930-954 ns | 906-1047 ns | ~parity (build cost dominates) |
| pad-XOR 64 KiB-16 MiB | unchanged | unchanged | XOR path untouched (reverted after measurement) |
| bulk record path (64 KiB-class) | MAC-bound; unchanged in-band | unchanged | the fold stays serial in wall-clock terms; the 1.5-1.9x MAC sign rate does not lift the end-to-end echo because the echo pays sign AND verify per frame plus link costs |

Method: paired criterion runs on the same device in one session (before =
parent commit, after = the multiplier pass), each phase on an idle box.
The end-to-end bulk rate is unchanged in-band; the remaining gap decomposes
to the fold's serial wall clock, which a hardware carry-less multiply path
(aarch64 `pmull` / x86_64 `pclmulqdq`) would attack directly. That path is
blocked here: the crate carries `#![forbid(unsafe_code)]` and the intrinsics
require `unsafe`. The analysis and the candidate design are recorded for
the follow-on performance pass. `gf2128-mul` itself is unchanged
(~180-260 ns; the per-op multiply the tables replace is what got cheaper:
the flat table pass runs the loop's mask-select without the reduction
chain).
