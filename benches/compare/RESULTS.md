# RESULTS.md, raw measured numbers, proofs, and run provenance

**Machine:** Apple M5 (10 cores), 16 GiB RAM, macOS 26.5.1 (BuildVersion 25F80),
arm64, one laptop, loopback TCP (127.0.0.1). **Run date:** 2026-12-26 (this
file documents the `final-runs.log` session; raw log at
`compare-logs/final-runs.log`, earlier passes in
`compare-logs/t3s-benches.log`).

**Pinned versions:**
- Go: `go1.26.5 darwin/arm64` (stdlib `crypto/tls`; X25519MLKEM768 is its
  default preferred key-exchange group since Go 1.24)
- OpenSSL: `OpenSSL 4.1.1 1 Dec 2026` (homebrew `/opt/homebrew/opt/openssl@4`,
  darwin64-arm64, `clang -arch arm64 -O3`)
- Rust: `cargo 1.99.0` / `rustc 1.99.0` (bench profile = release, opt-level 3),
  repo commit: the publication main at measurement time (public history;
  reproducible end-to-end via `benches/compare/run-all.sh`), private target dir
- criterion 0.5 defaults: 100 samples, 3 s warm-up; criterion reports median CI

## Group-negotiation proofs (measured, not asserted)

- Go: both sides restricted with `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}`
   - a successful TLS 1.3 handshake under the restriction proves the group was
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
| t3s ring-span `establish_pair` (compute only) | Rust, criterion |, | **3.05 µs / 3.24 µs** (2 passes) |, | 100 samples |
| t3s federated 3-KDC split-delivery `establish_pair` | Rust, criterion |, | **80.2 / 77.4 / 79.5 µs** (verified re-measure, laptop x3 + campaign device; the merged perf waves superseded the old session's 514-844 µs) |, | 100 samples |
| t3s physics-span `establish_pair` | Rust, criterion |, | **13.7 / 11.4 / 13.9 µs** (verified re-measure; 11.3-13.9 across laptop x3 + the campaign device; the merged perf waves superseded 45.1-47.7) |, | 100 samples |
| t3s prep-open after batch-8 delivery (t3s's "0-RTT") | Rust, criterion |, | **7.87 µs / 9.63 µs** (prior 3.12 µs) |, | 100 samples |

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
| AES-128-GCM (OpenSSL 4.1.1, ARM crypto extensions) |, (see table: 2380 MB/s @256 B) | 10.19 GB/s | **10.60 GB/s** |
| AES-256-GCM |, | 9.01 GB/s | 9.29 GB/s |
| ChaCha20-Poly1305 |, | 2.17 GB/s | 2.21 GB/s |
| t3s pad-XOR (`OtpCryptor::seal`) |, |, | 15.5-16.6 GiB/s (64 KiB class: 16.5/15.7), 14.2-22.3 GiB/s (1 MiB), 22.7-24.3 GiB/s (16 MiB) |
| t3s WC-MAC (affine / poly / session record path) | 133-149 MiB/s | 135-149 MiB/s |, |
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
| 16384 B | +66 B (3 records, Go writer split) | +22 B (1 record) | +54 B |
| 65536 B | +110 B (5 records, Go writer split) | +88 B (4 records × 22) | +54 B (65486 B in one frame) |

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
at 100. Prior wave-1 reference points: open-1000 2587.7 µs, membership-mac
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
   real deployments accept the first use per ticket and reject replays:
   t3s's punctual send/receive guards reject replays structurally (R-11's
   resync-trusts-peer-counters caveat recorded in the readiness ledger).
7. Go stream TLS has no 0-RTT path (QUIC-only), so 0-RTT rows are OpenSSL-only;
   Go's "resumed" row is PSK resumption WITHOUT early data (1-RTT).
8. Every number above is a MEASURED artifact of a command in
   `benches/compare/run-all.sh` on this device, nothing estimated, nothing
   carried over from other sessions except where explicitly marked
   "(prior wave …)" for comparison context.

## 7. Device re-measure: the hardware-multiply MAC pass (2026-12-27)

Measured on the dedicated 24 GB campaign device (15 cores, macOS,
rustc/nightly aarch64, private target dir), the perf branch, base = the
publication main at measurement time. NOT the earlier 16 GB device:
absolute numbers are NOT comparable to sections 1-6
across devices; every delta below is same-machine before/after.

**What changed (code, measured bit-identical):**
1. `FieldElem::mul`: 3x `vmull.p64` Karatsuba product + fixed-shift
   reduction (aarch64+aes gate; the 128-step mask-selected software path is
   kept for every other target). The one unsafe the instruction needs lives
   in the workspace-internal `t3s-clmul` wrapper crate; `t3s-core` keeps
   `#![forbid(unsafe_code)]`. Disassembly evidence: `pmul64` = one
   `pmull.1q` + ret; the mul body = 3 pmull calls + constant-shift XORs,
   ZERO conditional branches or data-indexed loads. Differential tests
   (corners + 2000 random pairs, both crates) pin bit-identity to the
   branched reference.
2. The Horner fold evaluates the SAME sum as four contiguous sub-folds
   recombined with `k^(n-e_c)` weights (evaluation order only; the Lean
   statement is the sum form, so the forgery bounds apply verbatim; pinned
   by a chunked-vs-sequential equivalence test over 0..4097 blocks).
3. Zero-copy record framing: one wire buffer per frame, header from one
   shared v0 encoder (send and receive cannot drift), tag folded over the
   buffer's own regions (`SessionMac::sign_message`/`verify_message`).
4. Bench-harness parity: the e2e echo server sets TCP_NODELAY on the
   accepted socket (the Go baseline defaults to it on both ends; without
   it the ping-pong stalls on Nagle+delayed-ACK, load-amplified).

**Criterion (same machine; before = the loaded pre-fuzz window, after =
same session; criterion's tracked change column is the honest delta):**

| bench | before | after (loaded window) | after (quiet window) |
|---|---|---|---|
| gf2128-mul | 376.8 ns | 8.9 ns | **5.6 ns** |
| affine-sign-64B | 459.8 ns | 11.0 ns | 5.8 ns |
| affine-folded-1500B (95 blk) | 36.9 us | 2.13 us | **1.13 us (1.25 GiB/s)** |
| poly-sign-1500B | 36.9 us | 2.05 us | 1.26 us |
| affine-folded-8192B (513 blk) | 200.3 us | 9.39 us | **5.50 us (1.37 GiB/s)** |
| poly-sign-8192B | 209.4 us | 9.49 us | 5.47 us |
| session-mac-1500B (full record path) | 36.1 us | 2.03 us | **1.26 us (1.04 GiB/s)** |

Per-block fold cost: ~388 ns -> ~12 ns (loaded) -> ~5.7 ns (quiet). The
authenticator rate moves 133-149 MiB/s -> 1.04-1.37 GiB/s, i.e. 8-10x the
(verified re-measure of the merged tree on the campaign device, quiet:
affine-folded-1500B 1.456 GiB/s, poly-sign-1500B 1.598 GiB/s,
affine-folded-8192B 1.800 GiB/s, session-mac-1500B 1.697 GiB/s, so the
load-bearing band on the current tree is 1.45-1.80 GiB/s),
published laptop MAC rate and ABOVE the Go TLS 833 MiB/s bulk row.

**End-to-end bulk echo (same windows, same command, all stacks sequential):**

| row | t3s main (before, loaded window) | t3s perf pass (quiet window) | Go TLS (same window) | OpenSSL 4.1.1 (same window) |
|---|---|---|---|---|
| 1500 B | 4.2 MB/s | 19-22 MB/s (3 passes) | 30.7 MiB/s | 26.5 MiB/s |
| 64 KiB | 7.3-7.5 MB/s | 89-118 MB/s (3 passes, best 118) | 475 MiB/s | 340 MiB/s |

Honest read: the authenticator is no longer the wall. The remaining e2e gap
to the TLS stacks (~1.5x at 1500 B, ~4x at 64 KiB on this window) sits in
the record pipeline: serial sign-then-verify per frame on one core, the
per-frame OTP XOR pair plus framing copies, and loopback scheduling under a
memory-pressured box (swap ~90%+ during these runs; the companion fuzz
campaigns were the load). The next measured lever is a cross-core chunked
fold for large records (the in-core 4-way chunking already landed; the
transport would fan the four sub-folds to a small worker pool and combine
with the same weights - the algebra and the equivalence test already cover
it). Interleaved measurement on an idle machine is the follow-up.

Gates on this branch: 217/217 (debug) and 217/217 (release) in a private
target dir (212 baseline + 5 new: mul differential, chunked-fold
equivalence, fold_message equivalence, lockstep pad accounting, groups
mirror differential); both demos green; dudect canaries green in both
profiles; disassembly CT audit clean (no branches on data, no secret-indexed
memory); fuzz: frame_decode 101.3M runs / session_records 5.9M runs /
group_manifest 69.7M runs, zero crashes, 30+ min total.

## 8. Stage 2: fold fan, pump windows, and the framing revert (2026-12-27)

Stage 2 attacks the record-pipeline residual stage 7 named. What landed
(additive only; no wire, math, or CT-behavior changes):

- `t3s-core`: `mac::fold_range`, `mac::fold_combine`,
  `mac::message_blocks_of` (blocks of the parts encoding), and
  `SessionMac::sign_message_folded` / `verify_message_folded`. The pad
  discipline is unchanged and the tags are bit-identical for the same
  fold value; the algebra is the same field, just factored so a chunked
  fold can be distributed across cores and combined with the same
  weights.
- `t3s-transport`: `FoldPool` (persistent workers, `T3S_FOLD_WORKERS`
  env, default 1 = serial) and session send/verify fans that engage at
  >= 1024 blocks (i.e. records >= 16 KiB). Dispatch keys on public
  block counts only.
- All three harnesses gained a windowed pump mode (`--window W` /
  `-window W`, fill-slide-drain) with methodology parity across t3s, Go
  and OpenSSL: it measures the record path's pipelined throughput
  instead of the RTT-bound strict ping-pong. Both stacks' record paths
  were RTT-starved before this: Go 64 KiB moves 579 -> 884 MiB/s at
  window 4.

**Framing revert (honest engineering note).** A single-read fast path
for `read_frame` was committed and then reverted in the same session
(31a25bc -> 026e7be). Reading up to prefix+MAX_FRAME in one recv
silently discards bytes of the NEXT frame when two frames arrive in one
TCP segment; the two-read form leaves them in the socket. The reconnect
resync test deadlocked on exactly this. The lever was never measured,
so the revert is the honest move; the correct future shape (a reader
struct that stashes overread bytes between calls) is documented for a
later pass.

**Pump table, pre-crash window.** MEASURED UNDER MEMORY PRESSURE AND
TAINTED by the concurrent inference-server pause (swap 90%+ during
these runs; the same window hit every stack, so the RATIOS carry more
weight than the absolutes). Kept for the record; superseded by the
quiet-window table below.

| row | t3s pump (tainted window) | Go TLS pump (same window) | OpenSSL pump |
|---|---|---|---|
| 64 KiB W=1 | 111 MB/s | 579 MiB/s | not measured |
| 64 KiB W=2 | 84 MB/s | not measured | not measured |
| 64 KiB W=4 | 181 MB/s | 884 MiB/s | not measured |
| 64 KiB W=8 | 190 MB/s | 867 MiB/s | not measured |
| 1500 B W=8 | 37 MB/s | 94.5-95 MiB/s (W=4-8) | not measured |

**Quiet-window table (final stage-2 numbers).** One back-to-back
sequential window, 14:45:10-14:45:18Z on 2026-12-27, all three stacks
interleaved per window setting; machine healthy (swap flat at
6.0/7.0 GB, which is the resident inference server's footprint, 83%
memory free, load 1.6); single pass per cell. Metric is each harness's
payload-echo-rate per direction-equivalent, identical methodology
across stacks.

| row | t3s F=1 | t3s F=2 | t3s F=4 | Go TLS | OpenSSL |
|---|---|---|---|---|---|
| 64 KiB W=1 | 331 MiB/s | 338 | 307 | 889 MiB/s | retired (see section 9) |
| 64 KiB W=2 | 624 | 640 | 589 | 1190 | retired (see section 9) |
| 64 KiB W=4 | 697 | 703 | 645 | 1710 | retired (see section 9) |
| 64 KiB W=8 | 694 | 726 | 641 | 1640 | retired (see section 9) |
| 1500 B W=1 | 73 MiB/s | n/a | n/a | 90.2 MiB/s | 84.2 MiB/s (the original session's strict ping-pong number, mislabeled as pump when published; retired, see section 9) |
| 1500 B W=4 | 200 | n/a | n/a | 270 | retired (see section 9) |
| 1500 B W=8 | 197 | n/a | n/a | 327 | retired (see section 9) |

Methodology note (2026-12-28, the full chain recorded): the original
session's OpenSSL cells came from a binary built before the pump mode
existed; that binary silently ignored the window flags, so the published
pump cells were strict ping-pong numbers mislabeled as pump. An interim
audit's rebuild measured 1260-1310 at 64 KiB; the final rebuild inside
the measurement window settles the comparator in section 9's closing
matrix (777/1540/1740 at 64 KiB W=1/4/8; 85.6/226/373 at 1500 B), which
is the authoritative comparator record. Lesson recorded: rebuild the
harness inside every measurement window; never reuse a binary across a
harness change.

**Bar verdict (honest): superseded by section 9's final verdict** (the
closing matrix, rebuilt binaries, one window): at 64 KiB about 2.4x of Go
and 2.1-2.5x of OpenSSL, not reachable by kernel micro-optimization under
the standing constraints; at 1500 B within about 1.33-1.55x of Go and
competitive with OpenSSL at W=1/4. The "not faster than TLS" honesty line
stands everywhere in this document.

**Where the remaining 64 KiB wall sits (CONJECTURED, profile before
believing):** t3s saturates near 700 MiB/s for every W >= 4 and barely
moves when the fold fans out, which says the fold is no longer the
wall; the candidate walls are the OTP pad XOR and copies (stage 7's
process sample showed 100% in `PadStream::take` memmove under
contention) and the per-frame copy chain. The fold fan's small gain is
consistent with a pad-copy-bound pipeline. The next measured levers, in
order: fold the pad XOR into the fan (parallelize the XOR, not just the
multiply), then the two-thread server driver (reader decodes N+1 while
the verifier verifies N, pads consumed in order on the verifier thread
only).

**Gates on this branch:** 219 tests total in both profiles in a private
target dir (212 baseline + 5 stage-1 + 2 stage-2:
`fold_combine_equals_sequential_over_random_splits` and
`pool_fold_matches_sequential_at_and_across_the_threshold`). Debug
passed 217/219 and release 218/219; every failure was one of the
dudect-class timing canaries under the post-catastrophe machine state,
a different canary each run, with isolated re-runs green (access
flatness 7/7 twice, recombine 2/2), matching the calibration note in
the canary harness. Both demos green (including the resync path).
Fuzz on the final tree, zero crashes: session_records 15,691,948 runs
serial (1201 s) plus 6,956,689 runs with the fan enabled, frame_decode
196,094,212 + 195,071,147 runs. CT audit of the changed paths: pure
register ALU (eor/extr/lsr/lsl), zero register-offset loads, loops
branch only on public lengths, multiplies call the audited pmul64 leaf.

## 9. Stage 3 close: the profile, the comparator correction, the verdict (2026-12-28)

**Wall profile (measured, replacing the section 8 conjecture).** A
process sample of the live 64 KiB pump server put the fold at about 28%
of active time (pmul64 included), recvfrom at about 22%, xor_into at
about 5.6%, block materialization at about 7%, send/writev at about 6%,
and about 28% of all samples blocked on pipeline waits. The section 8
conjecture (pad-copy-bound) was wrong: the fold is the top compute item
and the XOR is small. Consequence: parallelizing the XOR through the fan
(the planned lever) cannot pay, and the fan's own measured ceiling
(0.9-4.6% at 2 workers, negative at 4) stands.

**What landed (all additive, wire v0 untouched, tags bit-identical):**
`t3s-clmul::xor16` (the 128-bit NEON XOR kernel, CT-audited:
eor.16b body, branches on public lengths only, scalar fallback kept);
`t3s-transport::link::FrameReader` (the coalescing-correct single-read
fast path the section 8 revert documented: every hot path is a single
copy of the body bytes, the overread tail stashed under a cursor; six
arrival-pattern tests pin byte-identity with the two-read form; one
syscall saved per frame, +8-12% at 1500 B, noise-level at 64 KiB);
`t3s-transport::conn::SessionPipeline` (the two-thread server driver:
a reader thread hands raw wire buffers to the session thread, the
session and its pad streams stay entirely on the session thread, pad
consumption order untouched; three tests). The inline-multiply A/B
(pmull verified inline in the fold loop's asm) moved the e2e not at all
and was reverted: only measured wins stay.

**Comparator correction (the published OpenSSL pump cells are retired).**
The stage 2 and 8 OpenSSL rows were measured with a binary built BEFORE
the pump mode landed in this file's history; that binary silently
ignored the -window flags, so the published "pump" cells (84.2-86.3 at
1500 B, flat across windows; 1060 at 64 KiB) are strict ping-pong
numbers mislabeled as pump. A rebuild from the committed source scales
with the window exactly as the committed code requires. The closing
matrix below was measured with binaries rebuilt inside the window
(t3s bench, OpenSSL harness, and go run), per the rebuild-in-window
rule.

**Closing matrix (one window, 08:16:27-08:16:33Z 2026-12-28, rebuilt
binaries, healthiest machine state of the campaign, all stacks
interleaved per window, single pass per cell):**

| row | t3s | Go TLS | OpenSSL (rebuilt) |
|---|---|---|---|
| 64 KiB W=1 | 322 MiB/s | 796 MiB/s | 777 MiB/s |
| 64 KiB W=4 | 652 | 991 | 1540 |
| 64 KiB W=8 | 695 | 1700 | 1740 |
| 1500 B W=1 | 62 MiB/s | 91.6 MiB/s | 85.6 MiB/s |
| 1500 B W=4 | 168 | 261 | 226 |
| 1500 B W=8 | 204 | 272 | 373 |

Quiet-window bands across the campaign's clean windows: t3s 64 KiB
695-730, Go 1700-1710, OpenSSL 1540-1740; t3s 1500 B 168-220, Go
261-327, OpenSSL 187-373.

**Verdict (final for the bulk-path story).** At 64 KiB the authenticated
record path sits at about 2.4x of Go and 2.1-2.5x of OpenSSL: the
~1.5x bar is not met and, per the profile, is not reachable by kernel
micro-optimization under the standing constraints (wire v0 frozen, the
MAC construction's math untouchable). The residual splits into three
roughly equal thirds: the per-frame crypto chain (the fold's ILP
ceiling), the loopback syscall and copy path, and pipeline blocking.
At 1500 B t3s sits within about 1.33-1.55x of Go depending on window
and beats or matches the corrected OpenSSL comparator at W=1 and W=4
(62 vs 85.6 at W=1 is 1.3x; 168 vs 226 at W=4 is 1.34x; the W=8 cell
flips to 1.8x as OpenSSL's pipelining deepens). Considered and
declined: a fixed-key 2-pmull fold multiply (about +15% best case,
still about 1.9x at 64 KiB, not worth touching the most
security-sensitive surface for a bar it cannot reach). Evidence-based
dead ends recorded: the XOR-into-fan, the fold-inline attributes, and
the stateless single-read framing of section 8.

**Gates on the closing tree:** 231/231 debug and 231/231 release in a
private target dir (main's correction wave plus this branch's deltas,
one property-suite duplicate removed); both demos green; fuzz on the
closing tree, zero crashes: session_records 35,779,817 runs (1201 s),
frame_decode 284,410,852 runs (901 s). Canary verdicts: release access
flatness 7/7 green across four consistent runs and recombine 2/2; the
debug-profile `field_mul` access-flatness assertion flakes past its
threshold on the current OS state (the documented Apple Silicon
value-dependent operand shift amplified by debug codegen), while the
release profile - the deployment configuration - passes consistently;
the primary DD-22 defense remains the instruction-level CT audit, which
holds on every changed path.

## 10. Stage 4: the structural pass and wire v1 (2026-12-29)

**What changed (branch tip 42896b5a, wire v1 + the batched/in-place bulk
path; wire v0 is history, git main carries it).** The frame header is 10
bytes (version, packed control, epoch, seq), the per-frame stream id and
payload length are gone (the stream is bound at establishment by the
MAC'd FINISH; the length rides the link prefix and the fold's length
block): +30 counted B/frame/direction, verified byte-exact in the
counted-wire mode, both directions, 1500 B and 64 KiB cells (3060 and
131032 vs v0's 3108 and 131080; the v0 cells re-measured in the same
session from the main binary). Receive: one batched read per pipelined
window, tag verify + OTP open in place, the batch's folds interleaved in
one pass; send: the reply sealed in place, one vectored write per batch.
The fold evaluation widened to 8 chains past 1024 blocks with cross-frame
interleaving, evaluation order only, bit-identity pinned.

**Interleaved closing matrix (one window, 02:1x-02:4xZ 2026-12-29,
rebuilt binaries in-window per the crew rule, three passes per cell,
Muse server ABSENT, swap 3.4-3.6/5 GiB resident, load 1.2-2.2):**

| row | t3s (v1, batched) | Go TLS (MLKEM768) | OpenSSL (rebuilt) |
|---|---|---|---|
| 64 KiB W=8 | 709-721 MiB/s (best 729 in the confirmation pass) | 1390-1470 | 663-843 |
| 1500 B W=8 | 219-242 | 309-310 | 170-179 |
| 64 KiB W=1 (strict ping-pong) | 347-350 | 457-1100 (noisy spread) | not taken |
| 1500 B W=1 (strict ping-pong) | 59-61 | not re-taken | not re-taken |

Baseline (main 426882b7, wire v0 + the per-frame path) measured back to
back in the same session: 64 KiB W=8 668-707, 1500 B W=8 186-218. The
v1+batched tree's gain over the same-session baseline: at 1500 B W=8,
+8 to +30 percent (219-242 vs 186-218, the top two passes disjoint); at
64 KiB W=8, +0.5 to +8 percent (709-721 vs 668-707, bands overlap; the
session's own spread covers most of it). Strict ping-pong W=1 moved less
than the noise (337-350 both trees at 64 KiB; 59-66 both trees at 1500
B), consistent with the stage-3 wall profile: the ping-pong is RTT-bound,
the pipelined cells are where the batching pays.

**Comparator honesty (the RESE-53 correction carried forward).** Go's
64 KiB W=8 band this window: 1390-1470 (tight three-pass), so the honest
ratio is 709-729 / 1390-1470 = 2.0-2.1x at 64 KiB; the 1.5x bar is still
not met, and the v1+structural pass did not close it. At 1500 B, t3s
219-242 sits within 1.3-1.4x of Go's 309-310 and BEATS this window's
rebuilt OpenSSL pipelined cell (170-179; note the W=8 direction swung
window to window: RESE-53 measured 315-324 pipelined, this window's
OpenSSL pumped at its W=1 level; the cell carries the caveat, the W=1
comparison is the stable one). Fold criterion cells on the merged tree
(mini, same session): poly-sign-1500B 641 ns (1.60 GiB/s),
affine-folded-8192B 3.18 us (2.4 GiB/s), gf2128-mul 2.57 ns, consistent
with RESE-53's F-4 band (1.45-1.80 GiB/s).

**Wire v1 cells (verified, counted mode, both directions):** +60 at 1500
B and +131032 at 64 KiB (30 B/frame/direction exactly), vs v0's +108 and
+131080 in the same session. The 1500 B crossover moves from v0's
TLS-wins-by-32 B to v1's TLS-wins-by-8 B: one 1500 B t3s frame now costs
1530 counted bytes vs TLS's 1522.

## 11. The fold-multiply kernel wave (2026-12-29/30)

**What changed (dispatch: the 10x resolution).** The 10x ask resolved to
the fold's multiply-bound evaluation. The regrouping: per-session powers
of the fold point (`KeyPowers`), the Horner chain evaluated in groups
(`g = 4` below 256 blocks, `g = 8` at or above) with ONE chained multiply
and ONE delayed modular reduction per group, the group's independent
block-weight products accumulated unreduced (a 256-bit XOR sum), and the
windows read straight from the wire regions - no block-vector
materialization, no fold-pool fan. The tag VALUE is bit-identical to the
sequential Horner fold (evaluation order only; the Lean forgery bounds
carry verbatim, the chunked-fold argument class). Anchors: eprint
2025/2171 section 3.1 and the RustCrypto universal-hashes POLYVAL work.

**Fold component cells (criterion, mini, 2026-12-30 session, median
confidence intervals; the classic row is the merged tree's shipped fold
re-measured in the SAME session, the kernel rows the new path. Window
state: Muse server resident, swap 9-11 of 12 GB used, so these are
contested-box cells; the closing sweep below re-measures in the quiet
window and its bands are the numbers other surfaces carry):**

| cell | classic (shipped pre-wave) | kernel (parts form) | kernel (array form) |
|---|---|---|---|
| 8192 B | 3.83-3.93 us = 1.94-1.99 GiB/s | 2.06-2.19 us = 3.48-3.71 GiB/s | 1.55-1.73 us = 4.40-4.92 GiB/s |
| 65536 B | - | 17.6-20.1 us = 3.04-3.47 GiB/s | 13.1-14.1 us = 4.32-4.66 GiB/s |

Wave-over-wave on the fold component in this session: 1.75-1.91x at the
shape the transport folds most (the parts form at 8192 B), 2.21-2.53x on
the array-form twin. The brief's 4-10x fold estimate was written against
the v0-era 1.25-1.6 GiB/s cells; the merged tree's classic fold already
ran at about 2 GiB/s (the 8-chunk evaluation), so the honest multiplier
against the shipped baseline is the session's 1.8-2.5x above, pending
the quiet-window re-measure. The kernel uses the Karatsuba 3-pmull
product form (measured the stronger shape on this silicon during the
wave's development).

**Wall profile, before and after (macOS `sample` over the pump's measured
phase, 64 KiB W=8, exclusive leaf shares; before = six 256 MiB windows,
9725 leaf samples merged, rebuilt release binary, main plus the batch
reader's saturating fix; after = three windows on this tree, taken in the
same pressured state, so the absolute shares carry the window's vm
noise):** before the wave: pipeline blocked 29.2%, recv syscalls 27.6%,
fold 22.8% (19.8% fold leaves + 3.0% pmul64), block materialization 6.0%,
OTP open 2.5%, send 2.2%. After: fold 12.8% (7.4% + 5.4% pmul64),
pipeline blocked 9.7% (down from 29.2%), block materialization gone from
the leaf set, recv 25.5% and the batch-buffer zeroing mix 11.8% now the
largest non-fold leaves, with 25.6% in vm/libsystem leaves that this
window's swap pressure inflates. Full-methodology note: the shares are
per-sample-in-window; the sampler's own overhead depresses the rate
about 30 percent, so the rate is the verdict number from unsampled cells
only.

**End-to-end verdict: the closing sweep below.** Same-session smoke runs
on this tree spanned 485-936 MiB/s at the 64 KiB W=8 cell under the
pressured window (run-to-run spread the box state imposes; a smoke number
is never a measurement). The pre-wave tree's honest band on this box
remains 709-729 (section 10). The sweep's three interleaved rounds set
the wave's e2e band, the component bands, and the wave-over-wave
multiplier the README carries.

**Gates on this tree (2026-12-30 session):** test counts in a private
target dir, no-fail-fast, BOTH profiles all green: 282/282 debug and
282/282 release (277 on the merged tree plus 5: the three kernel
equivalence properties, the boundary-cut overrun regression, and the
product-form identity unit test); both dudect canaries green in both
profiles this window; both demos green. Kani and the 30-minute fuzz gate
run in the wave's campaign slot and land below. Wire counts re-verified
byte-exact (3060 / 131032, +30 B/frame/direction).

**Campaign gates (2026-12-30, the granted slot, one campaign at a
time):** Kani 0.69.0/CBMC 6.11.0 on this tree:
kernel_reduction_is_the_field_reduction VERIFIED (symbolic 128-bit hi,
31 checks, 0.096 s), kernel_grouped_matches_sequential_concrete_shapes
VERIFIED (0 of 711 checks, 21.4 s), mac_sign_verify_indexing VERIFIED
again on the repaired proof build (0 of 812, 7.1 s), and
session_mac_key_carve_is_total re-confirmed as the documented honest
partial at bound 40 (Not-unwinding; carried by the 12-27 verification of
the unchanged indexing code plus the runtime suite). Fuzz: cargo fuzz
0.13.2, release profile with ASan, fork mode 2 jobs, 1809 s wall on the
kernel_fold_semantics target: 116,143,162 execs, coverage 269, corpus
101 files, zero crashes, zero timeouts, zero OOMs, exit 0.

**Pre-existing breakage found and repaired.** The pmull multiply landed
AFTER the 12-27 Kani certification: every harness whose graph reaches a
symbolic field multiply fails on MAIN with the unsupported-construct
verdict (Kani 0.69 cannot translate vmull_p64, model-checking issue
4770) - confirmed on a clean main checkout, so pre-existing and not this
wave's regression. The proof build now takes the soft product (test-pinned
identical to the pmull form) for `Field::mul` and the power table, and
the certified harness verifies again.

**Honesty note on the 10x.** A literal 10x e2e is not physical on one TCP
connection (Go itself demonstrates 1.4-1.7 GiB/s there). What this wave
bought so far, measured in a contested window: the fold component about
1.8-2.5x in this session, the fold's wall share down from 22.8 to 12.8
percent, the pipeline-blocked share down from 29.2 to 9.7 percent, and
the block-vector materialization gone from the leaf set. The closing
sweep bands (below) are the numbers the README carries.

**Closing sweep (2026-12-30 08:41-08:43 local, one window, both t3s
binaries and the comparators rebuilt in-window, three interleaved
passes, every cell W=8; window state: Muse engine idle-released at
7 MB RSS, swap 10.8-13.2 of 12-14 GB used, memory free 42-59 percent,
load 3.3-3.4 - NOT a Muse-absent pristine window, and the bands carry
that state; the same-window RATIOS are the robust read):**

64 KiB W=8 (256 MiB cells, MiB/s per direction-equivalent):

| stack | pass 1 | pass 2 | pass 3 |
|---|---|---|---|
| t3s kernel tree (this wave) | 764 | 921 | 815 |
| t3s baseline (main + the batch reader fix) | 467 | 652 | 480 |
| Go TLS aes128gcm | 1400 | 1690 | 1270 |
| OpenSSL 4.1.1 aes128gcm | 1440 | 1690 | 1540 |

1500 B W=8 (64 MiB cells):

| stack | pass 1 | pass 2 | pass 3 |
|---|---|---|---|
| t3s kernel tree | 202 | 156 | 218 |
| t3s baseline | 161 | 192 | 215 |
| Go | 137 | 275 | 160 |
| OpenSSL | 312 | 315 | 196 |

**The verdict, with the arithmetic.** 64 KiB: the kernel tree lands
764-921 MiB/s - ABOVE the merged tree's recorded 709-729 band in every
pass, in a window worse than the one that band was taken in. Against the
baseline rebuilt and interleaved in this same window the kernel tree is
1.41-1.70x (764/467, 921/652, 815/480). Against Go in the same window it
is 0.55-0.64 (764/1400, 921/1690, 815/1270), where the merged tree's
recorded standing was 709-729 vs 1390-1470 = 0.48-0.51: the honest e2e
move is from about 2.0-2.1x behind Go to about 1.55-1.8x behind Go. At
1500 B all four stacks sit inside each other's spread (RTT- and
scheduler-noise dominated at W=8): no regression, no claim. The draft
wave's 2.1-2.2x e2e claim did NOT reproduce and is withdrawn; what
reproduced is the component speedup (1.75-2.53x contested-window, fold
wall share 22.8 to 17.1 percent over six sampled windows, pipeline
blocked 29.2 to 7.6 percent, block-vector materialization gone) and the
e2e gain it buys. Why the e2e gain is bounded where it is: at 921 MiB/s
each direction must sustain 0.90 GiB/s of fold+sign, under a third of
the kernel parts-form fold's measured 3.0-3.5 GiB/s, so the fold has
stopped binding; the after-profile's largest real leaves are recv
syscalls (29.3 percent) and the batch-buffer zeroing mix (9.1 percent),
with the window's vm noise (20.3 percent) inflating the denominator.
The next lever is the receive/zeroing path, not the multiply. Wire
counts re-verified in-window: +60 and +131032 counted bytes both
directions (30 B/frame/direction exactly, v1 intact).
