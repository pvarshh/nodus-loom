# benchmark-comparison, t3s vs the deployed TLS 1.3 + PQ-hybrid baseline

**Status:** measured on this device (Apple M5, macOS 26.5.1, loopback), 2026-12-26.
Raw numbers, proofs, and run provenance: [`benches/compare/RESULTS.md`](../benches/compare/RESULTS.md).
Reproduce: [`benches/compare/run-all.sh`](../benches/compare/run-all.sh).
**Labels follow the corpus discipline.** Numbered section references (04 §5,
09 §2, 28 §5, ...) are to the companion research corpus, which is not in this
repository and not yet published (available from the maintainer; see
[paper/README.md](paper/README.md)). Every figure is PROVEN (measured, command
included) unless marked otherwise. Nothing here is estimated.

---

## 1. What this comparison is, and is not

The deployed internet baseline for new TLS 1.3 connections is the post-quantum
hybrid key exchange `X25519MLKEM768` (the group ~73% of top sites negotiate, per
the 2026 TLS telemetry dashboards). This document measures t3s's implemented
data path **against that deployed reality** on the same machine under the same
conditions, and states plainly where each stack wins.

**The paper's argument is NOT that t3s is faster at raw symmetric crypto.** It
is:

1. t3s's security floor is **unconditional** (information-theoretic secrecy per
   record, erase-after-consume pads, no long-lived keys on the data path, no
   computational assumptions and no PKI trust in the record path):
   F-01..F-18 machine-checked, ProVerif-verified at the protocol level;
2. its costs are **quantified and bounded**, this document is the quantified
   half: connection establishment is single-digit µs of compute, the bulk path
   is authenticator-bound (~31-37 MB/s across sessions for 64 KiB-class frames
   on one core), and
   the key-supply cost is exactly 1:1 pad-to-payload;
3. where the baseline wins (hardware AES-NI bulk, per-record wire overhead at
   small payloads, zero-provisioning per-connection establishment), that is the
   **expected result of its design goal**, amortized computational security
   over shared infrastructure, and the comparison exists to price the
   difference, not to hide it.

## 2. Methodology (same machine, same conditions)

Both stacks on one Apple M5 laptop, loopback TCP (127.0.0.1), release builds
(`cargo` bench profile = release opt-level 3; Go default build; OpenSSL 4.1.1
homebrew `-O3`). Warm-up: criterion 100 samples/3 s for t3s; 100/1500 and
50/500 warm-up iterations for the harnesses; 512 warm echo iterations before
bulk timing. Variance: min/p50/p95 over N runs for handshakes; 3 passes for
t3s e2e bulk; 2 criterion passes + 6 cold runs for t3s primitives and groups:
bands reported where passes disagree. Versions pinned: go1.26.5,
OpenSSL 4.1.1, rustc/cargo 1.99.0 (run provenance: benches/compare/RESULTS.md).

**Same-machine caveat (honest, and it matters):** loopback removes network RTT.
Any row containing round trips (TLS full handshake on a real path, t3s federated
delivery in a cross-process federation) would be RTT-dominated on the internet;
these numbers isolate **compute + syscall cost only**, which is what an
algorithmic comparison should isolate, and are NOT a WAN latency model. The
laptop's session-to-session swings are themselves ±tens of percent (documented
in `docs/benchmarks.md` and reproduced here at the 1 MiB pad-XOR row: 14.2 →
22.3 GiB/s between two passes 40 minutes apart), quote bands, not points.

## 3. The matrix

### Row 1, connection establishment (loopback, handshake-only compute)

| Establishment path | min | p50 | p95 | n | label |
|---|---|---|---|---|---|
| TLS 1.3 full handshake, X25519MLKEM768 (deployed PQ reality) | Go 263 µs | **Go 299 µs / OpenSSL 605 µs** | Go 709 / OSSL 2580 | 1500 / 500 | PROVEN |
| TLS 1.3 full handshake, X25519 (classical half only) | Go 178 µs | Go 198 µs | Go 409 | 1500 | PROVEN |
| TLS 1.3 resumption (PSK, 1-RTT, no early data), PQ | Go 221 | Go 261 / OSSL 334 | Go 590 | 1500/500 | PROVEN |
| TLS 1.3 resumption, X25519 | Go 133 | Go 153 / OSSL 240 | Go 305 | 1500/500 | PROVEN |
| TLS 1.3 **0-RTT** (resumption + early data ACCEPTED), PQ | OSSL 308 | **OSSL 348 µs** | 378 | 500 | PROVEN |
| t3s ring-span establish_pair (both ends already hold ring material) | n/a | **3.05 / 3.24 µs** (2 passes; an earlier session measured 9.10) | n/a | criterion | PROVEN |
| t3s federated 3-KDC split-delivery establish_pair (delivery-side compute incl.) | n/a | **77-80 µs** (verified re-measure on the post-perf tree; the merged perf waves superseded the earlier session's 514-844 µs) | n/a | criterion | PROVEN |
| t3s physics-span establish_pair (deterministic source stands in for QKD/SKG) | n/a | **11.4-13.9 µs** (verified re-measure; the merged perf waves superseded 45.1-47.7) | n/a | criterion | PROVEN |
| t3s prep-open after batch-8 delivery (**t3s's "0-RTT" class**) | n/a | **7.87 / 9.63 µs** (2 passes; an earlier pass measured 3.12) | n/a | criterion | PROVEN |

### Row 2, bulk throughput (established connection, payload echo, both directions on wire)

Correction (2026-12-28): this section's t3s bulk rows teach the pre-perf
wave's story; the current measured bulk story is
[benches/compare/RESULTS.md](../benches/compare/RESULTS.md) sections 7-11
(t3s 764-921 MiB/s at 64 KiB on the kernel tree, about 1.55-1.8x behind
Go's same-window passes; at 1500 B W=8 the stacks sit inside each other's
spread; the OpenSSL
comparator's published cells came from a binary that silently ignored the
window flags, and the rebuilt-in-window closing matrix measures 777-1740
MiB/s at 64 KiB and 85.6-373 MiB/s at 1500 B across windows, every cell
labeled, and its 64 KiB W=8 cell swings window to window). The
rows below stand as the echo-session record they were.

| Stack | 1500 B | 64 KiB-class | label |
|---|---|---|---|
| Go TLS 1.3 AES-128-GCM | 86.6 MiB/s | **833 MiB/s** | PROVEN |
| Go TLS 1.3 ChaCha20-Poly1305 | 85.3 MiB/s | 808 MiB/s | PROVEN |
| Go TLS 1.3 AES-256-GCM | 80.4 MiB/s | 796 MiB/s | PROVEN |
| OpenSSL 4.1.1 TLS 1.3 AES-128-GCM | 50.2 MiB/s | 625 MiB/s | PROVEN |
| **t3s wire v0 (OTP + WC-MAC, real record path over TCP)** | 16.7 MB/s (16.6-16.8, 3 passes) | **31.2-36.9 MB/s** (30.0-36.9 across 6 passes, 2 sessions, the post-commit validation session measured 35-37 on a freer machine) | PROVEN |

Raw primitives (single core), for the honest decomposition:

| Primitive | measured | label |
|---|---|---|
| AES-128-GCM (OpenSSL, ARM crypto extensions) | 10.6 GB/s @16 KiB, 5.9 GB/s @1 KiB | PROVEN |
| AES-256-GCM | 9.3 GB/s @16 KiB | PROVEN |
| ChaCha20-Poly1305 | 2.2 GB/s @16 KiB | PROVEN |
| **t3s pad-XOR** (`OtpCryptor::seal`) | **15.7-24.3 GiB/s** across 64 KiB-16 MiB (2 passes; an earlier pass measured 21-30 GiB/s) | PROVEN |
| t3s WC-MAC (the authenticator) | 133-149 MiB/s (9.7-10.8 µs per 1500 B; ~136 MiB/s @8 KiB); GF(2^128) mul 103.5 ns | PROVEN |

**Read row 2 correctly:** the OTP encryptor is NOT the bottleneck, pad-XOR is
parity-or-faster than hardware AES-GCM on this silicon (29 §2's parity claim,
confirmed with margin). The bottleneck is the **authenticator**: the WC-MAC's
key-carried GF(2^128) fold costs ~30-70× more per byte than AES-GCM's
hardware-integrated Poly1305-class tag, and a 64 KiB-class round trip pays two
full MAC passes (~0.9 ms) ⇒ the measured ~31-37 MB/s (two sessions) is exactly the MAC-bound
rate. Nothing is hidden: at the record level the deployed stack out-bulk-runs
t3s by ~25×, and that is the price of t3s's unconditional authenticator today.

### Row 3, per-message overhead and the full-stack cost model

| Component | t3s | TLS 1.3 | label |
|---|---|---|---|
| Integrity tag per message | 16 B WC-MAC (forgery ≤ 2^-128, one-time) | 16 B AEAD tag (computational) | PROVEN (tag size), PROVEN (bound per Lean F-items) |
| Per-record wire overhead | +30 B/frame/direction (4 link + 10 hdr + 16 tag, wire v1) | +22 B/record/direction (5 + 1 + 16) | PROVEN (counted bytes, both stacks) |
| Per-byte key supply | **1:1 pad-to-payload** (each payload byte burns 1 pad byte + 16 B tagpad per message; consumed material erased and ledger-checked) | ~0 (session keys derived from the handshake; reused across records with nonce counters) | PROVEN (implementation semantics) |
| Establishment wire per session | \|K\| = 5 KiB delivered per endpoint (default carve): MiB-GB tapes for bulk use (04 §5) | ClientHello 1425 B (PQ) / 241 B (classical) + cert chain + 2-3 flights | PROVEN (measured ClientHello; \|K\| per D-3) |
| Post-compromise position | consumed pad erased; theft of the remaining tape does not expose past traffic (perfect forward secrecy is structural, not computational) | session-key compromise exposes that session forward-only; ticket-key compromise exposes resumptions; classical half of the hybrid is the CRQC-exposed half (HNDL) | PROVEN ( proofs/), EMPIRICAL (deployment threat framing) |

The honest full-stack comparison is **not tag-vs-tag**: a t3s message costs
payload bytes of pad + a 16 B tag; a TLS record costs 22 B of framing and zero
key material, but the TLS stack must first establish a session
(certificate chain, asymmetric ops per connection or per resumption lifetime),
and its security rests on the hardness assumptions of the ciphersuite and the
PKI. t3s moves the cost to **provisioning**: pad generation, split delivery
(77-80 µs verified re-measure on the post-perf tree, in-process; the earlier session's 514-844 µs is superseded), tape logistics
(unmodeled here, external to any software benchmark), and the 1:1 volume
ratio of pad to payload. 09's pad-economics wall is the volume consequence of
row 3, made concrete: 1 GiB of traffic consumes 1 GiB of pad + ~16 B/message
of tagpad.

### Row 4, wire overhead per record at 1500 B and 64 KiB payloads (counted, not computed)

| Payload | TLS 1.3 measured (Go 1.26.5) | TLS 1.3 RFC-minimum | t3s measured | winner at this size | label |
|---|---|---|---|---|---|
| 1500 B | 1522 B (+22, 1 record) | +22 | 1530 B (+30, wire v1) | **TLS** (−8 B, 0.5% of the frame) | PROVEN |
| 16384 B | +22 (1 record: exactly the max plaintext) | +22 | +30 | **TLS** (−8 B) | PROVEN |
| 65536 B | +88 (4 records × 22: max-plaintext records) | +88 | **+30** (65510 B in one frame) | **t3s** (−58 B) | PROVEN |

(v0 carried +54 B/frame; the v0 cells measured 1554 B at 1500 B and won at
~33 KiB. The v1 clean break moved the crossover to the first place Go's
writer splits a record: between 1 and 2 records, about 16 KiB payloads.)

Measured facts worth a sentence in the paper: TLS 1.3's per-record overhead is
**22 B/record/direction** (5 legacy header + 1 inner content-type + 16 tag;
RFC 8446 §5.2, confirmed byte-exact at 1500 B), and Go 1.26.5's `tls.Conn`
writer did not always emit max-plaintext records under the echo pattern
(65536 B → 5 records, +110 B/direction, deterministic). t3s's single-frame
design (30 B regardless of size ≤ 65510 B, wire v1) wins above ~1.4 records
(the first record split, about 16 KiB payloads) and loses below it. Both stacks' framing constants are counted from
raw TCP bytes in the harnesses, not derived.

### Row 5, group fan-out at 100/1000 members

| Metric | measured | label |
|---|---|---|
| t3s-groups epoch delivery-open, 100 members | criterion 43.5-44.7 µs; std-time cold 49.2-52.0 µs (3 runs; an earlier pass measured 53.5/105.1) | PROVEN |
| t3s-groups epoch delivery-open, 1000 members | criterion 203-214 µs; std-time cold 3000-3076 µs (3 runs; an earlier pass measured 217.5/2587.7) | PROVEN |
| removal + fresh epoch, 1000 members | 5962.6-6119.7 µs (4 runs, 2 sessions) | PROVEN |
| membership-MAC tag per member message, 1000 | 10.2-23.5 µs (band across sessions; 1.7-1.8 µs @100) | PROVEN |
| n² attribution grid (opt-in row), 1000 | 1642.4-1651.5 µs (20.0-61.8 µs @100 across sessions) | PROVEN |
| TLS 1.3 equivalent | **does not exist**: TLS is point-to-point; group messaging on top of TLS is MLS territory | PROVEN (protocol scope) |
| **MLS (OpenMLS 0.10) key packages, 100/1000 members, PQ suite 0x0010** | 12.6 ms / 126.9-127.3 ms (~127 µs/member) | PROVEN |
| **MLS group create (1 member), PQ** | ~220 µs | PROVEN |
| **MLS add-members commit + merge, 100 members** | 24.6-24.8 ms (PQ), 15.2-15.4 ms (classical 0x0001) | PROVEN |
| **MLS add-members commit + merge, 1000 members** | **316.9-321.9 ms (PQ), 217.0-221.4 ms (classical)** | PROVEN |

The MLS row uses the draft-ietf-mls-pq-ciphersuites suite 0x0010
(MLKEM768+X25519 / AES-128-GCM / SHA-256 / Ed25519): **the same hybrid KEM
family the TLS baseline negotiates**, plus the widely-deployed classical
suite 0x0001 for context. Measured with the libcrux crypto provider
(ML-KEM in libcrux), in-memory storage, per-member provisioning measured
separately from the commit. The commit cost is the structural MLS price:
every member's tree path is encrypted under HPKE, so the epoch cost scales
~n × (hybrid-KEM encapsulation + AEAD): 217-322 µs/member at 1000.
t3s-groups' delivery epoch moves material instead of re-encrypting paths:
criterion 203-214 µs at 1000 members (~0.2-0.3 µs/member bookkeeping; the
std-time cold pass at 3.0-3.1 ms includes full per-member possession state
init), and the priced opt-in is the n² attribution grid (1.64 ms @1000). The
honest statement: t3s's group cost is material-and-bookkeeping (pads must be
DELIVERED to members, the tree-plan and logistics rows are the real
bottleneck, outside any single-machine benchmark), while MLS's group cost is
compute (asymmetric per-member re-encryption). Neither number models
transport; they are the in-process protocol costs.

The honest comparator for group messaging is MLS, not TLS; TLS's row is
structurally absent. t3s-groups' possession bookkeeping is ns/member; the
priced opt-in is the n² attribution grid (16 §4's material price made
visible). The MLS attempt's status is recorded in §6, either a measured
comparator row or an explicitly skipped row; it is not silently omitted.

## 4. Why the numbers differ, the cost-model explanation (the part a venue will actually read)

**Establishment.** A TLS full handshake pays asymmetric cryptography per
connection: X25519 + MLKEM-768 encapsulation/decapsulation on both sides plus
a certificate-chain signature verification (ECDSA P-256 here, a normal
deployed class). Measured: ~100 µs of Go compute is attributable to the PQ
half (198 µs classical vs 299 µs PQ, same harness). Resumption/0-RTT trade
that for a ticket (261/348 µs PQ). t3s pays **none** of this at connection
time because there is nothing to negotiate: both endpoints already hold the
same pad material, and "establishment" is index arithmetic plus two one-time
MACs (ring: 3.05 µs; pre-delivered prep epoch: 7.87 µs). The cost was paid
earlier and elsewhere: split-delivery share generation + masking + ledger
checks (77-80 µs per 3-KDC pair on the post-perf tree, in-process) at provisioning, plus the
physical tape logistics that no software benchmark can price.

**t3s's "0-RTT" and TLS's 0-RTT are different objects, the comparison must
say so, not just tabulate them.** TLS 0-RTT is still a negotiated exchange:
the client sends its early data inside flight 1 of a resumed handshake, pays
one network round trip plus PSK-key-schedule compute (measured 348 µs PQ,
early data verified accepted), and the data is replayable, servers need
anti-replay machinery (our harness tripped OpenSSL's ticket replay filter
exactly as a real deployment would; RESULTS.md §caveats 6). t3s's prep-open
is not a handshake at all: the epoch's material was delivered (and
ledger-checked) earlier; "opening" it is the punctual-guard arming plus one
MAC (7.87 µs, no network exchange). Replay of old traffic is structurally
rejected by the send/receive guards and by pad one-time-ness, the R-11
resync caveat (peer counters trusted on resync) is the honest residual and is
recorded in the readiness ledger. One number is a *negotiated* protocol
phase; the other is a *ledger open* on pre-delivered material. They answer
different questions and both rows are labeled.

**Bulk.** The deployed stack amortizes: one handshake, then AES-NI GCM over
every record: 10.6 GB/s raw, ~833 MiB/s end-to-end echo on loopback. t3s
cannot amortize: every payload byte consumes pad (one-time by definition), and
every frame pays a full universal-hash MAC. So t3s's end-to-end rate is
MAC-bound at ~31-37 MB/s across sessions (the arithmetic and the measurement
agree: 2 × 65486 B
of WC-MAC per round trip at ~136 MiB/s ⇒ ~0.9 ms ⇒ 31-37 MB/s). Two things are
NOT the bottleneck and should not be conflated in the paper: the XOR encryptor
(15.7-24.3 GiB/s, parity-or-faster vs AES-NI, exactly 29 §2's corrected
parity claim) and pad I/O (in-memory here; disk-backed tape supply is a
different cost class, see dispersal rows in docs/benchmarks.md). The
authenticator is where t3s's unconditional floor is priced: ~30-70× per byte
vs hardware AEAD. If the corpus ever wants bulk parity with AES-NI, the lever
is a hardware-friendlier (still unconditional) authenticator, an open design
seam, not a claim.

**Wire.** t3s's 30 B/frame (v1) is size-independent; TLS's 22 B/record
scales with record count. TLS wins small payloads, t3s wins large ones
(crossover at the first record split, about 16 KiB). On THIS Go stack the measured TLS overhead at
64 KiB was 110 B/direction (writer splits), so the measured gap is even
wider, but the paper should quote the RFC-minimum 88 B as TLS's floor and the
22 B constant, because other implementations do emit max-plaintext records.

**Fan-out.** No TLS row exists. t3s-groups' delivery epoch at 1000 members
costs 203 µs-6.1 ms of bookkeeping depending on harness (band across 8 runs),
membership MAC ~8.8-23.5 µs per 1000-member tag, with the n² attribution grid
as the explicitly priced opt-in. MLS remains the honest external comparator
(§6).

## 5. What the paper should claim (and exactly what it should not)

Claim, with these numbers attached:
- t3s's connection-time establishment cost is **3-10 µs of compute** (ring /
  prep-open): 30-100× below TLS resumption on the same machine, because
  establishment is a ledger open, not a negotiation; the asymmetric cost is
  moved to provisioning (quantified: 514-844 µs in-process split delivery per
  3-KDC pair; tape logistics = EXTERNAL-REQUIRED, not measurable by software).
- The bulk path is **MAC-bound at ~31-37 MB/s per core for 64 KiB-class frames**
  and pays a strict **1:1 pad-to-payload supply ratio**, the unconditional
  floor's price, quantified, with the encryptor itself at parity-or-faster vs
  AES-NI (15.7-24.3 vs 10.6 GiB/s).
- Wire overhead is 30 B/frame vs 22 B/record (wire v1): TLS wins ≤ ~16 KiB
  payloads, t3s wins above; both counted, not derived.

Do NOT claim:
- "t3s is faster than TLS", false at the record level and now measured
  directly: t3s sits about 1.55-1.8x behind Go's same-window passes at
  64 KiB on the kernel tree, and behind TLS at the record level (the
  1500 B W=8 cells sit inside each other's spread, no claim; the
  window-to-window swings are why every verdict quotes same-window
  ratios). The encryptor-level parity is
  not a speed-win argument (the
  corpus already holds this line; keep it).
- "0-RTT equivalence", the two 0-RTT rows are different objects (§4); the
  paper must carry the cost-model explanation, not a bare number table.
- Any WAN/deployment latency claim, every number here is loopback compute +
  syscall cost on one laptop; session-to-session swings of ±tens of percent
  (up to ~2×) are documented on this device.

## 6. Honest gaps and skipped legs

- **MLS comparator (OpenMLS): MEASURED.** OpenMLS 0.10.0 + draft PQ
  ciphersuites, libcrux provider, both suites reported (§5 row). The PQ suite
  0x0010 shares the TLS baseline's hybrid KEM family, so the fan-out
  comparison is apples-to-apples at the KEM layer. Not measured: MLS welcome
  processing per joiner and MLS message round-trip delivery, the commit +
  key-package rows carry the establishment comparison; flag before quoting
  beyond that scope.
- Cross-process federated span (3 KDC processes over TCP): the demo
  (`scripts/demo-federated.sh`) exercises the topology for correctness; the
  514-844 µs row is the in-process delivery-side compute. A networked
  federation row would add transport RTTs and KDC process scheduling, a
  deliberate omission, same class as the "no WAN modeling" caveat.
- Real QKD/SKG sources: the physics-span row (45-48 µs) uses the deterministic
  KeySource stand-in; a hardware driver replaces the fill cost, not the carve
  cost. deployment-readiness §2's framing unchanged.
- Dispersal rows are NOT re-measured here (the 1 GiB file-based bench needs
  2.5 GiB of temp shares; the volume sat at 2-8 GiB free this session, the
  numbers first recorded in docs/benchmarks.md stand as the proven prior run; the
  command is in run-all.sh's comment for when disk allows).
- DC-nets / committee MPC / CDN-PIR: not implemented (28 §5's gate order);
  unchanged from the readiness ledger.

## 7. Reproduce

```sh
CARGO_TARGET_DIR=<shared-target-dir>
# t3s spans/primitives (criterion) + e2e record path + baseline harnesses:
benches/compare/run-all.sh          # the full matrix, ~15 min
# individual legs:
cargo bench -p t3s-benches --bench pad_throughput -- --noplot
cargo bench -p t3s-benches --bench mac_rate        -- --noplot
cargo bench -p t3s-benches --bench handshake       -- --noplot
cargo bench -p t3s-groups  --bench fanout -- --test --nocapture
cargo bench -p t3s-benches --bench compare_e2e -- --bulk --size 65486 --total 256
cargo bench -p t3s-benches --bench compare_e2e -- --wire --size 1500
cargo bench -p t3s-benches --bench mls_fanout            # OpenMLS comparator
go run benches/compare/tls_bench.go -mode handshake -group X25519MLKEM768 -n 1500
go run benches/compare/tls_bench.go -mode bulk -suite aes128gcm -size 65536 -total 256
go run benches/compare/tls_bench.go -mode wire -group X25519MLKEM768 -size 65536
benches/compare/run-openssl-bench.sh X25519MLKEM768   # full/resume/0-RTT/bulk + openssl speed
```
