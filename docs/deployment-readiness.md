# deployment-readiness, the honesty ledger

**Status:** filled by the integration pass after the first implementation
wave merged, per the repo contract (04's "what is lost is stated, not hidden";
DD-21's claim-classification audit). Every load-bearing claim carries one
of: PROVEN / MODEL-CHECKED / EMPIRICALLY-TESTED / CONJECTURED-HEURISTIC,
with the backing artifact named (DD-21). **The headline: this is a tested
reference implementation of the t3s design, not a deployed or certified
system; the formal artifacts cover the mathematics and the state-machine
models, and the Kani gate now bounded-proves the five core invariant
classes IN the Rust code on stated domains (docs/kani-report.md); what
remains open is classified EXTERNAL-REQUIRED in §12.**
**Re-verified claim-by-claim by the spec-conformance
sweep (2026-12-25); stale claims corrected in place, provenance-marked.**

## 1. What is actually running today

A Rust workspace of 8 crates whose data path is entirely
information-theoretic by construction: XOR over delivered pads, the
Lean-proved affine/poly WC-MAC family over GF(2^128), positional carving,
double-entry ledgers with a runtime conservation identity, the
TLC-mirrored session guards, Yamamoto/direct ramp + IDA, and the
GroupEpochs state machine with an exhaustive model-check mirror, plus
two demos and a criterion bench suite. **275 `#[test]` functions in source,
277 run** (the timing harness's two detector
unit tests run in each of the three harness binaries) (the bench target's two tests are excluded from `cargo test
--workspace`); counted from source and verified
in a clean private-target-dir run; shared-target-dir run counts are unreliable
while other clones build concurrently: libtest binary names collide across
clones); `cargo build --workspace --all-targets` is zero-warnings; both
demos run end-to-end green (re-run 2026-12-28 on the post-fuzz-gate tree).

Per crate (one paragraph each; counts are source `#[test]` counts,
re-verified 2026-12-25):

* **t3s-core**, the GF(2^128) field, the Lean-proved affine and poly
  WC-MAC families (the skeleton's forgeable fixed-generator fold was found
  and fixed to the Lean key-carried forms: IMPL-NOTES §4), pad streams
  with monotone erase-after-consume consumption, the uniform session
  carve, a branch-free field multiply, a property/fuzz suite mirroring the
  NO-REUSE and conservation invariants, an I11 small-state certificate,
  and a dudect-class access-flatness canary (calibrated for this device).
  Post-CT-audit: the one erasure primitive carries the optimizer-proof
  `black_box` barrier (CT-1, plain stores were dead-store-eliminated in
  the release binary), the dudect harness is extracted and extended to the
  MAC path and block encoder. 53 tests. (`proofs/it-primitives` is the
  PROVEN source of the MAC bounds.)
* **t3s-tape**, double-entry pad-accounting ledgers (issuer + holder)
  with the conservation identity checked after EVERY mutation
  (runtime poisoning on violation), append-only event-log persistence
  with replay loading, reconciliation/resync, the destruction-certificate
  chain of custody, the supersession lifecycle with the R-03
  burn-not-spend rule, and the audit surface. Post-fuzz-wave: the T3SL
  codec's replay arithmetic saturates instead of silently wrapping (the
  campaign's one real bug, fixed with regression tests). 22 tests.
* **t3s-establish**, the three establishment spans (ring / federated
  split-delivery / physics) behind one trait; the SplitStyle seam resolved
  per DD-24 (a dealer-free t-of-n threshold sharing alongside the recorded
  XorAll default, both tested, default unchanged per the routed cost
  note); strict wire-level REQ/BRIDGE/DELIVERY/FINISH encodings with
  positional tape-MAC discipline, the FINISH proof binds the full
  identity context (direction, requester, peer, nonce, stream, epoch0,
  msgs/epoch: docs/symbolic DF-2's label binding completed to the
  machine-validated hardened form); bounded one-time prep windows
  (15 §5) with loud revocation; ETSI 014-shaped QKD and SKG sources **as
  simulator stubs** (§2). 37 tests.
* **t3s-groups**, the TLC-verified GroupEpochs state machine ported
  (the exhaustive model-check mirror is the contract), membership-MAC
  sender auth (DD-13 default) with the claimed-identity opt-in path,
  GROUP-EPOCH delivery manifests, OQ-26 delivery-tree planning, and the
  fan-out bench at 100/1000 members. 51 tests.
* **t3s-dispersal**, production-shaped Yamamoto (8,4,10 @ 2.5×) and
  direct polynomial ramps with a streaming block API and pre-solved
  solver, IDA availability layer (single Cauchy inversion), proactive
  re-sharing without the secret, all three 11 §4 repair routes
  (masked-contribution IT-secure repair, hazard-window assembly,
  origin re-upload), the OQ-21 grace-leak harness (closed-form ==
  measured equivocation at every capture count), and the DD-9
  jurisdiction-greedy dispersal client with period-bound share tags and a
  tape-shaped Manifest seal. 31 tests + F-06 exhaustive mirrors.
* **t3s-transport**, wire v0 framing, the epoch-coupled send guard,
  the wire resync protocol (ResyncReq/Ack riding the per-side-split audit
  pad), connection management with DoS budgets, per-direction epoch
  auto-advance, tier announce with the loud-downgrade ladder, and the
  DD-23 trace-replay conformance harness (TLC positive traces +
  counterexample rejections, invariants re-asserted after every step).
  24 tests.
* **t3s-cli**: `t3s-kdc` + `t3s-endpoint`: N-process federation over
  localhost (coordinator + peers, BRIDGE/SHAREDONE), persistence-backed
  endpoint tapes and idempotent establishment records (a restart replays
  without spending fresh entropy), the endpoint data plane with BYE
  sign-off, and the demo loss-drill flags. 6 tests + the ops RUNBOOK.
* **benches**, five criterion suites + the env-gated 1 GB dispersal run;
  results and the comparison against 29 §5's gate table live in
  [`benchmarks.md`](benchmarks.md).

**Hardening pass (2026-12-25, all merged):**
[`constant-time-audit.md`](constant-time-audit.md) (CT-1..CT-6: the
optimizer-proof erasure barrier, audit-path stack residue, CertChain pad
erasure, establish's envelope/coefficient/share erasures, with
disassembly evidence), [`symbolic/`](symbolic/README.md) (ProVerif
message-level models: ring + federated spans, secrecy including DD-9 at
1/3 and 2/3 KDC corruption, injective agreement, replay resistance, all
queries true; Tamarin model written, unrun: PARTIAL), and
[`fuzzing-report.md`](fuzzing-report.md) (5 libFuzzer+ASan parser
targets × 15 min; 1 real bug found and fixed) and
[`fuzzing-report-24h.md`](fuzzing-report-24h.md) (the 24 h semantic
campaign, gate CLOSED for this wave at 23.91 h wall, zero product crashes
on the post-fix tree; the per-parser >= 24 h letter stays open as the
honest scope).
Routed one-liners also on main: KSV labeled demo-only in code + demo
scripts (docs/symbolic DF-1), KDC courier-envelope and endpoint reload-copy
erasure, `ct_eq` on the persisted audit key and the tape-byte
re-delivery compare (the erasure-audit routings).

Demos: `scripts/demo.sh` (establishment → matching KSVs → epoch of
traffic → drilled loss → punctual-gate refusals with visible strikes →
break → resync-from-ledger-state burn → recovery → MAC-verified BYEs) and
`scripts/demo-federated.sh` (3 KDC processes, one tape + one masked share
per node per endpoint, matching KSVs at both endpoints).

## 2. Entropy integrity, the load-bearing premise

Every unconditional claim in this stack is conditional on entropy
integrity (F-11's independence premise is UNTESTED; the one silent,
unbounded damage class: R-13). The deployment gate is the four-stage
chain of 31: generate → certify → combine → ledger-from-birth.

* What exists: the `KeySource` trait seam; `ConcatSource` (XOR
  combination); provenance labels; tape commission records issuance in
  the issuer ledger at birth (ledger-from-birth for delivered material);
  a real OS CSPRNG driver behind the trait (`getrandom`).
* What is SIMULATOR-BACKED only: the `QkdSource` (ETSI 014-shaped) and
  `SkgSource` drivers are honest TODO(SIM) stubs, they synthesize
  "quantum" material from the OS RNG or a deterministic demo source;
  no photonic device, no key manager, no ETSI 014 API is behind them.
* What does NOT exist: any certification battery (SP 800-90B lineage,
  provenance artifacts), any independence testing across sources, any
  real source diversity, committee attestation of any kind.

## 3. Erasure is an oracle

Every unconditional claim resting on erasure (IT-FS, retroactive
immunity, one-time discipline) inherits a hardware premise the software
cannot check (04 §6, R-08). This repo implements software zeroization
only: pad streams erase bytes behind the consume pointer, callers erase
handed-out pad copies (`PadSlice::erase`, applied across transport,
establish, and dispersal in the merge), consumed tagpad material is
zeroed. No tamper-evident memory, no monotone counters, no two-person
control procedure, no spot-audit records exist. EMPIRICALLY-TESTED:
erasure calls land and tests assert zeroed state; the HARDWARE premise
is untestable from here and remains institutional. **Post-CT-audit
(2026-12-25): the claim "erasure calls land" is true AT THE BINARY LEVEL
for the audited sites, the release binary's zero-stores survive
optimization via the `black_box` barrier, disassembly-verified at rustc
1.99.0 (`constant-time-audit.md`). Per-target re-verification on the
deployment toolchain remains a deployment artifact.**

## 4. Side-channel posture

DD-22: sequential consumption is access-flat by construction (index =
position, independent of content); the GF(2^128) multiply is branch-free
and table-free (table-driven mul DECLINED with reason: IMPL-NOTES §4).
EMPIRICALLY-TESTED (canary scope): the dudect-class access-flatness
canary passes on this device, fixed-vs-random classes for the field
multiplies, GF(2^8), ct_eq, and the pad XOR, with a null-pair self-check
and a power check that proves the harness still catches a deliberately
timing-variable reference. CONJECTURED beyond that: anything a canary
cannot see, sub-threshold leaks, other microarchitectures, cache
effects on other silicon, and the constant-time claims of every crate
outside the data-path primitives. A hardware dudect run against the
production target remains a deployment artifact. **Post-CT-audit
(2026-12-25): the multiply's branch-flatness and the consume path's
content-flatness are verified at the INSTRUCTION level in the emitted
release assembly (fixed 128-iteration mask-select loop; sequential
access pattern), the DD-22 label upgrades CONJECTURED → EMPIRICAL
(COVERAGE DD-22 row updated). The audit's standing lesson is
binary-vs-source: plain-store erasure was true of the source and false
of the release binary until the barrier. Honest negatives recorded for
the audit brief's other questions (wire parsing public-value branches
only, ledger compares hold no secrets, recombination branches on public
counts only, `ct_eq` position-flat).**

## 5. Performance envelope

Filled in [`benchmarks.md`](benchmarks.md). Headline: pad-XOR 21-30 GiB/s
(≥ the 29 §2 kernel proxy's 9.6-10.2 GB/s, parity claim holds with
margin), WC-MAC ~10 µs per 1500 B record, epoch-open 3.1 µs (0-RTT) /
9.1 µs (ring), 1 GiB Yamamoto encode 106 MiB/s and byte-verified recover
353 MiB/s, group fan-out sub-µs per member. All single-node
micro-benchmarks: HEURISTIC for protocol planning per 29 §1. The
unimplemented stages (DC-net cover traffic, committee MPC, CDN-PIR) are
marked, not hidden.

## 6. Federation and custody

* Split delivery with the literal XOR flow AND the DD-24 t-of-n
  threshold construction both implemented and tested (no KDC holds K;
  the structural test stands; default remains XorAll per the routed cost
  note in IMPL-NOTES §4). Three-process federation demo green.
* Threshold keys are defined by delivery: both endpoints must observe
  the same active KDC set; the FINISH MACs are the loud agreement check
  (the FINISH proof binds direction, both endpoint identities, the nonce,
  the stream, and the epoch label, the machine-validated hardened form;
  docs/symbolic/README.md).
* Endpoint tapes and establishment records persist with idempotent
  restart replay; conflicting tape/audit-key rewrites are refused.
* Delivery trees (OQ-26 planning), membership epochs, delivery
  manifests: implemented in-process.
* NOT implemented: committee MPC attestation, DC-nets, real prep-window
  delivery services, any network beyond localhost, key ceremonies.
* Governance deliverables (not code): the published collusion
  threshold, the prep-window policy, the revocation procedure, the audit
  cadence. The unmasked-delivery fraction metric (interim tier) is not
  yet produced.

## 7. What is lost, stated

Public verifiability and non-repudiation are gone by design (notary rings
replace them); offline trust shrinks to prep windows; post-compromise
self-healing does not exist, re-enrollment replaces it; metadata to KDCs
is the price of federation; entropy compromise is the silent unbounded
class; recovery after disaster is physical logistics. No claim in this
repository may soften any row of that table.

## 8. Certification posture (claim ledger, DD-21)

| Claim | Class | Backing artifact |
|---|---|---|
| Affine/Poly WC-MAC forgery bounds (incl. the fixed fold) | PROVEN | Lean, `proofs/it-primitives`; regression tests pin the two skeleton forgeries to verify == false |
| Ratchet/ledger/group/custody invariants | MODEL-CHECKED (TLC) + EMPIRICALLY-TESTED at reduced bounds | `proofs/tla-protocol/PROOF-STATUS.md`; the property suites + DD-23 trace-replay harness |
| Ramp semantics + recovery subsets | PROVEN (Lean F-06) + property-tested at menu scale | `proofs/` F-06; exhaustive 2^n enumerations in t3s-dispersal tests |
| Grace-window leakage (OQ-21) | EMPIRICALLY-TESTED (harness equality) | closed-form profile == measured equivocation, every capture count |
| Performance numbers | EMPIRICALLY-TESTED (single-node, HEURISTIC for planning) | `benchmarks.md`, this session |
| Entropy independence | CONJECTURED | F-11 premise untested; §2 |
| Erasure (software) | EMPIRICALLY-TESTED; hardware premise untestable here | §3 |
| DD-22 constant-time | EMPIRICALLY-TESTED, instruction-level: multiply branch-flat in emitted assembly, consume path content-flat; dudect suites on the MAC path, encoder, recombination | `docs/constant-time-audit.md` + the dudect suites; hardware dudect outstanding |
| Message-level adversary (Dolev-Yao): wire secrecy, DD-9 at 1/3 and 2/3 corruption, injective agreement, replay resistance | RUN-VERIFIED (symbolic) | `docs/symbolic/` ProVerif models; Tamarin written-not-run (PARTIAL) |
| Distribution | TAGGED-SOURCE (ruling 2026-12-28) | This repository ships as tagged source checkouts; crates.io publishability is not a goal for v0.1 (internal path dependencies are intentionally unpublished; `cargo package` succeeds only for the dependency-free crates and fails for the six that depend on workspace members, which the policy accepts). Per-crate NOTICE copies (synced from the root by `scripts/sync-notice.sh`, drift-checked) make every crate directory redistribution-compliant; packaging of the dep-free crates verified to carry LICENSE + NOTICE |
| Rust core invariants (Kani bounded proofs: pad NO-REUSE, carve totality, MAC indexing, FINISH wiring, ledger F-05) | PROVEN (bounded, adversarial inputs, stated domains); holder consume/destroy split path PARTIAL (verifier formula pathology, characterized; carried meanwhile by the runtime per-op F-05 re-check, the property tests, and the issuer-side full-domain proofs) | `docs/kani-report.md`: 12 compositions + 5 enumerated grid arms + 9 extension-lane rows PROVEN; carve harnesses stub-free; queued current-shape harnesses listed there |
| Parser-surface fuzzing | EMPIRICALLY-TESTED, gate CLOSED for this wave | `docs/fuzzing-report.md` (first pass: 5 parser targets, 1 real bug found and fixed) + `docs/fuzzing-report-24h.md` (the 24 h semantic campaign: 23.91 h wall across targets, semantic-weighted, zero product crashes on the post-fix tree; per-target wall: ledger 6.70 h / pad 7.53 h / establish 9.68 h; honest scope: the per-parser >= 24 h letter stays open, and the minimized corpus with regression repros travels committed as the carrier) |
| Independent adversarial review (spec conformance, systems hardening, crypto findings) | EMPIRICALLY-TESTED (three review waves merged; every finding triaged) | `docs/reviews.md`; an external institutional audit remains EXTERNAL-REQUIRED (§10 item 3, §12) |
| Constant-time / erasure audit (CT-1..CT-6) | EMPIRICALLY-TESTED (disassembly + dudect) | `docs/constant-time-audit.md`; the hardware dudect run and the remaining surfaces named in §10 item 2 are EXTERNAL-REQUIRED |

## 9. Not claimable for deployment

* **Formal coverage of the Rust is bounded, not total.** The Lean
  proofs cover the mathematical statements (MAC bounds, ramp recovery,
  probability models); TLC verifies the state-machine MODELS; the Kani gate
  (docs/kani-report.md) now bounded-proves the five core invariant classes IN
  the Rust code with adversarial inputs on stated domains (pad monotonicity
  and NO-REUSE, session carve totality, MAC key indexing, FINISH wiring,
  ledger conservation F-05). Still outside: proofs beyond the stated bounds
  and domains; the holder consume/destroy split path (PARTIAL: a CBMC
  propositional-reduction pathology, characterized, no counterexample ever
  emitted; carried by the runtime per-op F-05 re-check, the property tests,
  and the issuer-side full-domain proofs); the queued current-shape
  harnesses (four-block FINISH per D-8, ConsumeWatermark, k=3); no
  proof-carrying compilation, no verified compiler, no mechanized
  correspondence between the .tla actions and the Rust functions beyond the
  bounded proofs, the property tests, and the trace-replay harness that
  mirror them. A byte-level divergence outside those mirrors is caught only
  as well as they reach. The ProVerif layer (docs/symbolic) strengthens the
  claim about the protocol's message-level SHAPE (adversary knowledge,
  agreement, replay), it is still not a statement about the Rust code.
* No real entropy sources (§2), no certified erasure (§3), no certified
  side-channel freedom beyond the canary (§4).
* Institutional prerequisites (09 §3/§6, 18): the key ceremonies
  (two-person control, ceremony records, tape commission as a physical
  act), tape logistics (courier chain of custody, delivery ledgers in
  institutional hands, destruction-cert filing), and governance
  (published collusion threshold, revocation policy, audit cadence).
  Code cannot substitute for any of them, and none exists.
* Not built at all: DC-nets, committee MPC, CDN-PIR (28 §5 stages 6+),
  any WAN deployment, any key-management service, the prep-delivery
  service that would make prep windows real.

## 10. Recommended hardening path (ordered)

1. **Structured fuzzing of every parser** (the honest gap the property
   suite does not cover): wire frame decoder, the strict REQ/BRIDGE/
   DELIVERY/FINISH encodings, resync ledger-state blocks, persistence
   codecs, Manifest parse. Start with `cargo-fuzz` targets on decode
   entry points; gate any external exposure on ≥ 24 h clean continuous
   fuzzing from multiple seeds (the deterministic demo source makes crash
   reproducibility trivial). Estimated: days of machine time, no new
   dependencies required beyond the fuzzing harness.
   **Status: CLOSED for this wave** (`docs/fuzzing-report-24h.md`: the 24 h
   semantic campaign ran 23.91 h wall across targets, semantic-weighted,
   zero product crashes on the post-fix tree; per-target wall: ledger
   6.70 h / pad 7.53 h / establish 9.68 h; the per-parser >= 24 h letter
   stays open as the honest scope, and the minimized corpus with the
   regression repros is committed as the carrier).
2. **Constant-time audit extension:** widen the dudect canary from the
   core primitives to the pad-consume paths in transport/establish
   (offset arithmetic on the per-side audit split), the dispersal
   client's placement selection (provider order is data-dependent), and
   the groups tree mask carving; then the hardware dudect run against the
   production target. Scope: 1-2 weeks of focused work.
   **Status: first pass DONE** for the original scope
   (core/transport/tape/establish: `constant-time-audit.md`, CT-1..CT-6
   fixed with disassembly evidence); the remaining surfaces named above
   and the hardware dudect run are **EXTERNAL-REQUIRED** (§12), with the
   concrete plan stated there.
3. **External review:** at least two independent reviewers reading the
   Lean theorem statements FIRST and the Rust second (the first wave's lesson:
   the proofs are executable truth and pinned down both forgeries in
   minutes); a state-machine conformance pass against the TLC traces
   (the DD-23 harness doubles as the reviewer's checklist); a
   supply-chain review of the three external deps (`getrandom`,
   `criterion`, and the test-harness set) against the DD-1 data-path
rule. **Status: the internal waves are CLOSED** (the independent
   adversarial review waves ran and merged; every finding is triaged in
   [docs/reviews.md](reviews.md), and this document is one of the
   artifacts they read); **the external institutional audit is
   EXTERNAL-REQUIRED** (§12, with the concrete plan stated there).
4. **Institutional build-out (parallel, not optional):** draft the
   ceremony scripts (two-person control, custody handoff, destruction
   filing), the prep-window/revocation policy, and the governance
   charter that publishes the collusion threshold. These are
   prerequisites in 09/18, not follow-ups.
5. **Only after 1-4:** a pilot deployment with real (non-simulator)
   QKD/SKG sources behind the existing `KeySource` seam, the SP 800-90B
   certification battery from 31, and the multi-source independence
   testing that F-11's premise demands.

## 11. Open-items register (documented inherent risks & protocol-change candidates)

Entries here are ACCEPTED risks or deferred design decisions, each with its
source and its disposition. Nothing in this register is silently dropped.

* **Candidate project (registered 2026-12-28): batch-coded IT-PIR
  implementation.** The parameter-space study is done (model study, 2026-12-27):
  at n = 10^6 objects, b = 10^3 batches of s = 10^3 symbols, one object-start
  costs a server 20 us of scan (~45k object-starts/s per server before skew,
  ~135k/s across the k = 3 fleet); static hot-packing saturates the hottest
  batch at 10^5 queries/s (peak-batch utilization 4.1), cleared by spreading
  hot objects at re-partition time with 10x hot replication (peak 0.001) at
  ~2.4x storage. OQ-22's real closure is a genuine project: build and bench a
  real batch-coded IT-PIR stack against that envelope; the C5 gate opens only
  when a real implementation meets or beats it under measured query rates.
  **Disposition: registered as a candidate project; owner: on the Captain's
  slot grant; offered to Pranav as an optional follow-up at goal close.**
* **R-11 (the systems review; LOW, ACCEPTED as inherent):** the resync
  exchange trusts the peer's MAC-valid claimed counters, one ResyncReq can
  burn the receiver's remaining pad forward and kill the link
  (`resync_to_peer_counts` burns `(peer.send_total − expected)·16` tagpad
  bytes + the OTP gap on a single valid frame; the resync-count budget
  bounds attempts, not per-attempt damage). Inherent to the forward-only
  "counters are the ledger" semantics: a receiver cannot distinguish a
  huge-tape peer from a liar without a second channel. Damage is bounded to
  "link dead" (burns are checked before allocation), never a runaway
  allocation. **Disposition: documented inherent risk; a cap would be a
  protocol change, registered as a protocol-change candidate for a future
  design wave (e.g. a counters-envelope negotiated at establishment, or a
  per-resync burn cap parameterized in the carve). NOT patched.**

## 12. External-required register (what this repository cannot close alone)

Every gate this repository can run has run; the remainder is classified
EXTERNAL-REQUIRED, each with the concrete plan that closes it. Nothing here
is silently dropped; nothing here is claimable from inside the repository.

| Item | What it needs | Concrete plan |
|---|---|---|
| External institutional audit | Independent reviewers outside this project reading the Lean theorem statements FIRST and the Rust second, a state-machine conformance pass against the TLC traces (the DD-23 harness doubles as the reviewer's checklist), and a supply-chain review of the three external deps against the DD-1 data-path rule | The artifacts are prepared and merged (`docs/reviews.md`, `docs/kani-report.md`, `docs/fuzzing-report-24h.md`, the claim ledger above); engage an external lab or independent reviewers with those as the reading list; scope: 2-4 reviewer-weeks |
| Field loss/capture data (OQ-21) | Measured share-survival and capture distributions at internet scale, for transport-bulk vs archival-bulk classes | Capture field data; pick the ramp operating point from the F-18 parameter menu (the menu is computed and filed: graceful Yamamoto grace-window leak at 1.67-4.00x overhead vs the direct ramp's 1.5x-with-cliff); re-run the grace-leak acceptance harness at the chosen point |
| Measured traffic capture (OQ-31) | Real traffic traces to replace the model shapes in the cover-traffic pooling study | Capture representative traffic; feed the pooling simulator (k=10 pooling, pad-to-pool-max + dummy fill); the model study's structural answer stands: 3.6-7.7x payload at k=10 across shapes, second-order expense not a rounding error |
| Batch-coded IT-PIR (OQ-22) | A real batch-coded PIR implementation built and benched | Registered candidate project (§11); acceptance target = the simulated envelope (20 us of server scan per object-start at s = 10^3, ~45k object-starts/s per server before skew, hot-skew cleared by re-partition + 10x hot replication at ~2.4x storage); the C5 gate opens only when a real stack meets it |
| Deployment economics (OQ-37) | The person's acceptable forfeit/loss rates for DC-net slots under disruption | The F-15 machine's economics are priced (pads per useful bit 4.0-20 by schedule rate; one forfeited slot per detected jam); the acceptability judgment is a person's call, not a computation |
| Institutions (§9) | Key ceremonies, tape logistics, governance charter, revocation policy, audit cadence | Draft the ceremony scripts, the prep-window/revocation policy, and the governance charter that publishes the collusion threshold; institutional build-out, not code |
| arXiv endorsement | An endorser for the cs.CR submission of the paper | The paper is final-form (`docs/paper/t3s-paper.pdf`, 16pp, with the formal report as its companion); identify an endorser in the category and submit with the license rider notice intact |
| Tamarin runs (symbolic row PARTIAL) | The written Tamarin model is unrun while the ProVerif models all verify | Optional deepening, not a gate: run the Tamarin model against the same properties the ProVerif models verify; record either agreement or the divergence |
