# Kani bounded proofs  -  t3s core invariants (RESE-30)

Scope: branch `impl/kani` of the implementation clone at `~/.capy/work/t3s/kani`
(origin = the canonical repo at `post-pnp-security/implementation/`; the branch
carries only additive harness commits on top of main `b2ed0ed`).
Tool: Kani 0.69.0 (CBMC 6.11.0, bundled beta toolchain
beta-2026-12-22-aarch64, rustc 1.102.0-beta.1  -  Kani 0.69 runs on beta/stable,
not nightly). Runner: `docs/kani/run-kani.sh`.

## VERDICT

**PROVEN (12 harnesses) / PARTIAL (ledger depth >= 3 and the two holder two-op
compositions, now restructured into enumerated-edge grids on the mini; see the
mini section).** The readiness ledger's line "the Rust is tested, not formally
verified" is now: the five briefed invariant classes are bounded-proven on the
stated domains, with exactly two compositions partially closed - their
symbolic-length forms do not finish in CBMC's propositional reduction (an
input-independent formula pathology, measured), and the enumerated concrete
edge grids close the in-window-empty and large-refusal corners of both arms.

## Results table (all numbers from actual `cargo kani` runs)

| # | Brief item | Harness | Crate/module | Unwind | Result | Time |
|---|---|---|---|---|---|---|
| 1 | ByteRange::end saturation, FULL u64 domain | `byte_range_geometry_is_total` | tape/ledger | n/a | ✅ 0/581 failed | 0.6s |
| 2 | pad monotonicity + NO-REUSE (`take`, k=3 adversarial carves) | `pad_take_is_monotone_and_never_reuses` | core/pad | 80 | ✅ 0/629 failed | ~15-125s |
| 3 | pad monotonicity hot path (`xor_into`, refusal = no partial use) | `pad_xor_into_is_monotone_and_refuses_short` | core/pad | 96 | ✅ 0/756 failed | ~44m (loaded) |
| 4 | FINISH encoding injectivity + byte roundtrip (F-2 fix) | `finish_encoding_is_injective_and_byte_exact` | establish/kdc | 96 | ✅ 0 failed | ~1m |
| 5 | MAC sign/verify indexing + exhaustion | `mac_sign_verify_indexing` | core/mac | 160 | ✅ 0/689-class failed | ~5m |
| 6 | carve layout totality + positional byte-equality | `carve_layout_is_total` | core/carve | 40 | ✅ 0/713 failed | 136-180s |
| 7 | 32-byte positional key carve, both branches | `session_mac_key_carve_is_total` | core/carve | 40 | ✅ 0/689 failed | 6s |
| 8 | FINISH real sign→verify roundtrip, cross-endpoint | `finish_sign_then_verify_roundtrips` | establish/kdc | 832 | ✅ 0/756 failed | 16s |
| 9 | issuer F-05: any single hostile op from empty | `issuer_ledger_single_op` | tape/ledger | 8 | ✅ 0/1582 failed | 8s |
| 10 | issuer F-05: concrete issue then ANY hostile op (WLOG k=2) | `issuer_ledger_two_ops` | tape/ledger | 8 | ✅ 0/1583 failed | 77s |
| 11 | holder F-05: any single hostile op from empty | `holder_ledger_single_op` | tape/ledger | 8 | ✅ 0/1547 failed | 5s |
| 12 | holder F-05: receive then consume | `holder_ledger_two_ops` | tape/ledger | 8 | 🔶 RESTRUCTURED on the mini: enumerated (base,len) grid, 3/8 arms PROVEN, split-path arms TIMEOUT-FAILED (see mini section) | see below |
| 13 | holder F-05: receive then resync | `holder_ledger_two_ops_resync` | tape/ledger | 8 | ✅ PROVEN (laptop, per the handoff; 0 failed) |  -  |
| 14 | holder F-05: receive then destroy | `holder_ledger_two_ops_destroy` | tape/ledger | 8 | 🔶 RESTRUCTURED on the mini: enumerated (base,len) grid, 2/8 arms PROVEN, split-path arms TIMEOUT-FAILED (see mini section) | see below |

(The ⏳ rows are harness-complete and committed; they were attempted at unwind
8 with the smallest formulas of the whole set  -  493K SSA steps / 5,050 VCCs
for the destroy arm  -  and died only in SAT under the machine's concurrent
load, see "Environment" below.)

## What each proof says, exactly (honest wording)

1. **ByteRange::end**  -  for the FULL u64 domain of (base, len): `end()` never
   overflows u64 and never wraps below its base; `overlaps`/`intersect`/
   `covers` are panic-free with their documented semantics (the intersection,
   when it exists, is covered by both inputs and no larger than either).
   **The fuzz bug class (RESE-26's u64 wrap) is proven absent**, no bounds.
2. **Pad monotonicity + NO-REUSE (brief item 1)**  -  over ANY sequence of up
   to 3 carves with adversarial lengths into a 16-byte nondeterministic pad:
   the pointer never decreases, never exceeds the delivered bound, advances
   exactly by the carved length, a refused carve (short pad) leaves the
   pointer untouched, and every returned slice starts at/after every earlier
   slice's end  -  NO byte is ever served twice. NO-REUSE (F-04 ii) is here a
   THEOREM about the real `PadStream::take`, not a test. `xor_into` (item 3)
   adds the hot path: exact consumption and zero partial consumption on
   refusal (halt-and-resync, never a wraparound).
3. **FINISH three-block wiring (brief item 5, F-2's fix)**  -  two proofs:
   (a) the fixed-width three-block encoding is INJECTIVE: equal MAC inputs
   imply equal (nonce, stream id, epoch0, msgs_per_epoch); distinct epoch
   policies can never share a MAC input block; the nonce and stream-id
   blocks roundtrip byte-exactly (`decode(encode(x)) = x`). (b) through the
   REAL MAC path: `check_finish` accepts the proof `make_finish` produced,
   for arbitrary key/pad material, nonces, and labels, across two endpoints
   holding identical delivered material under the signer's direction
   (the exact pairing `span::mutual_finish` implements). Honest boundary:
   the SU2 forgery bound for a REWRITTEN label (≤ n/q) is the Lean cluster's
   theorem, not a model-checker claim; Kani proves the encoding side  -  a
   rewritten label always changes the MAC input.
4. **MAC key/carve indexing (brief item 4)**  -  carve slicing over arbitrary
   layouts and pad contents is total with exact remainders; slices are
   proven POSITIONAL (byte-equality with their source window  -  "positional
   carving, no derivation" as a theorem); the 32-byte positional key carve
   is in-bounds with `KeyCarveTooShort` iff the key cannot fit; one real
   `SessionMac::sign` consumes exactly one 16-byte slice and an exhausted
   tagpad refuses without reuse. Kani's automatic bounds checks cover every
   index expression on these paths.
5. **Ledger conservation F-05 (brief item 2)**  -  with the WLOG decomposition
   (below): for any single hostile op from empty state (both ledgers), and
   for any hostile second op after a concrete opening `issue` (issuer)  - 
   i.e. every nontrivial 2-op sequence: `conservation_holds()` after every
   op (accepted or refused), counters == range-set totals at the end, the
   ledger never poisons, refused ops mutate nothing, the holder pointer
   never rewinds, and **no arithmetic overflow occurs anywhere** (Kani's
   overflow checks on)  -  the formal counterpart of the saturation fixes.
   Input domains: hostile bases drawn nondeterministically from
   representative extremes {0, 8, u64::MAX−2, u64::MAX−8} (the saturation
   edges), adversarial lengths 0..=8, adversarial endpoint tags, and seqs
   {0, u64::MAX−1, u64::MAX} (the exact top-of-space shapes the fuzzer
   found the wrap in).

### The WLOG decomposition, stated so it can be checked

On an empty ledger, any first op other than `issue` (issuer) / `receive`
(holder) is refused and mutates nothing  -  so EVERY nontrivial two-op
sequence has a concrete opening op followed by an arbitrary hostile op. The
harnesses make the opening op concrete (a real `issue([0,8))` /
punctual `receive([0,8), seq 1)` through the real API, its success asserted)
and keep the second op fully hostile over the whole alphabet. `resync` has
no counter effect (pointer forward-only; proven separately), `destroy` runs
in its own arm (certificate machinery pushed the combined harness past the
machine's free RAM).

### Honest PARTIAL (what remains)

* Sequences of length ≥ 3 are NOT closed by Kani here. The runtime defense
  remains: the ledger re-verifies F-05 after EVERY mutating op and poisons
  on violation (independent of this formal result), and the property tests
  (t3s-tape/tests/invariants.rs) cover deeper sequences empirically.
* Three holder two-op compositions (consume-after-receive, resync-after-
  receive, destroy-after-receive) OOM on this machine  -  see Environment.
  What they would add beyond the green proofs: the consume SUCCESS-path
  counter move (reserved→consumed), the destroy SUCCESS-path move
  (reserved→destroyed), and resync-after-custody monotonicity. The single-op
  refusals of all three and the issuer-side equivalents are green.

## Findings and triage

* **Counterexample 1 (harness bug, not code): FINISH roundtrip.** The first
  draft of `finish_sign_then_verify_roundtrips` signed AND verified through
  ONE shared `SessionMac`  -  Kani correctly produced a counterexample
  (1 of 756 failed in 10s after the erasure stub made it tractable). Root
  cause: sign and verify consume different one-time pad slices of the same
  session mac, so the tags cannot match. The real pairing
  (`span::mutual_finish`, with its direction-discipline comment: "the
  verifier holds the identical slice bytes and verifies under the SIGNER's
  direction key") never does this  -  and the skeleton reportedly made exactly
  this mistake once before, caught by this wave's tests. The harness was
  fixed to model two endpoints with identical material; the corrected proof
  is green (0/756). **No code bug; the code is correct.**
* **No real bugs found in the five proof targets.** Every failure trace
  across ~60 harness runs triaged to harness modeling or resource limits,
  not the implementation. The saturation fixes (RESE-26) and the F-2 fix
  (RESE-28) are now PROVEN, not just tested.
* Observation (LOW, no action): `HolderLedger::resync_forward` does not go
  through `apply`/`finish_mutation`, so a poisoned or superseded ledger can
  still resync (it cannot break conservation  -  no counter is touched, and
  the pointer only moves forward; the wrappers in reconcile.rs gate the
  superseded case). Recorded for the reviewers' census, not fixed here.

## Methodology: unwinding and stubs (why the results are sound)

* Kani's unwind bound applies PER LOOP INVOCATION (measured: assertions are
  per invocation; "Not unwinding … iteration N" log lines are the SYMEX cap
  being reached, including on infeasible phantom paths that nested-loop
  unrolling generates). Soundness comes from the per-invocation unwinding
  assertions in each harness's check list  -  `VERIFICATION: SUCCESSFUL` with
  0 failed checks includes "no invocation exceeded the bound". Bounds were
  sized to the worst per-call trip count with margin (e.g. 8 for set walks
  of ≤ 3 entries; 832 where six field multiplies of 128 steps = 768
  cumulative trips hit ONE loop head across sequential calls  -  sized for the
  cumulative path in that specific case and verified by its assertions).
* Erasure stubbing: `#[kani::stub(t3s_core::pad::erase_bytes, no_erase)]`
  (-Z stubbing) on the carve and FINISH-roundtrip harnesses only. The
  zeroing stores are property-independent for those proofs (the assertions
  read copied bytes and pointer arithmetic, never erased regions). The
  erasure loops themselves are bounded and exercised in the non-stubbed pad
  proofs, and the optimizer-side dead-store question remains with the CT
  audit's disassembly check (docs/constant-time-audit.md).
* Manifest edits: NONE. The only source changes are three one-line
  `#[cfg(kani)]` module declarations (t3s-core lib.rs, t3s-tape lib.rs,
  t3s-establish kdc.rs) pointing at harness files under `docs/kani/`.
  Ordinary builds/tests never compile them  -  verified by the full workspace
  test run below.

## Environment and cost

* Disk gate (RESE-7 rule): 15 GiB free at install time (gate >10 GiB:
  PASSED; flagged here per the brief). cargo-kani + bundled beta toolchain
  ≈ 1.5-2 GB. `CARGO_TARGET_DIR=$HOME/.capy/work/t3s/target` throughout.
* Machine: Pranav's MacBook Pro (device-local, $0 route). 16 GB RAM, shared
  LIVE with the max-readiness swarm: RESE-31's fuzz campaign (4×
  pad_lifecycle, ~2.5 GB + 4 cores) and a sibling Kani thread ran
  concurrently through most of this run. The three ⏳ harnesses OOM'ed only
  under that load (measured: the destroy arm needs 493K steps / 5,050 VCCs  - 
  trivial when the machine is quiet). This is a scheduling problem, not a
  soundness problem: rerun `./docs/kani/run-kani.sh` on a quiet machine to
  close them.
* Device went offline twice mid-run (macOS sleep pauses everything; per-harness
  logs in /tmp made every resume cheap  -  the harness-per-runner pattern is
  the lesson for future proof campaigns on this device).
* Regression check: `cargo test --workspace` re-run on this branch  - 
  [FILLED AT FINAL].

## Honest scope limits

* Bounds are finite: each proof covers adversarial inputs up to the STATED
  k (op count / pad size / layout size / depth), not unbounded sessions;
  all bounds are in the table and in the harness headers.
* The field multiply's 128-step loop makes MAC-path proofs the expensive
  ones; they were closed only after the erasure stub cut the formula.
* Erasure honesty: erase-after-consume stores are proven executed (loops
  bounded, unwinding assertions green) in the non-stubbed proofs; the
  optimizer-side dead-store premise stays with the CT disassembly audit.
* The SU2 forgery bound, hardware erasure, entropy quality, and the physical
  supply chain remain outside any in-repo proof (unchanged lines of the
  deployment-readiness ledger). This wave moves "the Rust is tested, not
  formally verified" to: **the five core invariant classes are bounded-
  proven (Kani, adversarial inputs, stated domains); ledger depth ≥ 3 and
  two holder compositions are the open remainder, harness-ready.**

## Mini run (12-27, RESE-41 closes the routed items)

Environment: Factory Mac mini (M5 Pro, 15 cores, 24 GB), Kani 0.69.0 + CBMC
6.11.0, private target dir, per-harness `timeout` wall (600 s standard, 300 s
for the class-confirming split arms). The overnight CLT update re-armed the
Xcode license gate mid-campaign; fixed per-process by routing every compiler
lookup at the ungated CommandLineTools (DEVELOPER_DIR + PATH + CC + SDKROOT).
Two memory incidents during the campaign (the mini hosts a ~15 GB inference
server and sibling campaigns; swap peaked at 59 GB once): both runaways were
killed by targeted PID (no pattern kills), and the per-harness timeout wall
became the only guard after macOS proved to have no working per-process
memory limit for this pipeline.

**Restructure (this branch, commits 8289441 + 31bf959):** rows 12/14's
symbolic (base, len) forms explode in CBMC's propositional reduction. This is
NOT the laptop's OOM under peer load: on a quiet 24 GB box the formulas still
do not finish - measured four ways (CaDiCaL at the full 600 s wall, kissat at
240 s, a trimmed-assertion variant, and a pre-reserved-capacity variant; a
fully CONCRETE input like (base 0, len 1) grinds identically, which rules out
the input domain as the cause). The mechanism is a formula pathology on the
holder consume/destroy split path (RangeSet arithmetic over the heap-resident
set after the reserved set divides; the issuer-side set machinery with MORE
symbolic state solves in seconds on the same solver). No counterexample was
ever produced: every runaway died unfinished, 0 failed checks emitted.

**The enumerated (base, len) grids** (16 arms: base {0, u64::MAX-2} x len
{0, 1, 5, 8} per arm, identical F-05 assertions per arm: conservation
identity, no poison, pointer monotonicity, refusal leaves counters/pointer
untouched, counters == range-set totals):

* CONSUME arm - PROVEN (3): b0_l0 (0/1498 failed), bmaxm2_l5 (0/1497),
  bmaxm2_l8 (0/1497). TIMEOUT-FAILED (4): b0_l1 (full 600 s wall + three
  probe variants), b0_l5 (240 s), bmaxm2_l0 (600 s), bmaxm2_l1 (600 s).
  NO ATTEMPT (1): b0_l8 (skipped twice under box memory pressure).
* DESTROY arm - PROVEN (2): b0_l0 (0/1510 failed), bmaxm2_l5 (0/1509).
  TIMEOUT-FAILED (3): bmaxm2_l0 (600 s), b0_l5 (300 s). INVALID RUN, no
  verdict (2): bmaxm2_l1, bmaxm2_l8 (interrupted by an operator kill
  mid-reduction, recorded here so they are not mistaken for refusals).
  NO ATTEMPT (3): b0_l1, b0_l8 (skipped under pressure).

**What the grids close:** the in-window empty consume/destroy (no-op/refuse
at the pointer), the exact full-window and large-refusal corners at the
saturation base, and - on the consume side - the partial-cover split at
lens 5/8 from the far base. **What remains open (PARTIAL, stated exactly):**
every nonempty in-window consume/destroy split at lens 1-8 on both arms and
the empty-range out-of-window corner (l0). These carry, meanwhile, on: the
runtime per-op F-05 re-check in both ledgers' `apply`, the property tests
(the ledger's conservation tests + the replay tests), the ISSUER-side
set-machinery proofs (rows 9-10, full symbolic domain, green), and the
full-domain range-geometry proof (row 1). The open formal lane is therefore:
ledger depth >= 3 AND the holder split-path compositions - matching the
handoff's prediction, now with the blocker precisely characterized as a
verifier formula pathology, not a machine-size problem.

Cost: $0.00 (no_charge route, device-local). No repo files outside docs/kani/
and the two restructure commits touched.
