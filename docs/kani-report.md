# Kani bounded proofs - t3s core invariants

Status: **FINAL for this wave** (both lanes merged onto the current main spine;
this file is the authoritative record of the Kani gate).

Two lanes produced these results:

- **Gate lane**: the full first campaign on the 16 GB device
  (device-local, shared LIVE with the fuzz campaign and sibling threads),
  harnesses written from scratch against the fuzz-wave state of main.
- **Extension lane**: the first campaign's harnesses ported to the
  current code shape and re-proven on the dedicated 24 GB campaign device
  (15 cores, private target dir), plus new current-shape harnesses.

Tool: Kani 0.69.0 (CBMC 6.11.0). Runner: `docs/kani/run-kani.sh`. Harness
sources live in `docs/kani/` and are wired into the three crates by one-line
`#[cfg(kani)]` module declarations; ordinary builds and tests never compile
them (verified by the full workspace runs below).

## VERDICT (final, honest)

**PROVEN: 12 compositions + 5 enumerated grid arms + 9 extension-lane rows;
carve harnesses stub-free. PARTIAL: the holder consume/destroy split path.**

- The five briefed invariant classes (pad monotonicity + NO-REUSE, session
  carve totality, MAC key indexing, FINISH encoding/roundtrip, ledger
  conservation F-05) are bounded-proven with adversarial inputs on the stated
  domains. Full detail: the results table and the per-proof wording below.
- The holder consume/destroy split path is PARTIAL with the blocker
  CHARACTERIZED, not vague: a CBMC propositional-reduction pathology on the
  split path, input-independent (a fully concrete input like (base 0, len 1)
  grinds identically), measured four ways (CaDiCaL at the full 600 s wall,
  kissat at 240 s, a trimmed-assertion variant, and a pre-reserved-capacity
  variant), with no counterexample ever emitted - every runaway died
  unfinished with 0 failed checks. This is a verifier formula pathology, not
  a machine-size problem and not a code defect. The remaining grid arms are
  NOT being ground: the honest partial is the gate result (integrator
  ruling).
- The open formal lane is carried meanwhile by three named carriers: the
  runtime per-op F-05 re-check in both ledgers' `apply` (independent of this
  formal result, poisons on violation), the property tests
  (t3s-tape/tests/invariants.rs and the ledger conservation/replay tests),
  and the issuer-side full-symbolic-domain proofs plus the full-domain
  range-geometry proof (both green).
- The extension lane's queued harnesses (the four-block full-tuple FINISH
  proofs in the full-identity D-8 form, the two ConsumeWatermark harnesses, the k=3 ledger
  pair) are documented as **not-run-at-current-shape**: committed in
  `docs/kani/`, harness-ready against the current spine, awaiting a proof
  slot. The gate lane's FINISH rows remain PROVEN at the superseded
  three-block shape (see the port notes).

## Results table - gate lane (all numbers from actual `cargo kani` runs)

| # | Brief item | Harness | Crate/module | Unwind | Result |
|---|---|---|---|---|---|
| 1 | ByteRange::end saturation, FULL u64 domain | `byte_range_geometry_is_total` | tape/ledger | n/a | PROVEN, 0/581 failed, 0.6s |
| 2 | pad monotonicity + NO-REUSE (`take`, k=3 adversarial carves) | `pad_take_is_monotone_and_never_reuses` | core/pad | 80 | PROVEN, 0/629 failed, ~15-125s |
| 3 | pad monotonicity hot path (`xor_into`, refusal = no partial use) | `pad_xor_into_is_monotone_and_refuses_short` | core/pad | 96 | PROVEN, 0/756 failed, ~44m (loaded) |
| 4 | FINISH encoding injectivity + byte roundtrip (F-2 fix) | `finish_encoding_is_injective_and_byte_exact` | establish/kdc | 96 | PROVEN, 0 failed, ~1m |
| 5 | MAC sign/verify indexing + exhaustion | `mac_sign_verify_indexing` | core/mac | 160 | PROVEN, 0/689-class failed, ~5m |
| 6 | carve layout totality + positional byte-equality | `carve_layout_is_total` | core/carve | 40 | PROVEN, 0/713 failed, 136-180s |
| 7 | 32-byte positional key carve, both branches | `session_mac_key_carve_is_total` | core/carve | 40 | PROVEN, 0/689 failed, 6s |
| 8 | FINISH real sign-then-verify roundtrip, cross-endpoint | `finish_sign_then_verify_roundtrips` | establish/kdc | 832 | PROVEN, 0/756 failed, 16s |
| 9 | issuer F-05: any single hostile op from empty | `issuer_ledger_single_op` | tape/ledger | 8 | PROVEN, 0/1582 failed, 8s |
| 10 | issuer F-05: concrete issue then ANY hostile op (WLOG k=2) | `issuer_ledger_two_ops` | tape/ledger | 8 | PROVEN, 0/1583 failed, 77s |
| 11 | holder F-05: any single hostile op from empty | `holder_ledger_single_op` | tape/ledger | 8 | PROVEN, 0/1547 failed, 5s |
| 12 | holder F-05: receive then consume | split into the enumerated grid (below) | tape/ledger | 8 | 3/8 grid arms PROVEN; split-path arms do not finish (see blocker) |
| 13 | holder F-05: receive then resync | `holder_ledger_two_ops_resync` | tape/ledger | 8 | PROVEN, 0 failed |
| 14 | holder F-05: receive then destroy | split into the enumerated grid (below) | tape/ledger | 8 | 2/8 grid arms PROVEN; split-path arms do not finish (see blocker) |

Rows 1-11 and 13 are the **12 proven compositions**.

## The enumerated (base, len) grids (split arms, rows 12/14)

16 arms: base {0, u64::MAX-2} x len {0, 1, 5, 8} per arm, identical F-05
assertions per arm (conservation identity, no poison, pointer monotonicity,
a refusal leaves counters and pointer untouched, counters == range-set
totals). Concrete constants at the semantic edges: every arithmetic
constant-folds and the formula is tiny, replacing the symbolic-length splits
whose formulas do not finish.

- CONSUME arm: PROVEN (3): b0_l0 (0/1498 failed), bmaxm2_l5 (0/1497),
  bmaxm2_l8 (0/1497). TIMEOUT-FAILED (4): b0_l1 (full 600 s wall plus three
  probe variants), b0_l5 (240 s), bmaxm2_l0 (600 s), bmaxm2_l1 (600 s).
  NO ATTEMPT (1): b0_l8 (skipped twice under box memory pressure).
- DESTROY arm: PROVEN (2): b0_l0 (0/1510 failed), bmaxm2_l5 (0/1509).
  TIMEOUT-FAILED (3): bmaxm2_l0 (600 s), b0_l5 (300 s). INVALID RUN, no
  verdict (2): bmaxm2_l1, bmaxm2_l8 (interrupted by an operator kill
  mid-reduction, recorded here so they are not mistaken for refusals).
  NO ATTEMPT (3): b0_l1, b0_l8 (skipped under pressure).

**What the grids close:** the in-window empty consume/destroy (no-op or
refuse at the pointer), the exact full-window and large-refusal corners at
the saturation base, and, on the consume side, the partial-cover split at
lens 5/8 from the far base. **What remains open (PARTIAL, stated exactly):**
every nonempty in-window consume/destroy split at lens 1-8 on both arms and
the empty-range out-of-window corner (l0). The named carriers above carry
these in the meantime.

## Results table - extension lane (9 proven, current shape, campaign device)

| # | Harness | Crate/module | Unwind | Result |
|---|---|---|---|---|
| 1 | `pad_take_is_monotone_and_never_reuses` | core/pad | 80 | PROVEN, 0/629 failed, 103.8s |
| 2 | `pad_xor_into_is_monotone_and_refuses_short` | core/pad | 96 | PROVEN, 0 failed, 1671.5s |
| 3 | `carve_layout_is_total` | core/carve | 40 | PROVEN, stub-free |
| 4 | `session_mac_key_carve_is_total` | core/carve | 40 | PROVEN, stub-free |
| 5 | `mac_sign_verify_indexing` | core/mac | 160 | PROVEN, 0 failed, 721 checks |
| 6 | `byte_range_geometry_is_total` | tape/ledger | n/a | PROVEN, full u64 domain |
| 7 | `issuer_ledger_single_op` | tape/ledger | 8 | PROVEN |
| 8 | `issuer_ledger_two_ops` | tape/ledger | 8 | PROVEN |
| 9 | `holder_ledger_single_op` | tape/ledger | 8 | PROVEN |

**Not-run-at-current-shape (committed, queued):** the establish trio
(`finish_encoding_is_injective_and_byte_exact` and
`finish_sign_then_verify_roundtrips` in their current four-block full-tuple
form per the spec wave's D-8 shape, plus `finish_wire_roundtrip_and_strict_decode` on the
strict 72 B wire form), the two `watermark_*` harnesses, and the k=3 ledger
pair (`issuer_ledger_three_ops`, `holder_ledger_three_ops`). All compile
against the current spine; they await a proof slot. The k=3 harnesses widen
the closed k=2 decomposition by one hostile op with the same
extreme-representative geometry; at full-symbolic u64 geometry this depth
bit-blasts beyond the SAT budget (measured), so they are stated with their
honest domain restriction in the source.

## What each proof says, exactly (honest wording)

1. **ByteRange::end** - for the FULL u64 domain of (base, len): `end()` never
   overflows u64 and never wraps below its base; `overlaps`/`intersect`/
   `covers` are panic-free with their documented semantics (the intersection,
   when it exists, is covered by both inputs and no larger than either).
   **The parser campaign's u64-wrap bug class is proven absent**, no bounds.
2. **Pad monotonicity + NO-REUSE (brief item 1)** - over ANY sequence of up
   to 3 carves with adversarial lengths into a 16-byte nondeterministic pad:
   the pointer never decreases, never exceeds the delivered bound, advances
   exactly by the carved length, a refused carve (short pad) leaves the
   pointer untouched, and every returned slice starts at/after every earlier
   slice's end - NO byte is ever served twice. NO-REUSE (F-04 ii) is here a
   THEOREM about the real `PadStream::take`, not a test. `xor_into` adds the
   hot path: exact consumption and zero partial consumption on refusal
   (halt-and-resync, never a wraparound).
3. **FINISH wiring (brief item 5, F-2's fix)** - two gate-lane proofs at the
   superseded three-block shape: (a) the fixed-width three-block encoding is
   INJECTIVE: equal MAC inputs imply equal (nonce, stream id, epoch0,
   msgs_per_epoch); distinct epoch policies can never share a MAC input
   block; the nonce and stream-id blocks roundtrip byte-exactly
   (`decode(encode(x)) = x`). (b) through the REAL MAC path: `check_finish`
   accepts the proof `make_finish` produced, for arbitrary key/pad material,
   nonces, and labels, across two endpoints holding identical delivered
   material under the signer's direction (the exact pairing
   `span::mutual_finish` implements). Honest boundary: the SU2 forgery bound
   for a REWRITTEN label (at most n/q) is the Lean cluster's theorem, not a
   model-checker claim; Kani proves the encoding side - a rewritten label
   always changes the MAC input. The current four-block full-tuple shape's
   proofs are the queued establish trio above.
4. **MAC key/carve indexing (brief item 4)** - carve slicing over arbitrary
   layouts and pad contents is total with exact remainders; slices are
   proven POSITIONAL (byte-equality with their source window - "positional
   carving, no derivation" as a theorem); the 32-byte positional key carve
   is in-bounds with `KeyCarveTooShort` iff the key cannot fit; one real
   `SessionMac::sign` consumes exactly one 16-byte slice and an exhausted
   tagpad refuses without reuse. Kani's automatic bounds checks cover every
   index expression on these paths.
5. **Ledger conservation F-05 (brief item 2)** - with the WLOG decomposition
   (below): for any single hostile op from empty state (both ledgers), and
   for any hostile second op after a concrete opening `issue` (issuer) - i.e.
   every nontrivial 2-op sequence: `conservation_holds()` after every op
   (accepted or refused), counters == range-set totals at the end, the
   ledger never poisons, refused ops mutate nothing, the holder pointer
   never rewinds, and **no arithmetic overflow occurs anywhere** (Kani's
   overflow checks on) - the formal counterpart of the saturation fixes.
   Input domains: hostile bases drawn nondeterministically from
   representative extremes {0, 8, u64::MAX-2, u64::MAX-8} (the saturation
   edges), adversarial lengths 0..=8, adversarial endpoint tags, and seqs
   {0, u64::MAX-1, u64::MAX} (the exact top-of-space shapes the fuzzer found
   the wrap in).

### The WLOG decomposition, stated so it can be checked

On an empty ledger, any first op other than `issue` (issuer) / `receive`
(holder) is refused and mutates nothing - so EVERY nontrivial two-op
sequence has a concrete opening op followed by an arbitrary hostile op. The
harnesses make the opening op concrete (a real `issue([0,8))` or punctual
`receive([0,8), seq 1)` through the real API, its success asserted) and keep
the second op fully hostile over the whole alphabet. `resync` has no counter
effect (pointer forward-only; proven separately), `destroy` runs in its own
arm (certificate machinery pushed the combined harness past the machine's
free RAM).

## Findings and triage

- **Counterexample 1 (harness bug, not code): FINISH roundtrip.** The first
  draft of `finish_sign_then_verify_roundtrips` signed AND verified through
  ONE shared `SessionMac` - Kani correctly produced a counterexample (1 of
  756 failed in 10s after the erasure stub made it tractable). Root cause:
  sign and verify consume different one-time pad slices of the same session
  mac, so the tags cannot match. The real pairing (`span::mutual_finish`,
  with its direction-discipline comment: "the verifier holds the identical
  slice bytes and verifies under the SIGNER's direction key") never does
  this - and the skeleton reportedly made exactly this mistake once before,
  caught by this wave's tests. The harness was fixed to model two endpoints
  with identical material; the corrected proof is green (0/756). **No code
  bug; the code is correct.**
- **No real bugs found in the five proof targets.** Every failure trace
  across ~60 harness runs triaged to harness modeling or resource limits,
  not the implementation. The saturation fixes and the F-2 fix
  are now PROVEN, not just tested.
- Observation (LOW, no action): `HolderLedger::resync_forward` does not go
  through `apply`/`finish_mutation`, so a poisoned or superseded ledger can
  still resync (it cannot break conservation - no counter is touched, and
  the pointer only moves forward; the wrappers in reconcile.rs gate the
  superseded case). Recorded for the reviewers' census, not fixed here.

## Methodology: unwinding and stubs (why the results are sound)

- Kani's unwind bound applies PER LOOP INVOCATION for the unwinding
  assertions (the soundness-relevant checks, all counted in each harness's
  check list); the "Not unwinding" symex-cap lines are cumulative noise on
  infeasible phantom paths that nested-loop unrolling generates. A harness
  counts as verified ONLY with zero failed checks - `VERIFICATION:
  SUCCESSFUL` with 0 failed includes "no invocation exceeded the bound".
  Bounds were sized to the worst per-call trip count with margin (8 for set
  walks of at most 3 entries; 832 where six field multiplies of 128 steps =
  768 cumulative trips hit ONE loop head across sequential calls - sized for
  the cumulative path in that specific case and verified by its assertions).
- Erasure stubbing: the gate lane's carve and FINISH-roundtrip harnesses
  used `#[kani::stub]` on `erase_bytes` (property-independent for those
  proofs: the assertions read copied bytes and pointer arithmetic, never
  erased regions). Kani 0.69's stubbing requires an unstable feature, so the
  extension lane re-proved the carve harnesses STUB-FREE on 24 GB with the
  erase loops included - the stub-free results are the ones recorded above,
  and the stub-based gate-lane results agree with them everywhere both ran.
  The erasure loops themselves are bounded and exercised in the non-stubbed
  pad proofs; the optimizer-side dead-store question remains with the CT
  audit's disassembly check (docs/constant-time-audit.md).
- Manifest edits: NONE beyond three one-line `#[cfg(kani)]` module
  declarations (t3s-core lib.rs, t3s-tape lib.rs, t3s-establish kdc.rs) and
  a `check-cfg` lints declaration naming the `kani` cfg in the same three
  crates. Ordinary builds/tests never compile the harnesses - verified by
  the full workspace runs below.

## Environment and cost

- Gate lane: the 16 GB device, shared LIVE with the fuzz campaign (4
  workers, ~2.5 GB + 4 cores) and a sibling Kani thread through most of the
  run. The two-op holder harnesses OOM'ed only under that load (measured:
  the destroy arm needs 493K SSA steps / 5,050 VCCs - trivial when the
  machine is quiet); this is a scheduling problem, not a soundness problem.
  The device went offline twice mid-run (macOS sleep); per-harness logs made
  every resume cheap (the harness-per-runner pattern is the lesson for
  future proof campaigns on this device).
- Extension lane: the dedicated 24 GB campaign device (15 cores), private target
  dir, per-harness `timeout` wall (600 s standard, 300 s for the
  class-confirming split arms) - macOS has no working per-process memory
  limit for this pipeline, so the timeout wall is the only guard. Two memory
  incidents during the campaign (the device hosts a ~15 GB inference server
  and sibling campaigns; swap peaked at 59 GB once): both runaways were
  killed by targeted PID (no pattern kills), peers untouched. The overnight
  CLT update re-armed the Xcode license gate mid-campaign; fixed per-process
  by routing every compiler lookup at the ungated CommandLineTools
  (DEVELOPER_DIR + PATH + CC + SDKROOT).
- Disk gates passed on both machines (install-time 15 GiB free on the
  16 GB device; 215 Gi free on the campaign device). cargo-kani + bundled toolchain footprint
  ~1.5-2 GB. Cost: $0.00 (device-local compute throughout).

## Regression check on the merged spine

`cargo test --workspace` on the merged main spine, private target dir:
**219 passed / 0 failed (debug) and 219 passed / 0 failed (release
profile)**; both demos green (`scripts/demo.sh`,
`scripts/demo-federated.sh`); zero build warnings across the workspace
(`--all-targets`); `cargo fmt --check` clean. The harness modules change no
ordinary-build code paths (cfg-gated), and the test count is unchanged by
this wave.

## Honest scope limits

- Bounds are finite: each proof covers adversarial inputs up to the STATED
  k (op count / pad size / layout size / depth), not unbounded sessions;
  all bounds are in the tables and in the harness headers.
- The field multiply's 128-step loop makes MAC-path proofs the expensive
  ones; they were closed only after the erasure stub cut the formula (and
  re-proven stub-free on 24 GB).
- Erasure honesty: erase-after-consume stores are proven executed (loops
  bounded, unwinding assertions green) in the non-stubbed proofs; the
  optimizer-side dead-store premise stays with the CT disassembly audit.
- The SU2 forgery bound, hardware erasure, entropy quality, and the physical
  supply chain remain outside any in-repo proof (unchanged lines of the
  deployment-readiness ledger). This wave moves "the Rust is tested, not
  formally verified" to: **the five core invariant classes are bounded-
  proven (Kani, adversarial inputs, stated domains); the open remainder is
  ledger depth >= 3 and the holder split-path compositions - harness-ready,
  blocker characterized, carried by the named carriers - plus the queued
  current-shape harnesses listed above.**

## The fold-multiply kernel wave (2026-12-30)

Two harnesses were added for the fold-multiply kernel's arithmetic
(`docs/kani/kernel_proofs.rs`, wired cfg(kani) from `crates/t3s-core/src/lib.rs`):

| harness | class | verdict |
|---|---|---|
| `kernel_reduction_is_the_field_reduction` | symbolic: arbitrary 128-bit hi | VERIFIED (0.1 s) |
| `kernel_grouped_matches_sequential_concrete_shapes` | concrete: one full group and a group-plus-tail shape | VERIFIED (21 s) |

The first proves the delayed group reduction `reduce_hi` is exactly
`hi * (x^7 + x^2 + x + 1) mod x^128` for arbitrary symbolic inputs
against an independent 256-bit-accumulator reference. The second checks
the real kernel wiring (weights table, unreduced weight accumulation,
chained multiply, delayed reduction) against a shift-add reference fold
over the parts encoding, on concrete group and group-plus-tail shapes.
The kernel's pmull product form and the soft proof form are pinned
identical by the unit test `product256_forms_are_identical`.

**Pre-existing breakage found and repaired in this wave.** The pmull
multiply (merged 12-27) is not a construct Kani 0.69 can translate
(`vmull_p64`, model-checking issue 4770): every harness whose call graph
reaches a symbolic field multiply fails with the unsupported-construct
verdict on MAIN - including `mac_sign_verify_indexing`, certified 12-27
on a pre-pmull branch (confirmed on a clean main checkout). The repair:
the proof build (`cfg(kani)`) takes the soft product (the same Karatsuba
shape over a shift-add 64x64 primitive, test-pinned identical) for
`FieldElem::mul` and the kernel's power table; `mac_sign_verify_indexing`
verifies again (7.3 s) and the ordinary builds are untouched.

**Honest partial (documented, not ground).** `session_mac_key_carve_is_total`
cannot be verified at the current shape: the per-session power table adds
seven symbolic soft multiplies to `SessionMac::new`'s graph (1344 product
loop trips). At bound 1600 the verification exceeds the campaign window
(CBMC blowup on the symbolic multiply chains); at bound 40 the product
loop head reports Not-unwinding. The carve indexing claims stand on the
12-27 verification of the UNCHANGED indexing code plus the runtime
property suite; the power table's algebra is covered by the kernel
harnesses. The harness header documents this in place.

Wave-day results on this tree (Kani 0.69.0, private target dir):
6/7 core harnesses verified (pad/carve/mac classes green), the carve
partial as above; the kernel's two harnesses verified; the reduction
harness is the symbolic core of the new arithmetic.
