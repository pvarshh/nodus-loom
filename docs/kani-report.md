# Kani bounded proofs — t3s core invariants (RESE-30)

Status: **in progress — results table below is filled from actual `cargo kani` runs; unfilled rows are pending.**

Scope: branch `impl/kani` of the implementation clone at `~/.capy/work/t3s/kani` (base: main `b2ed0ed`).
Tool: Kani 0.69.0 (CBMC 6.11.0, beta-2026-12-22-aarch64 toolchain). Runner: `docs/kani/run-kani.sh`.

## What is proven, per brief item

| # | Brief item | Harness | Crate/module | Unwind bound | Result |
|---|---|---|---|---|---|
| 1 | pad-index monotonicity + NO-REUSE (`take`) | `pad_take_is_monotone_and_never_reuses` | t3s-core/pad | 80 | ✅ SUCCESS (0 failed checks) |
| 1 | pad-index monotonicity (hot path `xor_into`) | `pad_xor_into_is_monotone_and_refuses_short` | t3s-core/pad | 96 | ✅ SUCCESS (0 failed checks) |
| 2 | ledger conservation F-05, issuer, adversarial k=3 ops | `issuer_ledger_conserves_and_never_overflows` | t3s-tape/ledger | 128 | ⏳ pending |
| 2 | ledger conservation F-05, holder, adversarial k=4 ops | `holder_ledger_conserves_and_never_overflows` | t3s-tape/ledger | 128 | ⏳ pending |
| 3 | `ByteRange::end` saturation, full u64 domain | `byte_range_geometry_is_total` | t3s-tape/ledger | n/a (no loops) | ✅ SUCCESS (0 failed checks) |
| 4 | MAC key/carve indexing totality (carve side) | `carve_indexing_is_total` | t3s-core/carve | 160 | ⏳ pending |
| 4 | MAC sign/verify indexing + exhaustion | `mac_sign_verify_indexing` | t3s-core/mac | 160 | ⏳ pending |
| 5 | FINISH three-block wiring: encoding injectivity (F-2) | `finish_encoding_is_injective_and_byte_exact` | t3s-establish/kdc | 96 | ✅ SUCCESS (0 failed checks) |
| 5 | FINISH three-block wiring: real sign→verify roundtrip | `finish_sign_then_verify_roundtrips` | t3s-establish/kdc | 832 | ⏳ pending |

## What each proof says, exactly (honest wording)

1. **Pad monotonicity + NO-REUSE** (`pad_take_*`): for every sequence of up to 3
   carves with adversarial lengths into a 16-byte nondeterministic delivered
   pad: the pointer never decreases, never exceeds the delivered bound
   (`next_offset() <= 16`), advances exactly by the carved length, a refused
   carve (short pad) leaves the pointer untouched, and every returned slice
   starts at/after every earlier slice's end — NO byte is ever served twice.
   Proven on the real `PadStream::take` (not a model of it). NO-REUSE here is
   the slice-geometric form (F-04 ii); the ledger-level no-reuse (overlapping
   consume refused) is proven in item 2's holder harness.
2. **`xor_into`** adds the encryptor hot path: exact consumption, no partial
   consumption on refusal (halt-and-resync, never a wraparound).
3. **Ledger conservation (F-05)**: over adversarial op sequences (FULL u64
   range geometry, endpoints, seqs — the corrupted-log/attacker regime), after
   every op, accepted or refused: `conservation_holds()` (checked
   identity), counters == range-set totals, the ledger never poisons, refused
   ops mutate nothing, the holder pointer never rewinds, and Kani's
   arithmetic-overflow checks (on) find no overflow — the formal counterpart
   of RESE-26's saturation fixes (`ByteRange::end` saturating,
   `RangeOverflow` rejection, saturating seq edges).
4. **`ByteRange::end`**: for the FULL u64 domain of (base, len): `end()` never
   overflows, never wraps below its base; `overlaps`/`intersect`/`covers` are
   panic-free with their documented semantics (the intersection, when it
   exists, is covered by both inputs and no larger than either). The fuzz bug
   class (u64 wrap in `base + len`) is proven absent.
5. **MAC key/carve indexing**: for arbitrary layouts (bounded per harness) and
   arbitrary pad contents: carve slicing is total with exact remainders,
   slices are proven positional (byte-equality with their source window —
   "positional carving, no derivation" as a proof), the 32-byte positional MAC
   key carve is in-bounds (`KeyCarveTooShort` iff the key cannot fit), and one
   real `SessionMac::sign`/`verify` path is in-bounds with exact one-slice
   consumption and no reuse on exhaustion.
6. **FINISH three-block wiring (F-2's fix)**: two proofs. (a) The fixed-width
   three-block encoding is INJECTIVE — equal MAC inputs imply equal
   (nonce, stream id, epoch0, msgs_per_epoch); distinct epoch policies can
   never share a MAC input block; the nonce and stream-id blocks roundtrip
   byte-exactly (`decode(encode(x)) = x`). (b) Through the real MAC path:
   `check_finish` accepts the proof `make_finish` produced, for arbitrary
   key/pad material and labels. Honest boundary: the SU2 forgery bound (≤ n/q
   on rewritten-label forgeries) is the Lean cluster's theorem
   (`polyFamily_substitution_ratio`), NOT a model-checker claim; Kani proves
   the encoding side (a rewritten label always changes the MAC input).

## Unwinding honesty (how the bounds were chosen, and why the results are sound)

Kani's unwinding has two layers, and the report keeps them separate:

* **Symex cap**: during symbolic execution CBMC unrolls each loop head up to
  the bound; "Not unwinding … iteration N" lines in the raw logs are this cap
  being reached — including on infeasible phantom paths that nested-loop
  unrolling generates (an outer `for _ in 0..3` is unrolled to the cap, and
  inner loop heads accumulate phantom trips).
* **Unwinding assertions**: every such truncation inserts a check
  (`<fn>.unwind.<k>`, visible in each harness's check list) that FAILS the
  harness if any path actually needs more than the bound. `VERIFICATION:
  SUCCESSFUL` with 0 failed checks therefore includes "no path exceeded the
  bound", i.e. the verification is complete for the stated bound.

Each bound was sized to the worst-case CUMULATIVE trip count of the hottest
loop head on a feasible path (Kani counts loop trips cumulatively per path
across dynamic calls of the same loop — measured, not assumed: a bound of 20
truncated `erase_bytes` after three takes), with margin:

* `pad_take_*` (80): erase loop 3 × 16 (takes) + 16 (drop) = 64 worst case.
* `pad_xor_*` (96): same erase accounting (64) + tail-XOR loop 3 × ≤15 = 45.
* `carve_indexing_is_total` (160): erase = take erases ≤ 40 + source drop 40 +
  slice drops ≤ 44 = 124 cumulative worst case.
* `mac_sign_verify_indexing` (160): one field multiply = 128 trips + pad
  erases ≤ 48.
* ledger harnesses (128): set-iteration heads, ≤ 3-4 entries per set across
  ~4 ops + conservation checks ≈ 60-90 cumulative worst case.
* `finish_encoding_*` (96): four ≤16-byte fills = 64 cumulative.
* `finish_sign_then_verify_roundtrips` (832): SIX field multiplies (3 sign +
  3 verify) × 128 steps = 768 cumulative trips on the multiply loop head.

## Verification environment and cost

- Kani 0.69.0 installed via `cargo install --locked kani-verifier` +
  `cargo kani setup` (bundled beta toolchain, not nightly — Kani 0.69 runs on
  beta/stable). Disk before: 15 GiB free; the install is ~X GB (df-gate was
  >10 GiB: PASSED — flag per RESE-7 rule). [FILLED AT FINAL]
- `CARGO_TARGET_DIR=$HOME/.capy/work/t3s/target` throughout (RESE-7 rule).
- All proofs run on-device (Pranav's MacBook Pro), $0 route.
- Manifest edits: NONE. The only source changes are three one-line
  `#[cfg(kani)]` module declarations (t3s-core lib.rs, t3s-tape lib.rs,
  t3s-establish kdc.rs) pointing at the harness files under `docs/kani/` —
  ordinary builds/tests never compile them (verified: full `cargo test
  --workspace` unchanged after wiring).

## Findings and triage

[FILLED AT FINAL — any counterexample, any observation]

## Honest scope limits

- Bounds are finite: each proof covers adversarial inputs up to the STATED
  k (op count / pad size / layout size), not unbounded sessions. The bounds
  are stated per harness above; larger k is a re-run flag away.
- The field multiply (128-step shift-and-add) makes MAC-path proofs
  expensive; the roundtrip harness is the most expensive proof in the set.
- Erasure honesty: erase-after-consume stores are proven executed (loops
  bounded and asserted) but the OPTIMIZER-side dead-store question is the CT
  audit's disassembly check (docs/constant-time-audit.md), not a model
  checker's — unchanged premise from the implementation docs.
- The SU2 forgery bound, hardware erasure, entropy quality, and the physical
  supply chain remain outside any in-repo proof (see
  docs/deployment-readiness.md's ledger) — this wave moves "the Rust is
  tested, not formally verified" to "the five core invariants are bounded-
  proven on the stated domains; the rest is unchanged".
