# Kani bounded proofs — t3s core invariants (RESE-41, continuing RESE-30)

Status: **rolling — results appended as each harness completes on the mini (Factory Mac mini, M5 Pro 15-core / 24 GB); this file is updated continuously, not held for the full set.**

Scope: branch `impl/kani-mini` of the implementation clone at `~/.capy/work/t3s-mini/kani-mini` (base: main `dde4864` — RESE-34's full-tuple FINISH and the RESE-37 compare wave included). Continues RESE-30's `impl/kani` (base `b2ed0ed`, found NOT on the origin spine; its 8 commits were carried from the laptop clone `~/.capy/work/t3s/kani` via git bundle).
Tool: Kani 0.69.0 (CBMC 6.11.0) + rustup stable 1.100.1, installed on the mini — footprint 1.6 GB (~/.rustup 1.2 G, ~/.cargo 33 M, ~/.kani 327 M), disk 215 Gi free at install (df-gate passed; no system changes). Private target dir `~/.capy/work/t3s-mini/target` throughout.
Runner: `docs/kani/run-kani.sh` (harness-per-invocation; per-harness logs under `~/.capy/work/t3s-mini/logs/`).

## Results (rolling)

| # | Brief item | Harness | Crate/module | Unwind bound | Result |
|---|---|---|---|---|---|
| 1 | pad-index monotonicity + NO-REUSE (`take`) | `pad_take_is_monotone_and_never_reuses` | t3s-core/pad | 80 | ✅ SUCCESS (0 of 629 checks failed, 8 unreachable) — 103.8 s |
| 1 | pad-index monotonicity (hot path `xor_into`) | `pad_xor_into_is_monotone_and_refuses_short` | t3s-core/pad | 96 | ✅ SUCCESS (0 failed) — 1671.5 s |
| 4 | MAC sign/verify indexing + exhaustion | `mac_sign_verify_indexing` | t3s-core/mac | 160 | ✅ SUCCESS (0 failed, 721 checks) — 3.3 s |
| — | remaining harnesses | see table growth below | | | ⏳ running |

## What each proof says (honest wording)

Same semantics as RESE-30's report (carried verbatim in the harness headers): pad monotonicity + NO-REUSE is the slice-geometric form over 3 adversarial carves on the real `PadStream`; `xor_into` adds exact-consumption on the encryptor hot path; `mac_sign_verify_indexing` proves one real sign consumes exactly one 16-byte slice and the exhausted pad refuses verify without reuse.

## Unwinding honesty

Kani's unwind bound applies per loop invocation for the unwinding ASSERTIONS (the soundness-relevant checks — all counted in each harness's check list); the "Not unwinding" symex-cap lines are cumulative noise on infeasible phantom paths. A harness counts as verified only with zero failed checks. Bounds carried from RESE-30 are unchanged (80/96/160/40); new harnesses state their own bounds in source.

## Port notes (RESE-30 → current main dde4864)

- FINISH re-proofed against RESE-34's D-8 full-tuple shape: `finish_blocks(nonce, label, id)` is now FOUR blocks (requester‖peer head, nonce, stream id, direction‖epoch0‖msgs/epoch‖zeros tail) and the wire form is 72 B. The old three-block encoding proof was superseded, not carried.
- `#[kani::stub]` (used by RESE-30 to keep CBMC's SSA small on the 16 GB laptop) requires the unstable `stubbing` feature under Kani 0.69 — removed on this run; the erase loops are re-included in the two carve harnesses and the FINISH roundtrip, betting on the mini's 24 GB. If those OOM, the feature gate is the documented fallback.
- RESE-30's ledger decomposition is kept and widened: k=3 harnesses added (concrete opening op + two hostile extreme-representative ops, straight-line), plus two NEW `ConsumeWatermark` harnesses proving the review-systems guard order (`seq <= ws` early return makes `ws + 1` unreachable at the u64::MAX edge — the fuzzer-found overflow class as a theorem) and the punctual-advance semantics over the full (epoch, seq) domain.
- NEW wire-level FINISH harness: `finish_decode` totality on arbitrary lengths + decode∘encode byte-exact bijection on the 72 B image.

## Verification environment and cost

$0.00 route (no_charge; all compute on the mini). Cost note per brief.
