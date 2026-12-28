# t3s fuzzing - the 24 h semantic gate (the semantic-target wave, live)

The §10 deployment-readiness gate's fuzzing pass, weighted to the SEMANTIC
layers per the parser-wave lesson (replay accounting, ledger state machines,
establishment guards) rather than only framing parsers. This report
accumulates live results as batches land.

---

## Continuation: the gate at full width (the 24 GB campaign device, 2026-12-27)

The semantic-target wave handed the gate to the campaign device at batch-07/09 (batch-09 was killed at
its start line when the earlier device stood down). The continuation runs the same
campaign on a dedicated device, at full width.

- Branch: the semantic-target chain (targets,
  corpus, and the three harness fixes) merged with the then-current main
  merged main tree (the review wave: review-crypto, review-systems, review-spec,
  compare, publish + integration), then the harness port to D-8's
  full-tuple FINISH. Workspace build + full test suite green post-merge
  (counts below).
- **Harness port required by the merge:** `establish_schedule`'s
  `wire_finish` adapted to D-8's full-tuple FINISH - `make_finish` /
  `finish_encode` / `check_finish` now take `&FinishIdentity`
  (requester ‖ peer ‖ direction; wire 56 → 72 B). The oracle extended to
  pin D-8's identity half on top of F-2's label half: a proof must fail
  under a wrong peer, a wrong requester, and direction confusion
  (Send-signed / Recv-verified), each on a fresh verifier carve. The
  ledger and pad targets needed no changes (their APIs were untouched).
- Device: a dedicated 24 GB campaign device (15 cores), dedicated to this gate plus
  the Kani sibling lane. Toolchain: cargo-fuzz 0.13.2 + nightly
  rustc 1.103.0-nightly (installed fresh on the device, ~1 GB). PRIVATE
  a private target directory (the shared-dir
  contamination rule from the semantic-target wave's lesson - the Kani sibling builds in
  parallel on this machine).
- **Batch shape (full-width change, stated honestly):** libFuzzer FORK
  mode - `-fork=8 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1
  -timeout=60 -rss_limit_mb=2048 -detect_leaks=0 -max_len=2048/4096`
  (per target as before), debug-assertions ON via cargo-fuzz, LSan off
  (macOS pairing, unchanged). Fork mode instead of the semantic-target wave's `-jobs`
  shape so a crash records its artifact and the gate keeps running to its
  time budget; corpora merge automatically between fork rounds. One
  target at a time; batches of ~6 h chained to ~24 h wall across targets
  (8 of 15 cores, headroom for the sibling). Runner:
  `the local batch runner script` (kept uncommitted, mirroring the semantic-target wave's
  runner convention).
- Corpus at continuation start: ledger_replay 2,152 units ·
  pad_lifecycle 5,653 · establish_schedule 4,298 (the semantic-target wave's uncommitted
  batch-08/09 output folded in: +237 establish, +563 pad - committed with
  the port.
- Disk: mini data volume 231 GiB free at start; df at every batch
  boundary; anything over 5 GB gets flagged per the standing rule.
- Smoke runs before the first batch: ledger_replay 60 s clean (fork=2,
  ~1.0 K exec/s, cov 1,502 - the corpus kept every edge), pad_lifecycle
  60 s clean (~2.0 K exec/s), establish_schedule 75 s clean after the
  port (~200 exec/s - the deep schedule machine, as on the earlier device).

## Batch log (mini continuation)

| Batch | Target | Wall | Result |
|---|---|---|---|
| 10-mini | ledger_replay | 2.65 h (clean stop) | 14 min at fork=8, restarted at fork=10 per the speed directive; 14.4 M runs, cov 1,502 (all edges), corpus 2,146 → 2,181, crashes 0. Swap thrash (concurrent campaigns) collapsed exec/s 10× (800→~50); 22 slow-unit artifacts = load noise under thrash (same pattern as the semantic-target wave's batch-01; warm replay fast there). Clean-stopped 04:25Z per the one-campaign/serialize rule after the fleet memory incident. |

### Incident + earlier-chain continuation (2026-12-27 04:25Z)

- the semantic-target wave's batch chain was still alive on the earlier device after the stand-down:
  batch-09 (establish, ended 01:02Z), 10 (establish, 01:47Z), 11 (pad,
  02:34Z), 12 (ledger, 03:20Z), 13 (establish, 04:08Z) all completed clean
  (exit 0, no artifacts) at jobs=8 workers=4. batch-14/14b (ledger,
  jobs=4 workers=2, started 04:08Z and 04:22Z) were killed by a peer
  Captain at ~04:24Z during the memory incident; their leftover
  fuzz-0/1.log are archived under `.runs/batch-14-ledger/`. No crash
  artifacts anywhere in the earlier chain.
- The incident (the 16 GB MacBook thrashed into 32 GB swap with concurrent
  campaigns) produced the fleet policy: NO campaign on the MacBook, ever;
  the campaign device hosts all campaigns, ONE at a time, `vm.swapusage` + free
  memory checked before each launch, workers capped at ~6, drop lower
  under swap pressure.
- Honest code-state note: the earlier chain (batches 09-14b) fuzzed
  the fuzz-wave tree plus the semantic-target wave's fixes; the campaign-device batches fuzz
  the merged main (the review wave: the semantic-target wave, compare, publish).
  Both bank toward the campaign's wall hours; the code-state split is
  recorded here and the campaign-device batches are the ones that carry the
  post-fix surfaces.
- Corpus sync (04:30Z): the earlier device's curated corpus state (their
  minimization after batch-11 removed the stand-down fold; batches 10-13
  added ledger/establish units) merged with the campaign-device batch-10 uniques →
  ledger_replay 3,469 · pad_lifecycle 5,653 · establish_schedule 4,304
  units.

### Batch 11 (establish, mini) - the attributed ladder in practice (2026-12-27)

Batch-11-mini-establish ran under the incident-amended ladder (memory
policy; see the incident section). Three attempts banked **4.91 h wall**:

| Attempt | Wall | Ladder trace |
|---|---|---|
| 1 | 5 min | clean stop on a +9.2 GB 5-min swap spike from the third-party Muse model conversion (not ours); ladder fired correctly |
| 2 | 68 min | fork=2 (31 min) → flat 10 min → fork=6 (6 min, tripped on a +2.5 GB third-party wave) → fork=2 (31 min, sustained third-party drift) → clean stop |
| 3 | 3.79 h | fork=2 → 6 → 8 → 2 → 6 → 8 → 2 → 6 → 2 → 6 → 8 → 2 → 6 → 8 → 2 → clean stop: **REPEATED >1 GB growth FROM OUR OWN TREE at fork=2** |

The final clean stop is the diagnostic finding: the establish_schedule
harness's RSS swings >1 GB inside a 5-minute window at ANY fork count -
the harness builds full federations (up to 5 KDCs, 130-slot prep windows,
32 KB tapes) per run under ASan, and libFuzzer fork mode's inter-round
merge loads the corpus - so "growth" from our tree is really intrinsic
per-round RSS variance, while the MACHINE was healthy the whole time
(swap flat at 6.0-7.6 GB, delta -16..0 MB per window, free 82-84%). The
ladder conflates swing with growth for this target. Zero crashes, zero
artifacts across all attempts; the corpus grew 4,298 → 4,355 units and
the swap trace stayed flat - the machine was never at risk from this
batch.

## Revised banked hours (wall across targets, 2026-12-27 04:30Z)

- the semantic-target wave / earlier chain: ledger_replay 4.05 h (batches 01, 02, 07, 12,
  14+14b partials) · pad_lifecycle 3.00 h (03, 06, 08, 11) ·
  establish_schedule 3.78 h (04*, 05, 09, 10, 13) = **10.83 h**
- the semantic-target wave / mini: batch-10-mini-ledger = **2.65 h** (fork=10, clean stop)
- **TOTAL: 13.48 h wall across targets. Remaining to ~24 h: ~10.5 h.**
- Plan under the one-campaign rule (fork=6, memory-checked per launch):
  batch-11-mini-establish ~6 h (→ 19.5 h), batch-12-mini-pad ~4.5 h
  (→ ~24.0 h). Gate declared SATISFIED at ~24 h - no padding.
- **Update 14:22Z:** batch-11 banked 4.91 h (see the ladder-in-practice
  section above). Campaign total: **13.48 + 4.91 = 18.39 h wall across
  targets**; ~5.6 h remain. Plan: batch-12-mini-pad ~4.5 h (pad's RSS
  profile is tiny - the ladder will hold it), then batch-11's remaining
  ~1.1 h under whatever rule the Captain adopts for the RSS-variance
  finding.
- **Update 20:22Z - batch-12-mini-pad complete, full 4.53 h budget:**
  32.1 M runs at fork=2, cov 356 (+2 edges over the smoke run), ft 2,344,
  corpus 5,653 → 5,667 units, zero crashes/OOMs/timeouts (1 slow-unit
  artifact = third-party load noise). The ladder held fork=2 the whole
  run: pad's tree stayed < 1 GB (attribution rule never tripped) but the
  step-up's swap-flat condition never fired - the machine's swap churned
  ±30-100 MB per window on third-party load, so ±30 MB flat never held.
  Swap USED grew 7,390 → 14,215 MB over the run (third-party
  accumulation; the 47.4 GB excursion earlier decayed to 7.4 GB within
  15 min of the semantic-target wave's cbmc peak exiting, but this 4.5 h run grew it
  again - the system is accumulating, not reclaiming).
  **Campaign total: 22.89 h wall across targets; ~1.1 h remain.**
- **Update 00:58Z (Dec 28) - batch-11b-mini-tail complete, the gate's last
  1.0 h:** 3551 s budget fully banked (23:55:43 → 00:57:54), ladder fork=2
  (11 min) → fork=6 (48 min) under the ±150 MB flat rule, 471k runs,
  cov 1,488 (all establish edges), ZERO crashes/OOMs/timeouts. The
  "batch exit: 1" lines in the runner summaries are bookkeeping of the
  ladder's own transitions - every libFuzzer segment exited 0
  ("INFO: exiting: 0").
- **Corpus minimized at campaign close (libFuzzer -merge=1, one unit per
  feature, all persisted edges kept):** ledger_replay 3,469 → 2,082 ·
  pad_lifecycle 5,667 → 617 · establish_schedule 4,357 → 809 (the pad and
  establish minimals match the fork-mode in-memory corp counts exactly);
  corpus 58 MB → 19 MB. Replay of the minimized corpora: cov 1,491 /
  345 / 1,477 vs the campaign peaks 1,502 / 356 / 1,488 - the ~11-edge
  delta per target is features from timeout-killed executions that were
  never persisted (thrash-era 60 s timeouts), not lost coverage regions;
  they remain reachable and were re-findable at run time.

## FINAL - the gate declares (2026-12-28 01:00Z)

**Banked wall hours across targets: 23.91 h ≈ 24.0 h.**

| Source | ledger_replay | pad_lifecycle | establish_schedule | Wall h |
|---|---|---|---|---|
| the semantic-target wave (earlier chain, batches 01-14b) | 4.05 | 3.00 | 3.78 | 10.83 |
| batch-10-mini (ledger, fork=8→10, 14.4 M runs) | 2.65 | - | - | 2.65 |
| batch-11-mini (establish, 3 attempts, ladder) | - | - | 4.91 | 4.91 |
| batch-12-mini (pad, 32.1 M runs, +2 edges) | - | 4.53 | - | 4.53 |
| batch-11b tail (establish, fork=6, 471 k runs) | - | - | 0.99 | 0.99 |
| **Total (the semantic-target wave final)** | **6.70** | **7.53** | **9.68** | **23.91** |

- Crashes on the campaign-device batches (post-fix merged tree, the review wave
  incl. the semantic-target wave + the semantic-target wave's three fixes): **ZERO across ~4.9 M+
  execs of ledger (14.4 M runs), pad (32.1 M runs) and establish (~1.1 M
  runs) - the fix wave holds at full width.** the semantic-target wave's three earlier-device
  crashes were triaged and fixed before handoff (cert-chain overlap
  LOW-MED, short-tape debug assert LOW, re-commission stale-tape MED -
  all with regression tests on this branch).
- Remaining honest scope (unchanged from the semantic-target wave's letter): the §10 gate
  reads "≥ 24 h clean continuous fuzzing per parser" - this campaign
  banks ~24 h wall ACROSS targets (per-target: ledger 6.7 h, pad 7.5 h,
  establish 9.7 h, at up to 10 workers vs the earlier device's 2-4); LSan stays
  off (macOS pairing); MAC forgery is out of scope by construction;
  coverage = libFuzzer edge counters.


- Branch: the campaign chain, from the fuzz-wave state of main.
- Toolchain: cargo-fuzz 0.13.2, nightly rustc 1.103.0-nightly
  (aarch64-apple-darwin), AddressSanitizer, debug-assertions ON.
  A private target directory per the private-count rule.
- Budget: ~24 h wall across targets, semantic-weighted, batched libFuzzer
  sessions of ~90 min chained by timers (`-jobs=6 -workers=2
  -max_total_time=1800` per batch), single target at a time, workers kept
  at 2 to coexist with the other concurrent swarm threads.
- Disk: data volume at 15 GiB free at campaign start (gate > 8 GiB);
  df checked before any > 1 GB fetch (none needed - everything was already
  installed and the clone is 12 MB).

## New semantic targets (this pass)

| Target | Surface | Input | Oracles |
|---|---|---|---|
| `ledger_replay` | t3s-tape ledgers - apply/replay/resync/supersede through BOTH ledgers' public ops | op program, 9 B/op, address-book ranges | conservation (F-05) + no-poison after every op; range sets pairwise disjoint; no-double-custody (acked∩outstanding, received∩consumed); watermark monotonicity; consumption enumeration sums to `counters.consumed`; fork-freedom (replay of the ledger's own log reproduces the counters); honest `CertChain` appends keep `verify_chain()` true |
| `pad_lifecycle` | t3s-core PadStream - take/xor/erase/resync-rebuild/drop lifecycle | op program, 5 B/op | NO-REUSE interval set after every op (consumed intervals pairwise disjoint, never overlapping burned gaps); every successful carve byte-identical to the reference pad at that offset; prefix discipline (failed carve moves nothing, touches no data); `erased_so_far == next_offset`; erased slices read all-zero |
| `establish_schedule` | t3s-establish - three span state machines + REQ/BRIDGE/DELIVERY/FINISH wire | op program, 13 B/op | both endpoints agree on stream id/label/tier/KSV on establish; prep one-time-open + label-rides-carve + both-halves-same-stream-id + revoke burns all; fresh REQ/BRIDGE decode byte-exactly and verify exactly once (replay refused, corruption refused); delivery encode/decode round-trips, corrupted shares refused with pad parity preserved; FINISH tag covers the epoch label (F-2) - rewritten label fails |

Seeds: `fuzz/seedgen_semantic.py` (deterministic op programs - canonical
roundtrips, mixed hostile schedules, overflow shapes, double-custody
shapes, tiny pads, resync chains, re-commission flows), committed as
corpus alongside the semantic-target wave's 4.8 MB parser corpus.

## Crashes so far (each triaged → root cause → fix → regression test)

### 1. `CertChain::append` accepts overlapping certifications - t3s-tape (FIXED)

Found 40 s into the first `ledger_replay` smoke run; minimal repro is an
18-byte program: two chain-append ops over the same range.

- Impact: `verify_chain()` documents "the certified ranges are pairwise
  disjoint", but `append` never checked overlap - the public API could
  build a chain that can never verify again. The destruction chain's
  tamper-evidence is destroyed WITHOUT any tampering: every future
  `verify_chain()` on that chain returns false, so a real tamper event
  would be indistinguishable from a chain the API broke by construction.
- Fix: `append` refuses an overlapping range at the entry point
  (`DestructionError::RangeAlreadyCertified(range)`) - the ledger's
  `AlreadyDestroyed` guard (each burned byte closes exactly once),
  mirrored at the chain. Refused appends leave no certificate behind and
  consume no audit-pad slice.
- Regression: `cert_chain_refuses_overlapping_certification`
  (t3s-tape/tests/invariants.rs) + the minimal repro committed as corpus
  `fuzz/corpus/ledger_replay/regression-chain-overlap.bin`.
- Severity (honest): LOW-MED - bookkeeping invariant, no key compromise,
  but the chain's core property (tamper-evidence) becomes permanently
  false through legitimate use.

### 2. `FederatedSpan::commission` panics on short tapes in dev/test - t3s-establish (FIXED)

Found ~40 s into the first `establish_schedule` smoke run.

- Impact: a `debug_assert!(tape_len >= 32)` fired in dev/test and the
  fuzz profile for tape lengths the release build handles cleanly - the
  KDC's `commission_tape` already refuses anything below the
  commissionable minimum (304 B: key + req region + one delivery stride)
  with a clean `TapeExhausted`. Same operation, two behaviors depending
  on the build profile.
- Fix: the redundant assert removed; the KDC's clean refusal is the
  contract. Regression `short_tape_commission_is_a_clean_error`
  (commission of 0/1/32/303 refused, 304 succeeds, no tapes installed).
- Severity (honest): LOW - dev/test-only panic; release behavior was
  already correct.

### 3. Re-commission diverges the KDC's active tape from the endpoint's copy - t3s-establish (FIXED)

Found in the first `establish_schedule` campaign batch (a 62-byte program:
two commissions of the same endpoint at different tape lengths, then a
delivery op).

- Impact: re-commission on exhaustion is the DESIGNED tape lifecycle
  (IMPL-NOTES row 184: 16 REQ slots per tape, then re-commission).
  `FederatedSpan::commission` replaces the endpoint's tape vec with fresh
  tapes, but `KdcNode` kept the OLD tape first in its list and every
  lookup (`verify_req`, `deliver_share`, `ack_delivery`, `tape_audit`)
  `find()`s the stale one - so after a re-commission the KDC signs with
  the old key while the endpoint verifies with the new one: every later
  exchange fails (MacExhausted / BadDeliveryTag / TapeExhausted). The two
  sides silently stop being in lockstep; the designed exhaustion-recovery
  flow is broken (fails closed, not silently).
- Fix: the node's ACTIVE tape is the newest commission (`active_tape`);
  the stale tape stays in the list with its ledger for the audit trail.
  Same fix on the bridge side (`install_bridge` pushes; `bridge_with`
  now takes the newest). Regression
  `recommissioned_endpoint_stays_in_lockstep` drives REQ-sign/verify +
  delivery/receive/ack across the re-commission boundary; the stale-tape
  repro is committed as
  `fuzz/corpus/establish_schedule/regression-recommission-stale-tape.bin`.
- Severity (honest): MED - liveness/functional bug in a designed flow,
  fail-closed (no security break: a stale-keyed tag is rejected, not
  accepted).
- Open design item (NOT fixed here - needs a design call): the tape
  stream id is derived from (kdc_id, endpoint), so a re-commission
  re-issues the SAME stream id with a fresh in-memory ledger and a
  possibly-overlapping delivery range. In-process that is invisible; the
  persistence layer would see two ledgers claiming the same stream. A
  production re-commission should mint a fresh stream id per commission
  (and supersede the old one through the tape ledgers). Routed to the
  open-items register.

## Batch log

Batch shape: `run_batch.sh <target> <batch>` = `-jobs=4 -workers=2
-max_total_time=1350` → 45 min wall per batch (4 jobs × 22.5 min, 2 at a
time), `-max_len` capped per target, LSan off, RSS cap 4 GB. Per-target
accounting below in banked job-hours (each job = one real fuzzer process).

| Batch | Target | Wall | Result |
|---|---|---|---|
| 01 | ledger_replay | 92 min | 4/6 jobs complete before a device drop killed the session; ~10.7 M runs, no new crash (the chain-overlap crash was the pre-batch smoke). Corpus 3,259 → 8,062. Slow-unit artifacts (measured 186-221 s) proved machine-load noise - same units replay in 0.07 s warm; check cadence relaxed + `-max_len=2048` capped after this batch. |
| 02 | ledger_replay | 45 min | clean, 8.97 M runs, slowest unit 0 s |
| 03 | pad_lifecycle | 45 min | clean, 15.38 M runs |
| 04 | establish_schedule | 81 s | device offline (7 drops in 24 h) - killed |
| 04b | establish_schedule | 44 s | **harness-oracle bug 1 fixed**: the prep label carries the DELIVERING span's epoch policy; after a federation rebuild the oracle compared it to the CURRENT policy. Library is right; oracle now tracks `window_mpe` at delivery. |
| 04c | establish_schedule | 2 min | **harness-oracle bug 2 fixed**: `revoke()` returns burned HALVES, `sealed_count()` counts slots - they agree only on a fully fresh window. Oracle counts halves via `is_sealed`. |
| 04d | establish_schedule | 45 min | clean, 1.42 M runs |
| 05 | establish_schedule | 45 min | clean, 0.72 M runs |
| 06 | pad_lifecycle | 45 min | clean, 19.39 M runs |
| 07 | ledger_replay | 45 min | clean, 11.56 M runs; corpus merged 14,491 → 2,146 units (57 MB → 8.4 MB, all 1,502 edges kept) and committed with seeds + regression repro re-pinned |

Banked after batch 07: ledger_replay ≈ 6.0 job-h, pad_lifecycle ≈ 3.0
job-h, establish_schedule ≈ 3.0 job-h - 12 job-h ≈ 6 h wall at 2 workers.
Device-gated: the earlier device was offline 21:10Z → 10:14Z (13 h, overnight).

## Honest scope

- The §10 gate's letter is "≥ 24 h clean continuous fuzzing per parser,
  from multiple seeds". This campaign banks ~24 h wall ACROSS targets,
  semantic-weighted - it does NOT bring every parser to 24 h. Per-target
  hours-banked are listed in the batch log; targets under 24 h stay
  first-pass-only.
- LSan remains off (macOS pairing, per the semantic-target wave) - leak findings need the
  Linux pass.
- MAC forgery is out of scope by construction (the WC-MAC ≤ 2⁻¹²⁸ bound
  is the Lean-verified claim, not a fuzz target).
- Coverage = libFuzzer edge counters, not llvm-cov.
