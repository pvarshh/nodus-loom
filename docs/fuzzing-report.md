# t3s fuzzing campaign: 2026-12-25

**Dated before the final test wave:** the current suite on public main is
277/277; the 188 figure below is the count this campaign ran against.

First libFuzzer/ASan pass over the parser surfaces. Readiness ledger item #1 (hardening); the
`docs/deployment-readiness.md` §10 gate remains **fuzzing ≥ 24 h per
parser**, this is the first 15-minute-per-target pass that seeds it, not
the gate itself.

## Setup

- cargo-fuzz 0.13.2 (libFuzzer), AddressSanitizer, nightly rustc
  1.103.0-nightly (aarch64-apple-darwin), debug-assertions ON, so
  integer-overflow panics are live bugs, matching the repo's dev/test
  profile.
- Apple M5 (10 cores, 16 GB), batches of 2-3 targets in parallel, one
  worker each, 900 s per target (75 min total). Shared
  `CARGO_TARGET_DIR=<shared-target-dir>` per the disk rule.
- Harnesses in `fuzz/` (one `#[no_main]` binary per surface, input formats
  documented in each file's header) + `fuzz/seedgen.rs`, a deterministic
  corpus generator.

## Targets (priority order as briefed)

| # | Target | Surface | Edges | Execs | Exec/s | Result |
|---|--------|---------|-------|-------|--------|--------|
| 1 | `frame_decode` | t3s-transport wire-v0 frame envelope (`wire.rs`) | 106 | 1.07 B | 1.18 M | clean |
| 2 | `group_manifest` | GROUP-EPOCH delivery manifest (`t3s-groups/manifest.rs`) | 118 | 733 M | 814 K | clean |
| 3 | `tape_t3sl` | T3SL v1 event-log codec + issuer/holder replay (`store.rs`, `ledger.rs`) | 659 | 348 M | 386 K | **1 crash, fixed** |
| 4 | `dispersal_recover` | share recovery + manifest canonical encoding (`t3s-dispersal`) | 671 | 22 M | 24.9 K | clean |
| 5 | `resync_handle` | resync wire handling + hostile peer ledger states (`resync.rs`, `session.rs`) | 271 | 8.8 M | 9.8 K | clean |

Edge counts are libFuzzer's whole-binary counters, comparable across
reruns of the same target only. The exec/s spread is the surface cost:
frame decode is a strict 34-byte header walk; resync rebuilds two full
sessions from a carved pad per input; dispersal runs GF(2⁸) Gaussian
elimination per recovery attempt.

## Seeds and oracles

431 seed files (committed), from three sources:

1. **The library's own encoders** (byte-exact valid formats): frames
   across all frame types at payload sizes 0-65535, manifests with 0-5
   recipients and extreme field values, T3SL logs covering all nine record
   kinds, real Yamamoto (8,4,10) / IDA (3,10) / Direct (4,2,8) shares from
   `DispersalClient::disperse`, and resync frames signed by a deterministic
   responder session.
2. **Hostile boundary seeds**: `u64::MAX` byte ranges, sequence gaps, 
   u64::MAX resync ledger states, truncated/duplicate-index shares,
   wrong-length shares, corrupt magic/version/flags.
3. **The integration demo transcripts** (`demo-transcript.log`,
   `demo-federated-transcript.log`): 120 lines as negative seeds for the
   three byte-format parsers.

Oracles per target (a panic or oracle violation = crash = bug):

- **Round-trip stability**: anything that decodes must re-encode and
  re-decode identically (`frame_decode`, `group_manifest`).
- **Canonical bytes**: a decoded T3SL log must re-encode to the very bytes
  it came from, then replay through BOTH ledger views
  (`tape_t3sl`).
- **Clean-Err-never-panic** on every input, including the dispersal client
  path with honestly-signed tags but hostile manifest fields (the
  compromised-ledger regime, including the `u64::MAX` `secret_len`
  attack), and resync alignment with arbitrary peer ledger states.

## Crash found and fixed

**T3SL replay arithmetic overflow, t3s-tape/ledger.rs.** Found 60 s into
the first smoke run of `tape_t3sl`; fixed before the campaign proper.

- Reproducer (minimal, committed):
  `fuzz/corpus/tape_t3sl/regression-overflow-range.bin`, a T3SL header
  plus one Issued record whose range is base ≈ 2⁵⁶·0xff…, len ≈ 2⁴⁵, so
  `base + len` overflows u64. The codec accepts it (framing is valid);
  replay panicked: `attempt to add with overflow` at `ledger.rs:607`
  (`IssuerLedger::apply`, `counters.issued += range.len`).
- Impact: a corrupted or spliced event log either **crashes** an endpoint
  loading it (debug/test builds), or, worse: **silently wraps** in
  release, corrupting the F-05 conservation identity that the ledger
  exists to enforce.
- Root-cause fix (this branch, `ledger.rs`):
  1. `ByteRange::end()` is now saturating, all range geometry
     (overlap/covers/intersect/subtract) is total and cannot panic on any
     input.
  2. New `ConservationError::RangeOverflow`: both ledgers' `apply` refuse
     any event whose range end is not representable, before any
     accounting. With disjoint, representable ranges every counter is
     bounded by u64::MAX, which makes all the plain counter arithmetic
     provably overflow-free.
  3. Dispatch/ACK sequence guards saturate at the seq-space top
     (`prev + 1` panicked on a hostile `u64::MAX` seq followed by any
     second dispatch).
  4. `IssuerCounters`/`HolderCounters::conservation_holds` use checked
     sums (public API; an unrepresentable sum reports broken, never
     panics).
- Regression tests: `store.rs`:
  `replay_refuses_unrepresentable_ranges`,
  `replay_survives_seq_space_edge`, `conservation_holds_never_overflows`.
  Full workspace after the fix: **188 passed / 0 failed, zero warnings**;
  the original crash artifact now replays to a clean `RangeOverflow`
  error; `tape_t3sl` then ran its full 15-minute campaign clean (348 M
  execs).

## Honest scope

- 15 min/target is a first pass, not the §10 24 h gate. Resume commands
  below; the committed corpus gives every rerun a warm start.
- Leak detection was off (`-detect_leaks=0`): LSan on macOS is unreliable
  with this toolchain pairing. Memory-leak findings need an ASan+LSan pass
  on Linux.
- `resync_handle` drives `resync_to_peer_counts` directly (the in-process
  form) in addition to the wire path; MAC forgery is out of scope by
  construction, the WC-MAC's ≤ 2⁻¹²⁸ forgery bound is the Lean-verified
  claim, not a fuzz target.
- Not fuzzed this pass (candidates for the 24 h gate): t3s-establish wire
  v0 (the wire surfaces), t3s-core field/mac primitives, t3s-cli persistence,
  reconcile/audit paths reachable only through live operations, t3s-groups
  channel/tree.

## Corpus

`fuzz/corpus/<target>/`: 431 seeds + campaign-generated units, ~4.8 MB
total, including the minimized tape crash regression. Committed on this
branch so every future run starts warm and past crashes stay regression
coverage.

## Resuming longer runs

```sh
cd <checkout>/fuzz
CARGO_TARGET_DIR=<shared-target-dir> cargo +nightly fuzz run tape_t3sl -- \
    -max_total_time=86400 -rss_limit_mb=2560 -detect_leaks=0 -max_len=65536
```

Swap the target name and `-max_len` per the table above (66000 frame,
4096 manifest, 65536 tape, 8192 dispersal, 16384 resync). Corpus persists
in `fuzz/corpus/<target>/`; crashes land in `fuzz/artifacts/<target>/`
(gitignored). Regenerate seeds with
`cargo run --bin seedgen -- <transcript files…>`. For a real coverage
report, `cargo +nightly fuzz coverage <target>` (needs
`llvm-tools-preview` on the nightly). The nightly toolchain and cargo-fuzz
from this campaign are left installed for exactly these reruns.
