# Review B — systems review: panics, overflow, resource exhaustion, concurrency

Reviewer: RESE-33 (independent adversarial pass, systems lens), over `main` @ `b2ed0ed`
(194/194 green). Branch with fixes: `impl/review-systems`. Method: grep-driven census
first (every `unwrap`/`expect`/`panic!`/`unreachable!`, every `as uN` narrowing cast,
every range-index/shift/div-mul on attacker-sized inputs, every allocation sized from
a field), then targeted line-by-line reading of every hit and of the sibling classes
of the RESE-26 replay-overflow fix. This doc's line numbers cite the fix branch;
baseline (`b2ed0ed`) line numbers are given where the site moved.

Every finding below is triaged with severity, reachability, and an honest statement of
what was NOT verified. Fixes marked **fixed** are on the branch with tests; findings
marked **documented** are real but judged not to warrant a code change in this pass
(design-owned, demo-scope, or needing a decision above this review).

---

## 1. Findings

### R-1 — MEDIUM, fixed — endpoint binary panics on malformed KDC control frames

`crates/t3s-cli/src/bin/t3s_endpoint.rs` (baseline 318–332, 289, 407–409):

* DELIVERY parse sliced `payload[34..34 + len]` and `payload[34 + len..34 + len + 16]`
  with **no bounds check** — `len` is a u16 read from the frame (up to 65 535) while
  the control channel caps payloads at 16 KiB, so any `len` past the payload is a
  slice panic that kills the endpoint process mid-establishment.
* TAPE parse sliced `payload[8..24]`/`payload[24..]` with no length guard.
* ESTABLISHED parse sliced `payload[..16]` with no length guard.
* `let range_start = share.base - 16` (baseline 332, 357): `base < 16` is a u64
  underflow — debug panic, release wrap to a bogus range start.
* Reload path (`d.base - 16` over persisted state, baseline ~242): same underflow
  class from a corrupt state file.

Threat honesty: the sender is the KDC process on a localhost control link, so this is
not a remote anonymous DoS — but the whole deployment story treats stored/wire bytes
as hostile (that is exactly why the tape ledger replays hostile log bytes), and here a
single buggy or compromised KDC — or file corruption — crashes an endpoint instead of
dropping one frame. Panic-as-crash of the whole process (all threads die) is the
worst-case dispatch.

Fix: strict `parse_delivery` (exact-length, `base ≥ 16`, malformed ⇒ log + skip,
t3s_endpoint.rs:651), guards on TAPE and ESTABLISHED, and state-file validation in
`persist::read_endpoint_state` (delivery `base < 16` is now a clean error string at
load instead of an arithmetic panic at use). Unit tests in the binary pin each
rejection. The DELIVERY arm's remaining `.expect("unmask + verify share")` is the
demo's documented loud-failure path for a *well-formed* frame that fails
crypto/ledger checks — left as-is deliberately.

### R-2 — MEDIUM, fixed — KDC peer-link thread dies silently on a malformed BRIDGE

`crates/t3s-cli/src/bin/t3s_kdc.rs` (baseline 254–269): the BRIDGE length check was
`payload.len() < 4 + 16 + 2 + 32` (54 bytes), then the name length bytes were used
unbounded: `payload[at..at + alen]` with `alen` up to 255 — a coordinator frame whose
name length claims past the payload panics `serve_coordinator_link`. The panic kills
only that thread, **silently**; the coordinator never receives SHAREDONE and hangs in
its wait until `PEER_CONFIRM_TIMEOUT` (bounded — verified — but the establishment is
lost and, before R-3's fix, the pair stayed wedged). This is the brief's "KDC dies
mid-handshake" question answered concretely: the failure mode was a half-dead link
with no local diagnosis.

Fix: strict `parse_bridge` (t3s_kdc.rs:778) returning `Option`; malformed BRIDGEs are
logged and skipped; the link thread survives. Test pins the exactly-shaped parse plus
the overlong-name, truncated-key, and short-header rejections.

### R-3 — MEDIUM, fixed — a failed establishment permanently wedges the pair

`crates/t3s_kdc.rs::establish` inserts the pair key into the `established`
HashSet as an in-flight/done marker and never removes it on any error path
(endpoint not connected, tape commission failure, peer-confirm timeout). Every
subsequent ESTABLISH for that pair is ignored as a duplicate **until process
restart** — a single transient failure (e.g. one KDC down during a federated
establishment) permanently denies establishment for that pair in that process.

Fix: the failure path in `serve_endpoint` clears the marker after `establish`
returns `Err` (kdc bin, ESTABLISH arm), so a retry drives a fresh flow. Duplicate
suppression during an in-flight flow is unchanged (the marker is inserted at entry).

### R-4 — MEDIUM, fixed — dispersal recovery panics on a shape-mismatched manifest

`crates/t3s-dispersal/src/client.rs` (baseline 302, 360): `recover`/`reshare` index
`manifest.share_tags[share_i]` while iterating `manifest.placement` — two Vecs that
are equal-length only by construction of the client's own `disperse`. A manifest is
stored data that reaches recovery directly (the same threat model that justified
fuzzing the tape log: hostile or corrupted bytes at rest), and a manifest with more
placements than tags is an out-of-bounds panic in the recovery path.

Fix: shape check (`share_tags.len() == placement.len()`, else
`DispersalError::BadParameters`) at the top of both `recover` and `reshare`, before
any pad consumption. Test: a 2-placement/1-tag manifest recovers to `BadParameters`.

### R-5 — LOW, fixed — `msgs_per_epoch == 0` divides by zero on resync

`crates/t3s-transport/src/session.rs` (baseline 235): `RecvGuard::skip_to` computes
`peer_total / msgs_per_epoch`. `msgs_per_epoch` is local configuration, not wire
input, so this is not attacker-reachable — but `Session::from_carve` accepted 0, and
the first resync on such a session is a division-by-zero panic. Verified: the honest
slots gates (`consume_slot`/`accept`) refuse everything at 0, so only `skip_to`
reached the division. Fix: `SessionError::BadConfig` at construction (release-time,
not a `debug_assert`) plus a `debug_assert` at `skip_to`.

### R-6 — MEDIUM, fixed — group epoch material is never erased (and never freed)

`crates/t3s-groups/src/channel.rs`: `GroupChannel::pads`/`attribution` are
`BTreeMap<u64, _>` holding a **full copy of every installed epoch's pad material**
(`material.to_vec()` at carve) for the channel's entire life. Nothing ever removes or
erases an entry (verified: no `remove`/`retain`/`clear` on these maps anywhere in the
crate). Two consequences, both contrary to the crate's own stated model:

1. **Growth**: memory grows by one full material per epoch, forever — the unbounded
   growth class in this review that has no compensating cap.
2. **FS-by-erasure is not implemented at the byte level**: the model erases held
   epochs at the next open (`held' = {y ∈ held[m] : y ≥ e}`) and the crate docs call
   this "FS by erasure"; the runtime only *access-gates* old epochs (the `held` check
   in `receive`), while the bytes stay resident and readable in process memory. A
   memory-disclosure adversary recovers epochs the model counts as erased. (The
   removed-member exemption — late delivery of boundary-epoch history still verifies
   after the next open — is exactly why this fix is an explicit API, not an
   automatic drop inside `open_epoch`: auto-erasure there would break the documented
   history-read behavior and its test.)

Fix: `GroupChannel::retire_epoch(epoch)` (channel.rs:188) removes and erases the
epoch's `GroupTagpads`/`AttributionPads` material in place;
`erase_material()` on both types; a `black_box`-backed `erase_bytes` inlined into the
dependency-free crate (groups/Cargo.toml intentionally has no t3s-core edge — the
local primitive mirrors `t3s-core::pad::erase_bytes`' barrier shape, CT-1's lesson).
Test: retire ⇒ material gone (send refuses with `EpochMaterialMissing`), second
retire is a no-op, the slot can be reinstalled.

### R-7 — MEDIUM, fixed — threshold (t, n) shape was debug-only; release silently derives a wrong key

`crates/t3s-establish/src/split.rs` (baseline 74): `threshold_evals_from` guarded
`1 ≤ t ≤ n ≤ 255` with a `debug_assert` only. In release, `n > 255` makes
`eval_points(n)` emit duplicate point 0 (`i as u8` wraps at field8.rs:110), two
identical Lagrange points make `xi ⊕ xj = 0`, and `inverse(0)` returns 0 — each
Lagrange coefficient folds to zero and **both endpoints derive the same WRONG session
key silently** (the FINISH MACs then pass, because both sides derive the same
material — the loud-failure property does not fire for a shared deterministic error).
`threshold_recombine` had no `t ≤ n` / `n ≤ 255` check at all in release.

Fix: release-time validation in both functions (`EntropyError` /
`SplitError::BadShape`, mapped to `SpanError::BadDeliveryTag` in span.rs). This is
config-sourced (node count), not wire-sourced — severity rests on it being a silent
wrong-key failure mode rather than a crash.

### R-8 — LOW, fixed — pad-offset arithmetic can wrap back into the slice (RESE-26's sibling)

`crates/t3s-groups/src/mac.rs:143` and `attribution.rs:111` (baseline):
`let off = start + KEY_LEN + (counter as usize).checked_mul(TAG_LEN)?;` — the
outer adds are unchecked. For a counter with `counter·16` just below `usize::MAX`,
the addition overflows: debug panics; **release wraps** `off` back into the slice,
the `off + TAG_LEN > end` guard then passes, and the pad served is whatever bytes
live at the wrapped position (e.g. the member's `(a, b)` hash key as a "one-time
pad"), with exhaustion bypassed. The `off + TAG_LEN` inside the guard has the same
overflow. Honest reachability: GroupChannel's punctual counters advance by one per
accepted message, so reaching 2^60 counters requires 2^60 messages — **not
attacker-reachable through the channel**; this is a public-API contract bug in a
crate whose documented invariant is "exhaustion refuses, never wraps". It is the
direct sibling of the RESE-26 replay overflow (same root: attacker-sized arithmetic
whose failure mode differs between profiles).

Fix: fully checked adds in both `pad_at`s (`checked_add` chain; overflow ⇒ `None` ⇒
exhaustion). Tests at `counter = usize::MAX / TAG_LEN` and `u64::MAX` assert
exhaustion in both profiles (the old release build would have returned a pad here).

### R-9 — LOW, fixed — attribution verify was not constant-time (doc claimed it was)

`crates/t3s-groups/src/attribution.rs:146` (baseline): `verify` ended
`Ok(expected == *claimed)` while its doc said "recompute and constant-time compare";
the sibling `GroupTagpads::verify` deliberately uses `ct_eq`. A data-dependent
compare over `expected` (which is `pad ⊕ public-fold`) leaks match position — a
timing oracle on the attribution pad. Honest reachability: the channel's punctual
gate gives an attacker one engaged verification per counter, so the practical leak
rate is low; the finding is the inconsistency with the crate's own CT discipline
(and the doc/code mismatch). Fix: `ct_eq(&expected, claimed)`.

### R-10 — LOW, fixed — persist's tape conflict check was not constant-time

`crates/t3s-cli/src/persist.rs:114` (baseline): `write_tape_bytes` compared persisted
vs re-delivered tape bytes with plain `!=`. The b7f0882 routing added `ct_eq` for the
endpoint's own re-delivery compare (verified present at endpoint TAPE arm) but this
sibling path in persist kept the plain compare — same secret bytes, same leak class.
Fix: `ct_eq`. (The audit-key `ct_eq` at persist.rs:318 was already in place.)

### R-11 — LOW, documented — resync trusts the peer's claimed counters; one frame can burn the link

`crates/t3s-transport/src/resync.rs::resync_to_peer_counts` (162) burns
`(peer.send_total − expected)·16` tagpad bytes and the OTP gap forward on a single
MAC-valid ResyncReq. A hostile *authenticated* peer (or a buggy one) claiming
`send_total ≫` truth forces the receiver to burn its remaining pad forward and die at
`TagpadExhausted` — one frame, no budget interaction (the resync-count budget bounds
*attempts*, not per-attempt damage). This is inherent to the forward-only "counters
are the ledger" design: the receiver cannot distinguish "peer really sent 2^31
messages on a huge tape" from a lie without a second channel. Documented, not fixed:
any cap would be a protocol change. Honest note: the burn is checked-before-
allocation (`PadStream::take`/`burn` verify remaining first), so the damage is "link
dead", never "giant allocation".

### R-12 — LOW, documented — u16 length prefixes bound the threshold style's share size

`crates/t3s-cli/src/bin/t3s_kdc.rs::ship_delivery`/`replay_establishment` write
`masked.len() as u16`. The threshold style's masked payload is `n·|K|`; at the 4 KiB
layout, `n ≥ 17` KDCs overflows u16 and the truncated prefix desyncs the endpoint's
parse. Demo runs n = 3 (and the u8 member-count truncation at `members_total as u8`,
plus `KdcId([logical as u8 + 1, ..])` wrapping at index 255, sit in the same config-
validation gap). Guard at ship time is the one-line fix for the next wave.

### R-13 — LOW, documented — unbounded growth inventory (what grows, what bounds it)

* **Bounded, verified**: KDC `Fed.pending` (removed on completion *and* on
  PEER_CONFIRM_TIMEOUT), `writers` (removed on disconnect), endpoint `shares` (a
  fresh delivery must be punctual, so acceptances are bounded by tape size / 20 B);
  `peer_links` grows only per successful coordinator dial (one per peer at startup).
* **Bounded by config, not by design**: `GroupState`'s `list_hist` (a full member-list
  snapshot per membership version, lib.rs:264), `composed` (every message ever, :273),
  `delivered`/`held`/`reads` — all bounded only by the constructor's
  `max_epochs`/`max_msgs`. A deployment config with `u64::MAX` budgets grows
  unboundedly. The model-mirror framing makes this correct for the model run and a
  standing retention-policy question for deployment.
* **Unbounded by design**: the T3SL ledger log is the ledger of record — append-only,
  no snapshot/compaction. Replay memory is linear in log size (verified: `decode_log`
  allocates per event, bounded by input length; no length-prefix-driven allocation).
  Deployment needs a compaction story; none exists.
* **Process-lifetime**: KDC `established` HashSet keeps one entry per pair forever
  (now cleaned on failure per R-3, but successful entries stay) — bounded by pairs.

### R-14 — LOW, documented — blocking IO without deadlines on the data path

`link.rs::read_frame` and `conn.rs::reconnect`'s wait loop block without a read
timeout. On localhost, a dead peer delivers FIN/RST and the loop exits (verified in
the demo's design); a *hung* peer (or any partition in a real deployment) blocks the
driver thread forever. The establishment path in the endpoint sets 100 ms read
timeouts and a 15 s deadline (verified); the data plane has nothing. Deployment needs
read deadlines; demo scope documented.

### R-15 — LOW, documented — poisoned-mutex cascades in the CLI binaries

The endpoint binary uses `.lock().expect(...)` everywhere (48 panic sites in the
bin); the KDC is inconsistent — server paths use `.map_err("poisoned")`, link threads
use `.expect`. One panicking lock-holder poisons shared state and cascades into
process death on the next `.expect`. Related: a `serve_endpoint` panic skips the
`conn_count` decrement, so MAX_CONNECTIONS leaks one slot per panic (minor amplifier,
same class). Demo-grade; the library crates have zero locks (single-owner state),
which is the right shape.

### R-16 — INFO, honest negatives — arithmetic that provably cannot fire

Recorded so the next auditor does not re-derive them:

* `ConsumeWatermark::check`'s `ws + 1` (ledger.rs:471): overflow is unreachable
  because `seq <= ws` returns first — at `ws = u64::MAX` every seq is behind the
  watermark. **Pinned with a test** (ledger.rs review_systems_tests) so a guard
  reorder cannot reintroduce the fuzzer's class.
* Guard/seq counters (`epoch += 1`, `total_sent += 1`, `next_recv_seq += 1`): wrap
  needs 2^32 epochs/messages; every step consumes 16 tagpad bytes, so tagpad
  exhaustion precedes wrap for any physically deliverable pad. Honest caveat: the
  resync `burn(gap·16)` multiply is `usize` — on a 32-bit target it could wrap and
  skip the burn; all current targets are 64-bit (documented, not fixed).
* `Budgets::next_req_id` wraps via `wrapping_add(1).max(1)` — collision after 2^32
  requests; unreachable at `max_resyncs = 16` per Budgets lifetime.
* RangeSet::subtract (ledger.rs:318–334) guards both sides (`e.base < r.base`,
  `r.end() < e.end()`); counter updates are covered-range-gated, and disjointness at
  every insert keeps every counter ≤ u64::MAX (the RESE-26 argument — re-verified
  line by line, including the straddling-range case).
* `check_representable` + saturating `ByteRange::end` make replay total on hostile
  logs (the RESE-26 fix — verified end to end, including decode_log's seq continuity
  and `Cursor::take`'s `at + n` bound with `n ≤ 16`).
* `dispatch_buffer`/`reconnect` map every decode/guard/MAC failure to a budgeted
  strike; unknown frame types are strikes; the resync budget counts both requests
  and acks.

## 2. Census (baseline `b2ed0ed`, prod = outside `#[cfg(test)]` modules)

Panic-capable sites (`unwrap`/`expect`/`panic!`/`unreachable!`), 133 prod total:

| file | prod | total | classification |
|---|---|---|---|
| t3s-cli/bin/t3s_endpoint.rs | 56 | 56 | **R-1 class** (parse slices, now guarded); remainder = loud-failure expects on validated frames + startup IO |
| t3s-cli/bin/t3s_kdc.rs | 19 | 19 | **R-2 class** (BRIDGE parse, now guarded); dial-thread IO expects (startup) |
| t3s-cli/persist.rs | 12 | 12 | safe — every `expect` sits behind an exact `take()` bound |
| t3s-tape/ledger.rs | 3 | 3 | safe — `.expect("just pushed")` after push; 2× `unreachable!` behind replay side-checks |
| t3s-tape/store.rs | 5 | 11 | safe — behind Cursor bounds |
| t3s-establish/wire.rs | 12 | 24 | safe — behind exact-length checks (verified) |
| t3s-establish/kdc.rs | 4 | 4 | safe — commission contract; reload of a truncated tape file aborts startup (documented, R-1b family) |
| t3s-groups/channel.rs | 2 | 46 | safe — `expect("entry inserted above")` after `entry()` |
| t3s-groups/manifest.rs | 4 | 4 | safe — behind exact length checks |
| t3s-groups/mac.rs | 2 | 21 | safe — behind carve layout checks |
| t3s-transport/resync.rs | 5 | 5 | safe — behind `payload.len() == STATE_BLOCK_LEN` |
| t3s-transport/wire.rs | 4 | 5 | safe — behind header bound |
| t3s-core/carve.rs | 3 | 6 | safe — behind `remaining()` check |
| t3s-dispersal/client.rs | 1 | 1 | safe — `unreachable!` behind an explicit early return |
| everything else | 0 | — | clean |

Narrowing casts (`as u8/u16/u32`): 51 sites; all wire-encoder-side on locally-bounded
values except the ones named in R-1/R-12/R-13. Encoder-side truncation
(`recipients.len() as u16` in manifest encode, `payload.len() as u16/u32` in
ship/encode paths) is a live-encoding correctness hazard only for out-of-contract
inputs; each is named above or bounded by construction.

Allocation sites sized from potentially-attacker-influenced fields, verified
check-before-alloc: link.rs (cap 64 KiB before `vec![0u8; len]`), cli/lib.rs (cap
16 KiB), establish wire.rs (truncation + trailing + `MAX_MESSAGE_LEN` before
`to_vec`), dispersal IdaCodec::decode (piece-length equality before the stripe
allocation), persist (`.min(1024)` capacity caps), PadStream::take/xor_into
(`remaining()` before any allocation — the property the resync burn relies on).
No allocation bomb found: every attacker-sized allocation is either capped before
allocation or gated by input that must itself be held in memory.

## 3. DoS budget verification (conn.rs claims vs. code)

| claimed cap | site | verified |
|---|---|---|
| max_bad_frames 8 | conn.rs:49 | ✅ every decode/guard/MAC/resync-audit failure routes through `note_bad`; `BudgetExhausted` tears the link |
| max_resyncs 16 | conn.rs:49 | ✅ counted per handled resync frame in dispatch and reconnect |
| burn-on-fail (attacker pays pad per strike) | session.rs audit paths | ✅ failed verifies consume the audit slice exactly as successes do |
| frame cap 64 KiB | link.rs:42 | ✅ enforced on both write and read, before allocation |
| control cap 16 KiB | cli/lib.rs:13 | ✅ before allocation |
| MAX_CONNECTIONS 64 / 10 000 msgs per conn | t3s_kdc.rs:54–56 | ✅ enforced (panic-leak caveat, R-15) |
| MAX_PREP_DEPTH 64 | prep.rs | ✅ refused in `PrepWindow::deliver` |
| payload ≤ u16 in frame envelope | transport wire.rs | ✅ strict trailing/truncation |
| one-attempt-per-counter (group) | channel.rs | ✅ punctual; replay/gap rejected untouched |

The one budget-shaped gap is R-11 (resync burn magnitude is uncapped by design).

## 4. Erase-after-consume coverage on NEW code paths since impl/audit

Diff base `485ed08` (audit wave tip) → `b2ed0ed`. New code paths and their erasure
status — all verified against the barriered primitive (`erase_bytes` with the
`black_box` tail, pad.rs):

| new path | erasure status |
|---|---|
| ledger.rs replay fix (saturating end, checked conservation, RangeOverflow) | n/a — ranges/counters only, no secret buffers |
| store.rs codec hardening | n/a — no secrets |
| kdc.rs `BridgeTape::from_envelope` | ✅ envelope erased after region copies (kdc.rs:492) |
| kdc.rs `endpoint_receive_share` failed-tag path | ✅ unmasked share erased before reject (kdc.rs:556) |
| span.rs FINISH label binding | ✅ no new secret buffers; pad-slice handling unchanged from the audited form |
| t3s_kdc.rs courier envelope | ✅ erased after ship (t3s_kdc.rs:637) |
| t3s_endpoint.rs reload copy | ✅ erased after both working copies built (t3s_endpoint.rs:245) |
| t3s_endpoint.rs re-delivery compare | ✅ `ct_eq` (CT-2 discipline on the CLI path) |
| persist.rs audit-key compare | ✅ `ct_eq` (persist.rs:318) |

One inconsistency found and fixed: persist's tape-conflict compare (R-10). No
missing-erasure finding on any new path — the CT wave's discipline held through the
fuzz and integration merges.

## 5. What this review did NOT verify (honest scope)

* No fuzzing was run (RESE-26 owns the campaign; my job was the sibling audit). The
  new parse helpers in the CLI binaries are **not** fuzz targets — they are exactly
  the kind of hostile-input surface the 24 h gate should add (`delivery_parse`,
  `bridge_parse` are now pure functions, trivially targetable).
* The timing tests are run serially only; `pad_xor_is_content_flat` flaked once
  during a compile-parallel run this review (the documented RESE-14/27 flake mode)
  and passed on the serial rerun — recorded, not a regression (t3s-core is untouched
  by this branch).
* No 32-bit-target build was run (the `gap·16` usize-multiply caveat in R-16 is
  reasoning, not measurement).
* The KDC/endpoint binaries were exercised by reading + unit tests on the parse
  helpers, not by a live kill-the-KDC drill; the death-path claims (FIN/RST,
  timeout bounds) are code-verified, not experiment-verified this pass.
* `gauss_solve_columns`/`kernel_basis` (dispersal) are pub but assume
  consistently-shaped row inputs; ragged input would panic. Callers in-tree are
  consistent; flagged as an API-contract note, not fixed.

## 6. Bottom line

The library layer's attacker-facing arithmetic is in genuinely good shape after the
RESE-26 fix — the sibling sweep found one real but unreachable-through-the-protocol
overflow class (R-8) and no other wrap on attacker-sized inputs. The systems risks
live at the edges the library tests don't reach: the demo binaries' parse paths
(R-1/R-2 — now fixed), lifecycle bookkeeping (R-3, R-6 — fixed), and three design-
owned gaps that deployment planning must carry (R-11 resync trust, R-13 growth/
compaction, R-14 deadlines). Nothing found contradicts the wire-level security
properties; everything found is availability/robustness or memory-hygiene class.
