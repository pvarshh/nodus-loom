# Wire format v1, the concrete design

**Status: APPROVED and implemented on the v1 branch (clean break; nothing
v1 merges until the verification gates hold).** Supersedes
`docs/wire-v1-proposal.md` as the concrete layout; the proposal's candidate
table and its honest redundancy decomposition remain the background.

## 0. Decision summary

* **Clean break, no negotiation.** No v0 fallback, no capability exchange, no
  transition frames. Zero deployments exist; the public release is
  experimental v0.1.0. A version negotiation surface would be a downgrade
  path with no deployment to serve; skipping it removes that attack class
  entirely. The version byte stays in the header so a FUTURE v2 breaks as
  loudly as v1 does against v0 (`BadVersion` on the first byte), not so v1
  and v0 can interoperate.
* **Single-stream per link is v1 semantics.** The 16-byte per-frame
  `stream_id` is dropped and bound at establishment instead. This is a
  semantic restriction, stated up front, not hidden in a flag bit.
* **Per-frame overhead: +30 counted bytes** (4 link prefix + 10 header + 16
  tag), down from v0's +54. The proposal's most aggressive candidate listed
  +29; that figure is unreachable: the packed control byte needs a 4-bit
  type field because the frame enum has NINE types, not eight (Data, Req,
  Bridge, Delivery, Finish, ResyncReq, ResyncAck, GroupEpoch, TierAnnounce).
  A 3-bit type field cannot name TierAnnounce. The design below packs
  type/tier/flag into one byte at exactly 8 bits, no spare bits, and the
  version byte is the evolution seam.

## 1. The frame layout

On the link, after the existing 4-byte LE length prefix (unchanged, cap 64
KiB at `link::MAX_FRAME`):

```
┌──────┬───────────────────────────────┬───────────┬──────────┬─────────┐
│ ver  │ ctl                           │ epoch     │ seq      │ payload │
│ 1B=1 │ 1B                            │ u32 LE    │ u32 LE   │ len B   │
└──────┴───────────────────────────────┴───────────┴──────────┴─────────┘
  header = 10 bytes (little-endian scalars)    tag = 16 B (WC, one-time)
```

`ctl` bit layout (8 bits, exactly consumed):

```
  bits 0-3   frame type  (9 values used, 0..8; 9..15 rejected)
  bits 4-6   tier        (5 values used, 0..4; 5..7 rejected)
  bit  7     OTP-protected payload (v0 flags bit 0, unchanged meaning)
```

* `payload len` is NOT on the wire. It is `frame_body_len - 26`, where
  `frame_body_len` comes from the link prefix. The maximum payload grows
  from 65486 B to 65510 B (`MAX_FRAME - 26`); the session's pre-consumption
  `PayloadTooLong` check follows the same constant.
* The WC tag covers `ver ‖ ctl ‖ epoch ‖ seq ‖ payload`, exactly the v0
  shape `header ‖ payload`, one 16-byte one-time pad slice per frame. The
  tagpad consumption schedule, the pad-parity invariant, the burn-on-fail
  rule, and the resync ledger block are untouched.
* The MAC input's length binding moves, it does not weaken: v0 carried
  `pay_len` inside the MAC'd header; v1 binds the total length inside the
  MAC as the encoding's block 0 (the length block `fold_message` prefixes)
  plus the strict link-prefix framing outside it. The 4-byte prefix was
  never MAC'd in v0 either. A hostile prefix that merges or splits frames
  only changes which bytes the fold covers, and the fold still ends at the
  attacker-chosen boundary with a tag check the attacker cannot pass beyond
  the standing 2^-128 per message.
* Domain separation across versions is structural: a v0 MAC input starts
  with the 4 magic bytes `T3S1`, a v1 MAC input starts with `0x01`. A v0
  frame can never satisfy the v1 check and vice versa, before any crypto.

## 2. What is dropped, and what each drop costs

| dropped | bytes | security role | replacement | honest cost |
|---|---|---|---|---|
| magic `T3S1` | 4 | accidental-misuse canary | none | a pasted frame fails later (at the version check) and less loudly; debugging nicety only, never a security control |
| payload_len | 2 | redundant bound inside the MAC'd region | link prefix + the MAC's length block | self-describing frames are gone: a v1 frame without its link prefix cannot be parsed; the audit-log convenience is lost, documented |
| stream_id | 16 | per-frame stream demux + splice defense | FINISH binding + single-stream-per-link | multiplexed links are NOT possible in v1; a future mux needs v2 or a link-level subframing, see section 3 |

## 3. The stream binding (the load-bearing re-check)

Per-frame `stream_id` did three jobs in v0; v1 replaces each:

1. **Demux when one link carries several streams.** v1 removes this
   capability: one session per link, by definition. The `Session` object is
   the demux. The demos and the bulk path already run exactly this shape.
2. **Cross-session splice defense.** A frame lifted from session X's link
   and replayed into session Y's link verifies under Y's MAC key only if
   the carves coincide, which is a session collision, not a splice. The
   probability bound is unchanged (2^-128 per attempt under the session's
   own key, the same bound the rest of the tag carries).
3. **Same-session replay.** Unchanged: the punctuality gate rejects it
   before any pad moves (invariant I2), exactly as in v0.

The binding that makes this sound already exists and is ALREADY MAC'd:
`finish_blocks` (t3s-establish `kdc.rs`) signs stream_id as block 2 of the
four-block FINISH MAC input, and the FINISH wire form (72 B, D-8's exact
tuple: requester ‖ peer ‖ nonce ‖ tag ‖ stream ‖ epoch0 ‖ msgs_per_epoch)
carries it. **The FINISH format is an establishment-layer format and is NOT
changed by v1.** The REQ (51 B), BRIDGE (48 B), DELIVERY (60 B) and FINISH
(72 B) forms are untouched; v1 touches only the transport session frame.

**D-8 re-check conclusion:** the FINISH injectivity harness
(`finish_identity_injective`, `finish_wire_roundtrip_and_strict_decode`)
needs no port; the binding that authorizes streamless frames is the same
MAC'd block that exists today. What v1 adds is the structural rule that the
link carries exactly the stream FINISH bound.

## 4. What does not change

* The WC-MAC construction, the fold algebra, the per-session hash key from
  the tagpad head, the one-time pad discipline, the 2^-128 / <= n/q bounds
  (Lean `AffineMac` / `PolyMac`). No Lean statement is re-proved; v1 changes
  the byte encoding of the message, and the fold bound is over any message
  encoding of equal or smaller block count (the v1 header is SHORTER, so
  n does not grow).
* The guards: epoch-coupled send guard, punctual receive gate, per-direction
  auto-advance, resync-from-ledger, the budgets. Resync frames ride the v1
  frame format through the same encoder seam (their 28-byte state block is
  payload, untouched).
* The tagpad/OTP carve layout, the establishment spans, the group and
  dispersal crates, the pad and field cores.
* The link framing: 4-byte LE prefix, 64 KiB cap, strict parser.
* The FoldPool and every performance lever's arithmetic (the v1 header
  shrinks the fold's block count by a constant 3 blocks).

## 5. Implementation shape (after the ruling)

* `wire.rs`: `WIRE_VERSION = 1`, `HEADER_LEN = 10`, the v1 encoder stays the
  single `encode_header_into` seam (same signature minus `stream_id`, plus
  the packed ctl byte), `decode_frame` loses the magic and declared-length
  checks, gains the ctl range checks. Strict-parse discipline kept: version,
  type range, tier range, truncation are hard errors.
* `link.rs`: unchanged. `FrameReader` keeps serving exactly one frame body
  per prefix, byte-identical arrival-pattern tests carry over.
* `session.rs`: `Frame` loses `stream_id`; the send path writes the v1
  header; the recv path folds over the canonical 10-byte header rebuilt from
  parsed fields (the two-directions-cannot-drift property is preserved: one
  encoder serves both directions).
* `resync.rs`, `conn.rs`: type and dispatch unchanged; v1 decode covers
  them through the same seam.
* Version bump and docs land in the same change; v0 byte-layout pins in
  tests are rewritten against v1 (v0 stays documented in the proposal, the
  corpus, and git history).

## 6. The symbolic-verification plan (gate order)

1. **Lean (no-op, verified):** the fold bound statements are parametric in
   the message encoding; the v1 MAC input is a shorter encoding of the same
   shape. No statement changes, no re-proof. This is asserted, not hand-waved:
   the property suite's encoding-injectivity tests re-run against the v1
   encoder.
2. **ProVerif, re-run all-true:** the seven models under `docs/symbolic/`
   abstract the MAC as `mac(mkey, bitstring, slot)` and model establishment,
   FINISH, and resync at the message level; the per-frame header layout is
   below that abstraction. The models' ground-truth pointers cite
   `wire.rs`/`session.rs`; those comments are updated to v1, no query
   changes are expected, and all seven are re-run to all-true on the v1
   tree. The resync model's "MAC'd over its FULL frame" statement remains
   exact for v1 (the tag still covers header + payload + the state block).
3. **Kani, ported + extended:** the FINISH harnesses need no port (section
   3). New harnesses, mirroring the established shapes: (a) the v1 header
   encoder/decoder is a bijection on its image and `decode` is total
   (panic-free) on arbitrary buffers of any length, all non-conforming
   inputs rejected with a typed error; (b) the session payload-cap property
   (`max_payload + 26 == MAX_FRAME`, no arithmetic overflow anywhere in the
   pre-consumption checks); (c) the ctl byte roundtrip over the full type
   and tier ranges. Unwind bounds follow the existing header-copy strategy
   (fixed-size loops, concrete trip counts). Kani runs are campaign-class
   and take a scheduled slot.
4. **Property + differential tests:** every transport property suite
   (pad parity, replay rejection, resync convergence, arrival-pattern frame
   byte-identity) re-run against v1; the in-place receive path (a bulk-path
   companion change, separate from v1) is pinned bit-identical to the
   materialized path on accept, reject, and pad state.
5. **Constant-time re-audit:** every changed path (encoder, ctl decode,
   range checks, the bulk-path additions) is instruction-level audited;
   branches exist only on public wire bytes and public lengths, matching
   the v0 stance in `wire.rs` and `ct_eq`. Release-profile dudect canaries
   re-run.
6. **Docs, sibling-swept:** implementation-spec section 4 rewritten for v1
   (v0 documented as history), the proposal marked superseded, README and
   benchmark-comparison overhead rows re-measured in the counted-wire mode
   (+54 becomes +30), RESULTS gains the stage section with exact measured
   cells, CHANGELOG and IMPL-NOTES record the decision (including the
   single-stream-per-link rule and the corrected +30 vs the proposal's +29),
   constant-time-audit gains the changed-path appendix, deployment-readiness
   carries the recount. Before any docs push: the sibling sweep greps every
   number, path, and codename across README, docs, and PDFs.

## 7. Open risks, stated

* The magic canary loss makes misuse debugging strictly worse (a wrong-transport
  frame now fails at the version byte with `BadVersion`, which is still loud
  but names no format).
* Self-describing frames are gone; anything that today reads frames without
  a link prefix must keep a v0 reader.
* Single-stream per link is a real restriction. If multiplexing becomes a
  requirement, the honest path is a v2 with an explicit mux extension, not
  a v1 flag-bit hack (there are no spare bits).
* v1 saves 24 B/frame/direction; at 1500 B payloads that is about 0.8
  percent of a frame, so v1 is a wire-efficiency and crossover move
  (the crossover moves from v0's about 33 KiB to the first place Go's
  writer splits a record, about 16 KiB; re-measured in the counted-wire
  mode), not a throughput lever. The throughput levers
  are the bulk-path structural work, measured separately so the two effects
  never share a number.
