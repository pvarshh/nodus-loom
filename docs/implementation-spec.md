# implementation-spec, wire format v0, establishment flows, invariant list

**Status:** the implementation contract (the merged waves build against it).
**Sources:** 15-tls-successor.md (§3-§7), 09-otp-economics.md (§2-§3),
07-authentication-without-signatures.md (§3, §8), 16-group-ratchets.md,
11-secret-sharing-storage.md (§1-§2, §5-§6), 08-key-predistribution-topologies.md
(§5), COVERAGE.md DD-1…DD-23, and the machine-checked artifacts:
`proofs/tla-protocol/PROOF-STATUS.md` (PadTapeRatchet, GroupEpochs,
CustodyLedger, NotaryZone) and `proofs/it-primitives/PROOF-STATUS.md`
(HashMac/AffineMac/PolyMac, Ramp, KGH). Deviations from the research docs are
listed in IMPL-NOTES.md, not here.

## 0. The one-sentence shape

t3s is predistribution-native transport: every secret is carved **positionally**
from delivered fresh entropy, no KDF, no derivation, no computational
assumption on the data path (DD-1, DD-12), so the implementation's entire
cryptographic surface is XOR, one universal-hash family, and secret sharing.

## 1. The uniform session carve (15 §3.1)

Every establishment span produces the identical object from a delivered pad
`K` (default |K| = **5 KiB: 5120 B: `CarveLayout::DEFAULT`**: five 1-KiB
slices including the 1 KiB prep stock; the 4-KiB figure seen elsewhere is
the prep=0 core: D-3, the spec-conformance sweep):

```
K = [ tagpad_send | tagpad_recv | otp_allowance | prep_slice? | audit_pad ]
      (positional slices; the layout is a wire-level commitment)
```

Positional sub-rules (both endpoints derive identically from identical bytes;
still zero derivation):

* **Session hash key:** the first 32 bytes of each direction's tagpad ARE the
  affine key `(a, b)` ∈ GF(2^128)² (`SessionCarve::session_mac`). Hash keys
  amortize over the session (07 §3 / Stinson); pads never do.
* **OTP direction split:** the `otp_allowance` slice divides positionally:
  first half A→B, second half B→A (`Session::from_carve`). A shared
  undivided stream would collide under interleaved sends.

## 2. WC-MAC (07 §3; Lean `AffineMac`/`PolyMac`)

* Tag = `h_key(m) ⊕ pad`, pad one-time 16 B per message from the direction's
  tagpad, consumed strictly in order and erased behind the pointer.
* `AffineKey`: `h_(a,b)(m) = a·m ⊕ b` over GF(2^128). The exact family Lean
  proved strongly universal with one-transcript substitution forgery ≤ 1/q =
  **2^-128** (`affineFamily_key_unique`, `affineFamily_substitution`).
* Multi-block messages are folded Horner-style AT THE SECRET KEY ELEMENT
  (`sign_folded` evaluates the blocks as a polynomial at `a`, then masks by
  `b`); a fixed public fold point is a probability-1 forgery, the core
  audit's finding, fixed in `t3s-core` and mirrored in `t3s-groups`. The
  polynomial workhorse `PolyMac` carries the `polyFamily_substitution_ratio`
  bound ≤ n/q, at the transport cap n ≤ 2^20 blocks, ≤ **2^-108**.
* Message encoding is injective by construction: `message_blocks` prefixes
  the payload length as block 0 (zero-padding alone would be ambiguous; the
  wire header's length field is inside the MAC'd region as well).
* Tag comparison is constant-time (`ct_eq`); a failed verify burns its pad
  slice exactly as a successful one does (pad parity is an invariant, not a
  hope). Consequence, documented as a deliberate choice: a MAC failure
  behaves like a lost record, both sides advance, recovery is
  resync/retransmit, never a pad rewind.
* Field: GF(2^128) with `x^128 + x^7 + x^2 + x + 1` (reduction constant
  0x87 in polynomial basis); table-free, branch-flat multiply (DD-22's
  access-flat discipline). GF(2^8) over `x^8 + x^4 + x^3 + x^2 + 1` serves
  the sharing constructions.

## 3. Establishment flows (15 §3)

### 3.1 Span A, ring (`RingSpan`)

1. Both peers hold identical copies of a combinatorial ring pad.
2. `establish_pair` carves the next session pad from BOTH copies in lockstep
   (monotone ring pointers; `NoCarveOverlap` at the ring-stream level).
3. Mutual FINISH: each side signs a fresh nonce under its carved send-key;
   the peer verifies under the matching receive slice. One round trip,
   no directory contact, no metadata.

### 3.2 Span B, federated split delivery (`FederatedSpan`, DD-9)

The internet default. m KDC nodes (baseline m = 3), each with its OWN entropy
source:

```
A → KDC     T3S-REQ  {A, B, nonce, caps, epoch_count}    [WC-MAC over tape T_A]
KDC_A → KDC_B  T3S-BRIDGE {A, B, req_id}                 [WC-MAC over T_AB]
KDC_i (i ∈ 1..m):  s_i ← own source;  ship s_i ⊕ next(T_{x,i}) to x ∈ {A, B}
                   [each delivery WC-MAC'd under that tape]
A, B:  K = ⊕_i unmask(next(T_{x,i}), masked_i)            [ledger-checked]
A ↔ B  T3S-FINISH {first MAC'd frames}                    [consumes tagpad]
```

Invariants made structural here:

* **No KDC holds K**, member i knows only its own `s_i`; K is uniform given
  any proper subset of shares. Every delivery leaves the node XOR-masked.
* Tape consumption is O(m·|K|) per endpoint (linear, 08 §4's
  session-count pricing); every delivery is double-entered: custody moves on
  the holder's ACK, never the dispatch (`t3s-tape`).
* **Prep (0-RTT, 15 §5):** `prep_deliver(a, b, m)` batch-delivers m sealed
  carves; each opens exactly once (`PrepEpoch::open` →
  `AlreadyOpened` on replay = TLC `OneTimePrep`).
* v0 carries the docs' literal XOR-share flow (15 §3.3); the t-of-n
  *availability* reading of 08 §5.1 needs a DKG-style threshold construction
  and is an explicit open seam (`SplitStyle`, see IMPL-NOTES).

### 3.3 Span C, physics-supplied (`PhysicsSpan`)

Pads from a [`KeySource`] (QKD/SKG/courier/ceremony) carved directly,
KDC-free. The pluggable source is the DD-5 seam. A KSV tag (below) rides
every physics/federated establishment.

### 3.4 Tier labels and the fallback ladder (R7, 15 §6)

`Tier ∈ {Ring, Federated, Physics, InterimT2Labeled, PlaintextLoud}`;
every session carries its tier; the ladder downgrades labels loudly, never
silently. `InterimT2Labeled` material is burned (`BurnedOnSignal`) on the
T2 trigger, assume-lost, not downgraded (R-03).

### 3.5 KSV (09 §2 item 7): DEMO-ONLY

`ksv_tag(pad, audit_key)`, a MAC-checksum of the session pad under an audit
key with a fixed public pad. An *accident* detector (mislabeled media, divergent
recombination), not an adversarial verifier; the fixed pad means it is not a
one-time construction. **DEMO-ONLY, never a production confirmation path
(docs/symbolic F-1, confirmed symbolically in `docs/symbolic/
t3s-federated-diag-ksvonly.pv`): a KSV binds the pad bytes, not the peer's
participation, an on-path adversary can reflect the initiator's own KSV and
the initiator commits. The authenticated establishment is the FINISH
exchange (§3.6); the KSV comparison is the demo's printed sanity check.**

### 3.6 The key-offset split (documented invariant)

An established session's tagpad consumption splits by establishment path:

* **In-process-established sessions** (`RingSpan`/`FederatedSpan`/
  `PhysicsSpan` `establish_pair` → `mutual_finish`): the FINISH exchange
  consumes the per-direction tagpad head: 32 B directional key + 16 B pad
  slice per direction, so transport keys derive from **tagpad offset 48**.
* **The CLI path** (no in-process FINISH; sessions are confirmed by the
  demo-only KSV check per §3.5): transport keys derive from **tagpad
  offset 0**.

**Each flow is self-consistent across both endpoints**, the split is by
establishment path, not by endpoint, and no session mixes the two layouts.
The wave that wires real FINISH onto the wire MUST record which layout a
session used (a `finished` flag or equivalent in the session state); until
then, the layout is a property of the flow that created the session, pinned
here as the contract.

## 4. Wire format v1 (15 §7; the approved design, `docs/wire-v1-design.md`)

```
┌──────┬─────────────────────────────────┬─────────┬────────┬─────────┐
│ ver  │ ctl                             │ epoch   │ seq    │ payload │
│ 1B=1 │ 1B: type(4) ‖ tier(3) ‖ otp(1)  │ u32 LE  │ u32 LE │ len B   │
└──────┴─────────────────────────────────┴─────────┴────────┴─────────┘
 header = 10 bytes                                        tag = 16 B (WC, one-time)
```

* `type ∈ {Data, Req, Bridge, Delivery, Finish, ResyncReq, ResyncAck,
  GroupEpoch, TierAnnounce}` (nine values, bits 0-3; 9..15 rejected).
* `tier` mirrors `Tier` (0 ring … 4 plaintext-loud, bits 4-6; 5..7 rejected).
* Bit 7 of `ctl`: payload is OTP-protected (15 §7's `payload|otp_ciphertext`).
  The control byte is fully packed; there are no spare flag bits.
* The tag covers `ver ‖ ctl ‖ epoch ‖ seq ‖ payload` under the direction's
  next 16 pad bytes, one 16-byte slice per frame, exactly the v0 shape.
* The payload length is NOT on the wire: `frame_len - 26` from the link
  prefix. The authentication binding v0 carried in the header's `pay_len`
  moves to the link prefix plus the fold's block-0 length block (inside the
  MAC); the 4-byte prefix was never MAC'd in v0 either. Maximum payload:
  65 510 B (`MAX_FRAME` 64 KiB minus 26).
* `stream_id` is bound at establishment: FINISH MACs the epoch label's
  stream id (`finish_blocks` block 2), and v1 semantics are one session per
  link. A frame lifted from another session fails the tag at the standing
  bound; same-session replay fails the punctuality gate. The v0 per-frame
  stream check is structurally unreachable, not weakened.
* Domain separation: a v1 MAC input starts with `0x01`, a v0 MAC input with
  `T3S1`; no byte sequence satisfies both parsers. A v0 frame against a v1
  endpoint fails loudly at the version byte (`BadVersion(b'T')`).
* The pad offset is NOT on the wire: it is derived positionally from
  `(epoch, seq)`, sound because the send guard below makes the label match
  the pointer by construction.
* Link framing: 4-byte LE length prefix, cap 64 KiB (DoS-bounded parser).
* Parsing is strict: version, type range, tier range, and a body shorter
  than one frame are hard errors (28 §4's tiny-parser rule). v1 loses v0's
  internal declared-length cross-check and its audit-log self-description
  (a frame without its link prefix cannot be parsed); both are documented
  design losses (`docs/wire-v1-design.md` §2).

### 4.1 Wire format v0 (superseded; history and corpus)

v0 shipped to the public release v0.1.0-experimental and stays documented in
the git history and the test corpus. Its header was 34 bytes (magic
`"T3S1"` 4B, ver 0, type, tier, flags, epoch u32, seq u32, stream_id 16B,
pay_len u16 LE) + 16 B tag = +54 counted B/frame/direction with the link
prefix. Nothing in the v1 tree speaks v0; the version byte makes the refusal
loud, and a future v2 breaks the same way.

## 5. Session state machine (15 §4; the TLC pins, encoded)

One epoch = `msgs_per_epoch` message slots per direction.

* **Send guard (epoch-coupled, the TLC-caught hole, `PadTapeRatchet`
  invariant 1.9):** `consume_slot` refuses once the epoch's window is full;
  the label cannot outrun the pointer. **Epoch advance is per-direction
  (deviation-15; docs/IMPL-NOTES.md §3 transport decisions): each direction's label is guarded by
  its own pad pointer, the sender's side auto-advances at its own window
  boundary exactly as the receiver's does, and a direction's label can
  never outrun its own consumed count (`sent == msgs_per_epoch` in THAT
  direction; the receiver's boundary is `recv == msgs_per_epoch` in its
  own). The joint both-directions advance (`sent == recv == msgs_per_epoch`
  advanced together) is the TLC model's single-shared-pad abstraction, not
  the byte transport's rule, gap ⟹ halt-and-resync, never silent skip
  (1.8 `EpochContiguous`).**
* **Receive guard (1.4 `NoDoubleAccept` / 1.6 `AcceptPrefix` / 1.10
  `PunctualTape`):** accepts ONLY the exact expected `(epoch, seq)`;
  replay, duplicate, reorder, stale epoch all rejected without touching
  state beyond what acceptance would have moved.
* **Resync from ledger state (15 §4, 09 §3):** `resync_to_peer(peer_sent,
  peer_otp_offset)` aligns the holder FORWARD, burns the gap in tagpad and
  OTP allowance, and returns the burned bytes for the ledger write-off.
  Never rewinds, never re-delivers (`ResyncConverges` safety form,
  `CustodyLedger.ResyncRestamps`).

## 6. The invariant list, each mirrored as a property test

| # | Invariant | Source (machine-checked) | Where mirrored |
|---|---|---|---|
| I1 | NO-REUSE: pad bytes consumed exactly once, in order, erased behind the pointer | PadTapeRatchet 1.2/1.3 (`NoPadReuse`, `NoCarveOverlap`); F-04(ii) | `t3s-core` pad tests; `t3s-transport` `no_reuse_under_random_sending` |
| I2 | REPLAY-IMPOSSIBLE: replay/duplicate/reorder rejected; prep opens once | 1.4/1.5/1.6; F-04(iii) | `replay_and_reorder_are_rejected`; `PrepEpoch::open` test |
| I3 | EPOCH-FS: monotone epoch advance; the send guard is epoch-coupled; erasure behind the pointer | 1.7/1.8/1.9; DD-12 | `epoch_advance_requires_full_consumption`; carve erasure tests |
| I4 | PUNCTUAL DELIVERY: material accepted only at the ledger's expected pointer | 1.10 `PunctualTape` | `t3s-tape` `receive` guard + transport tests |
| I5 | LEDGER CONSERVATION: issued = acked + outstanding + lost (issuer); received = consumed + reserved + destroyed (holder), checked after EVERY mutation | F-05 | `t3s-tape` `check_conservation` + replay/fork tests |
| I6 | NO-DOUBLE-CUSTODY: a delivery ACK completes at most once; custody moves on the ACK, not the send | CustodyLedger 6.2/6.3 + 6.D1 diagnostic | `duplicate_ack_is_rejected_no_double_custody` |
| I7 | RESYNC CONVERGES: align forward, burn the gap, never rewind | `ResyncConverges`; `ResyncRestamps` | `resync_converges_from_lost_records`, `resync_burns_gap_and_converges_without_rewind` |
| I8 | FORK-FREEDOM: ledger event logs are append-only; replay of a prefix is a valid earlier state; two honest replays converge | NotaryZone 5.5 (`NoForkEver`), 5.3 (`LogsArePrefixes`) | `replay_reconstructs_counters_fork_freedom` |
| I9 | GROUP FS AT THE BOUNDARY: removal = mail stops; removed members hold nothing at/after their removal epoch; no post-removal reads; stale epochs closed for composition | GroupEpochs 2.2/2.3 + diagnostics 2.D1/2.D2 | `t3s-groups` exhaustive model check + behavior tests |
| I10 | RAMP SEMANTICS (erratum⁴): Yamamoto recovers at k=ℓ, perfect below t=k−L, overhead n/(ℓ−t); direct ramp recovers at ℓ+t, NOT at ℓ | Lean `Ramp.lean` (`ramp_reconstruct_full`, `ramp_perfect_below`, `ramp_grace_bound`, `ramp_overhead_log`) | `t3s-dispersal` codec tests (all 45 subsets at menu default; constructive perfect-below-t; grace-window dimension) |
| I11 | WC-MAC BOUND: the affine family's forgery ≤ 1/q, mirrored as a universal-hash property test, not a KAT | Lean `AffineMac`; DD-23 | `t3s-core` field axiom tests + MAC sensitivity tests |
| I12 | SPLIT-DELIVERY PRIVACY: no KDC state contains K | DD-9 | `t3s-establish` span tests |

Exhaustive-bounds honesty: the Rust mirrors run at REDUCED bounds plus
randomized deep runs; the full-scale TLC bounds remain the proof cluster's
job (TLC ran 1.22M states for PadTapeRatchet). The mirrors exist so an API
change that breaks a verified invariant fails CI immediately (DD-23's
conformance posture, implemented).

## 7. Entropy (Layer 0)

`KeySource::fill` is the only door entropy enters through. `OsRngSource`
(getrandom) is the **development simulator of the physics supply**;
`ConcatSource` XOR-combines ≥ 2 sources (04 §3.1's multi-source rule:
"combine until no single trust failure reaches the output"; F-11's
independence premise is empirical and untested by any code here);
`DeterministicSource` is TEST/DEMO ONLY and loudly labeled. Certification
(SP 800-90B lineage, provenance-from-birth ledger entries) is a deployment
artifact, see deployment-readiness.md.

## 8. What v0 does not do yet (the open seams)

Delivery scheduling across a live federation, persistence (ledgers are
in-memory), delivery trees (OQ-26), the on-wire FINISH exchange (the demo
uses KSV comparison), t-of-n split availability, DC-nets, committee MPC
(adopt-not-build), and the grace-window leak quantification harness
(OQ-21's acceptance test). Each is named with its API hook in IMPL-NOTES.md.
