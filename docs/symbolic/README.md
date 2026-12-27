# symbolic: ProVerif/Tamarin verification of t3s establishment

**Readiness ledger #3: the formal-verification-of-implementation gap. 2026-12-25.**
Note: `proofs/` paths below (the TLA+ cluster, the Lean artifacts) are paths
in the companion research corpus, NOT in this repository; see
[../paper/README.md](../paper/README.md). This report's findings are numbered
DF-1..DF-8, distinct from the formal verification items F-01..F-18.

## What this is

The TLA+ cluster (`proofs/tla-protocol/`, TLC) verifies t3s at the **state-machine
level**: pointer guards, epoch advance, punctual acceptance, resync convergence:
with establishment modeled as *delivery events* (SPEC-NOTES modeling decision 1:
"establishment spans are delivery events, not handshakes"). What TLC deliberately
does not see is the **message-level adversary**: a Dolev-Yao attacker reading,
recording, replaying, splicing, and forging every wire frame.

This directory models that crypto level in ProVerif (applied pi-calculus, all
models RUN, results below) and Tamarin (MSR with real XOR algebra, written but
unexecuted: PARTIAL). The two tool families are complementary, not redundant:

| Guarantee | Checked by | Level |
|---|---|---|
| Pad bytes consumed once, in order (I1, I3, I4) | TLC `PadTapeRatchet` (1.22M states) | state machine |
| Replay/duplicate/reorder rejected (I2) | TLC `NoDoubleAccept`/`OneTimePrep`/`AcceptPrefix` | state machine |
| Resync converges, forward-only (I7) | TLC `ResyncConverges` (liveness) | state machine |
| No KDC state contains K (I12) | `t3s-establish` property tests + **this directory's corruption models** | tests + crypto |
| WC-MAC forgery ≤ 1/q (I11) | Lean `AffineMac`/`PolyMac` | computational |
| **Adversary knowledge on the wire; secrecy of the recombined session pad; authentication of REQ/BRIDGE/DELIVERY/FINISH; injective agreement on epoch labels; no replay at the message level** | **this directory** | **symbolic (Dolev-Yao)** |

The split of labor is exact: TLC answers "can the state machine reach a bad
resource state"; ProVerif answers "can the adversary make a party accept
something it shouldn't, or learn the session pad". Neither subsumes the other.

## Files

| File | Covers | Status |
|---|---|---|
| `t3s-ring.pv` | Span A (ring) + mutual FINISH; 2 sessions on one ring | **RUN, all queries true** |
| `t3s-federated.pv` | Span B: 3 KDCs, DD-24 threshold recombination (t=2, n=3), full REQ/BRIDGE/DELIVERY/KSV/FINISH flow, 2 sessions per tape | **RUN, results below** |
| `t3s-federated-corrupt1.pv` | kdc2 compromised (semi-honest): DD-9 at 1/3 corrupted | **RUN, secrecy holds** |
| `t3s-federated-corrupt2.pv` | kdc2 + kdc3 compromised: DD-9 at 2/3 corrupted (the n−1 bound) | **RUN, secrecy holds** |
| `t3s-resync.pv` | ResyncReq/ResyncAck on the audit pad: authentication of ledger states, echo binding, replay resistance | **RUN, all queries true** |
| `t3s-federated-diag-ksvonly.pv` | EXPECTED VIOLATION: KSV-only confirmation (the demo's path) fails injective agreement | **RUN, violation confirmed** |
| `t3s-federated-diag-label.pv` | EXPECTED VIOLATION: v0 FINISH (tag over nonce only, label in clear) fails label agreement in a network cut | **RUN, violation confirmed** |
| `tamarin/t3s-establish-xorall.spthy` | Span B XorAll with REAL XOR algebra (AC): cancellation/mixing attacks the ProVerif abstraction cannot express | **WRITTEN, NOT RUN: PARTIAL** |

The diagnostics follow `proofs/tla-protocol`'s convention (GroupEpochsDiag*/,
CommitteeFinalityDiag*): an expected-violation model is part of the claim, it
shows the boundary the corrected rule defends.

## How to run

Toolchain (installed on this device 2026-12-25, footprint ≈ 380 MB, far under
the 2-3 GB budgeted; see "Toolchain reality check" below):

```
~/.opam/pv/bin/proverif --version    # ProVerif 2.05
cd docs/symbolic
~/.opam/pv/bin/proverif -in pitype t3s-ring.pv                  # ~30 s
~/.opam/pv/bin/proverif -in pitype t3s-federated.pv             # ~2 min
~/.opam/pv/bin/proverif -in pitype t3s-federated-corrupt1.pv    # ~1 min
~/.opam/pv/bin/proverif -in pitype t3s-federated-corrupt2.pv    # ~1 min
~/.opam/pv/bin/proverif -in pitype t3s-resync.pv                # ~2 s
~/.opam/pv/bin/proverif -in pitype t3s-federated-diag-ksvonly.pv   # expect violations
~/.opam/pv/bin/proverif -in pitype t3s-federated-diag-label.pv     # expect violation
```

Every RESULT line should read `is true` for the first five files; the two
diagnostics should read `cannot be proved` (the expected violations). Raw run
logs are kept alongside (`*-run.log`) with the queries in execution order.

Tamarin (when a Haskell toolchain exists, ~2-4 GB for GHC, NOT installed here):

```
stack install tamarin-prover            # or: cabal install tamarin-prover
tamarin-prover tamarin/t3s-establish-xorall.spthy --prove
```

The .spthy file states its expected lemma outcomes in the header; it needs one
syntax-validation pass against the installed version (written against Tamarin
≥ 1.10 conventions, `builtins: xor`).

ProVerif 2.05 gotchas that cost iterations here (for the next person):
`sid` is a reserved identifier (ProVerif's session-id built-in), the models use
`stid`; tuples are `( … )` not the older `< … >`; and `query x: T; attacker(x)`
is VACUOUS: ProVerif's attacker can coerce any public bitstring to any type, so
secrecy must be queried per concrete private name, or (for computed secrets)
through the secret's USE: each endpoint publishes one OTP-sealed record
(`sealotp(otpmsg, K)`) and the query is `attacker(otpmsg)`, the attacker learns
the payload iff it can unseal, i.e. iff it knows the recombined pad.

## Results

ProVerif 2.05, this machine, 2026-12-25. Full logs in `*-run.log`.

### Span A, ring + FINISH (`t3s-ring.pv`): ALL TRUE

| Query | Result |
|---|---|
| no tagpad key / one-time slot ever leaks (8 names × 2 sessions) | true ×8 |
| B's commit ⇒ A's authenticated intent for the same session id, injectively | true |
| A's commit ⇒ B's commit, injectively | true |

Reading: the FINISH exchange authenticates possession of the carved session
material and binds the session identity, injectively, a replayed FINISH from a
previous session (or a label-spliced one) fails against the fresh per-session
key/slot, and each acceptance maps to a distinct intent. Freshness rides the
one-time pad consumption, exactly as the spec says ("the positional pad, never
the nonce's entropy"), the model makes the nonces public constants and the
result still holds.

### Span B, federated, threshold t=2/n=3 (`t3s-federated.pv`): ALL TRUE

| Query | Result |
|---|---|
| tape keys, REQ pads, delivery stride pads, masks never leak (9 representatives) | true ×9 |
| KDC contribution material never leaks in clear (6 representatives) | true ×6 |
| the recombined session pad never leaks (OTP-sealed probes, 2 sessions, both endpoints) | true ×2 |
| B's commit ⇒ A's intent, injectively (agreement on the epoch label) | true |
| A's commit ⇒ B's commit, injectively | true |
| every accepted DELIVERY maps to a genuine KDC delivery at that tape position, injectively (no replay of DELIVERY) | true |
| every accepted REQ maps to a genuine REQ, injectively (no replay of ESTABLISH) | true |
| every accepted BRIDGE maps to a genuine coordinator bridge, injectively | true |

Reading: (1) the DD-9 masking discipline is sound at the message level, every
share leaves its KDC only XOR-masked under a tape the endpoint holds, and the
recombination needs the honest contributions; (2) the delivery MAC's binding of
`(tape, base, masked)` makes out-of-order/substituted deliveries fail the tag
check, tape order is the only valid acceptance order; (3) the FINISH (hardened
form, see DF-2) gives injective agreement on the session/epoch label both ways.

### Corruption scenarios (DD-9 at the message level)

| Scenario | Session-pad secrecy (OTP probe) | Agreement (B⇒A intent) | Notes |
|---|---|---|---|
| honest federation | true ×2 sessions | true | baseline |
| kdc2 corrupted (1/3) | **true ×2** | true | delivery/bridge auth *from kdc2* is void by definition of corruption; REQ auth (rides A's tape) holds |
| kdc2 + kdc3 corrupted (2/3) | **true ×2** | true | the sharp edge: ANY proper subset of the federation, not merely t−1 |

This is the symbolic counterpart of DD-9's "K is uniform given any proper subset
of shares", and it is STRONGER than the classical threshold phrasing: see DF-8.

The t-of-n threshold structure's recombination algebra is abstracted by private
constructors (`comb3` for assembled columns, `lagrange2` for K = F(0)). This is
sound for every corruption level claimed (≤ n−1): a real adversary recombining
by public algebra still needs the honest KDC's evaluation in clear, which needs
that KDC's tape mask, already queried. With ALL m corrupted the adversary holds
every share and recombination is public knowledge (plain XOR / Lagrange over
GF(2^8)): K falls by assumption, and no symbolic run is claimed for m = n. The
Tamarin model is the artifact that expresses that case with real algebra.

### Resync exchange (`t3s-resync.pv`): ALL TRUE

| Query | Result |
|---|---|
| every applied alignment state was emitted by the peer, injectively (no forged resync can move or burn a pointer) | true |
| every accepted Ack answers a Req the peer actually sent, injectively | true |
| audit MAC key + all four emission slices never leak | true ×5 |

Reading: the audit-pad resync channel is cryptographically sound, a forged
ResyncReq with a hostile ledger state (e.g. a huge `send_total` to burn the
victim's pads forward) cannot verify, and replayed frames fail against the
consumed audit slice. The forward-only alignment arithmetic itself remains
TLC's (`ResyncConverges`).

### Diagnostics (expected violations, both confirmed)

| Diagnostic | Expected | Result |
|---|---|---|
| `diag-ksvonly`: KSV comparison as establishment confirmation | both agreement directions fail (the initiator's own KSV, reflected, commits it) | confirmed: both directions `cannot be proved` |
| `diag-label`, v0 FINISH (tag over nonce only, label in clear, network-cut responder) | B commits the session under an adversary-rewritten label | confirmed: `resp ⇒ init` `cannot be proved` |

## Findings by severity

- **DF-1 (MEDIUM, demo path is not the protocol):** the demo confirms sessions
  by KSV comparison (`implementation-spec.md` §8: "the demo uses KSV
  comparison"), and `ksv_tag` is documented as "an accident detector … not an
  adversarial verifier". `diag-ksvonly` makes that precise: a KSV binds the pad
  bytes, not the peer's participation, and carries no session identity or
  direction, an on-path adversary reflects the initiator's own KSV and the
  initiator commits without the responder having verified anything. The
  authenticated establishment is the FINISH exchange (`t3s-federated.pv`, it
  passes). The demo's KSV path must never ship as wire behavior.
- **DF-2 (MEDIUM, wire v0): the FINISH tag does not cover the epoch label or the
  endpoint identities.** `make_finish` signs exactly one block, the nonce
  (`kdc.rs`); the label rides `FinishMessage` in clear. In-process this is
  anchored (the span sets the label for both sides and `mutual_finish` compares
  against it); in a network cut the responder has no independent label
  expectation (the delivery MAC binds tape/base/bytes, not the session id), so
  the label must be taken from the wire, and `diag-label` shows an on-path
  label rewrite makes the responder commit the wrong epoch label. Fix is one
  line: MAC over `(nonce, sid, epoch0, msgs_per_epoch[, endpoints])`. The
  primary model's FINISH is exactly this hardened form and passes. Note: the
  in-process code already guards the nonce per direction (`fm.nonce != nonce`)
  and separates directions by tagpad key, the gap is the label/identity
  binding in the network cut, not the in-process span.
- **DF-3 (LOW-MEDIUM, wire v0): the DELIVERY tag binds `(tape, base, len,
  masked)` but not the session identity (`req_id`) or the endpoint identities**
  (`from`/`to` ride outside the tag in `delivery_encode`). The model confirms
  substitution and out-of-order acceptance are impossible at the MAC level, and
  a mixed recombination fails the FINISH loudly, but session attribution rests
  on tape order plus that loud failure. v1 improvement: include `req_id` in the
  delivery MAC input (cheap, |K|-independent).
- **DF-4 (LOW, demo plumbing): the demo's BRIDGE is the unauthenticated
  demo-protocol envelope and carries the KSV audit key in clear**
  (`t3s-cli/src/lib.rs` `msg::BRIDGE`: `req_id(4) ‖ session(16) ‖ a ‖ b ‖
  audit_key(32)`), not the MAC'd `BridgeMessage` of `wire.rs` (which the
  spec's flow and the model use). Honest on the localhost demo link ("the
  ceremony is the localhost link"), but if the demo topology is ever treated as
  a network segment, the KSV verifier key leaks to the link and DF-1's path
  becomes fully forgeable. The demo should adopt the wire.rs BRIDGE.
- **DF-5 (LOW, availability, documented trade): every failed verify burns its
  one-time material** (pad parity is an invariant). An on-path adversary can
  burn REQ pads (16 per tape, then re-commission) and delivery strides (16 B +
  |K| per replay) by replaying old frames, the frames are rejected (agreement
  holds in the model) but the material is gone. Recovery is resync /
  re-commission, bounded by the I5 conservation ledger. Worth an ops note in
  deployment-readiness.md.
- **DF-6 (LOW, availability): the audit channel has no resync of its own**
  (`resync.rs`: "recovery there is re-establishment"). An attacker can spend one
  audit slice per forgery attempt; a burned slice forces the genuine peer to
  resend with a fresh slice or re-establish. Bounded by the audit pad's size
  (1 KiB ≈ 64 slices per side at the default layout).
- **DF-7 (LOW, metadata): resync frames carry the full two-direction ledger
  state in clear** (MAC'd, not sealed): exact send/recv counters and OTP offsets
  are wire-visible traffic analysis. Span A's "no metadata" claim does not
  extend to the resync channel. Sealing the state block would consume OTP
  allowance, at minimum, document the exposure.
- **DF-8 (INFO, a bound sharpening, good news): the split-delivery privacy bound
  is n−1, not t−1.** `split.rs`'s own argument, each colluding KDC knows its
  own constant term completely, and ONE honest contribution makes K uniform:
  gives IT-secrecy against ANY proper subset of the federation. The doc's
  "t−1 colluding KDCs learn nothing" is true but understated; `t` governs
  availability/recovery (any t of n assembled columns), not privacy. DD-24's
  baseline (n=3, t=2) therefore tolerates TWO colluding KDCs for secrecy and one
  down KDC for availability. The corrupt2 model verifies this symbolically.
  Suggest rewording split.rs's doc comment so readers don't infer the weaker
  classical bound.

## Toolchain reality check (the brief's mandated disclosure)

- `df -h /System/Volumes/Data` at start: **14 GiB available** (the truth per
  NOTES.md, the Data volume), above the >8 GiB attempt threshold, so the
  install was attempted. Post-install: 19 GiB available (the user's own apps
  freed space concurrently); the install's measured footprint is **~380 MB**
  (opam switch `pv` + OCaml 5.2.1 + ProVerif 2.05, no GUI), far under the 2-3 GB
  estimate. The volume's documented volatility (2.3→22 GiB swings) remains the
  standing caveat.
- opam 2.6.1 was present but had no compiler switch. The opam package for
  proverif 2.05 pulls `lablgtk` (the optional GUI) → GTK/pkg-config: NOT
  installed; instead ProVerif 2.05 was built from source (opam's own cached
  extraction at `~/.opam/pv/.opam-switch/sources/proverif.2.05`) with
  `./build` against the switch's ocamlopt, binary copied to
  `~/.opam/pv/bin/proverif`. `proverif-interact` (GUI) is not built, not
  needed for batch verification.
- Tamarin was NOT installed (Haskell/stack ≈ 2-4 GB and a long build; the disk
  gate cleared ProVerif's budget, and the Tamarin model is the durable
  artifact), hence the Tamarin half is PARTIAL by design, with exact run
  instructions above.

## Modeling decisions worth knowing (the ones that could mislead)

1. **The FINISH in the primary models is the hardened form** (label + endpoints
   inside the tag). v0's `make_finish` signs only the nonce, that delta IS
   finding DF-2, and the diag proves it. When the one-line fix lands, the
   implementation and `t3s-federated.pv` converge; until then the primary model
   documents the target state, not the shipped one.
2. **The recombination is expressed by private constructors** in ProVerif:
   sound for ≤ n−1 corruption (see Results), and deliberately NOT a claim about
   m = n; the Tamarin model covers the algebraic case.
3. **Per-session material is fresh names**, the symbolic form of
   NoCarveOverlap/lockstep carving. The pointer arithmetic that guarantees it
   is TLC's; the model consumes the consequence.
4. **Events fire before outputs** (the commit/running discipline), an
   interleaving artifact otherwise lets the adversary complete the peer's step
   before the sender's event line runs, producing false violations. The resync
   model caught this the hard way.
5. **Two sessions ride every tape** (live establish + the next carve / a prep
   epoch's split_deliver) so replay of session-1 frames into session-2
   positions is inside every query. Prep's one-time open (TLC `OneTimePrep`)
   is represented by session 2's injective events, not a separate state machine.
6. **The KSV audit key is modeled as ceremony-delivered** (out-of-band); the
   demo's practice of shipping it over the control link is DF-4.
7. **Not modeled (and where to look instead):** ledger arithmetic and pointer
   guards (TLC), the OTP data plane after establishment (TLC + transport
   tests), group epochs (TLC `GroupEpochs`), the persistence layer
   (`persist.rs`, its masked-share records contain no KDC contribution, so
   they add no symbolic capability; durable retention of a KDC's own
   contribution WOULD retroactively reconstruct past session pads, worth an
   explicit erasure rule if the KDC state ever persists shares).
