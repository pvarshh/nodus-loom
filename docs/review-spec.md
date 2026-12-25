# review-spec — independent spec-conformance matrix (RESE-34)

**Scope:** does the implementation implement what the documents say, and do
the documents agree with each other? Sources checked: `implementation-spec.md`
(wire v0), `institutional/ietf-draft-t3s.md` §3–§9 + appendices (the draft was
written *from* implementation-spec — translation drift is a first-class
finding), docs 15/16/07/08/09 normative claims, COVERAGE.md's DD ledger
(DD-1..24, load-bearing rows spot-verified), and `deployment-readiness.md`
(re-verified claim by claim; corrected in a patch on this branch).
**Method:** every normative clause mapped to a code location and read against
it; baseline re-verified from source (194 source tests at b2ed0ed, 196 on
this branch, private-target run 196/196 green — see §5 for the shared-target
count-contamination finding; zero warnings; both demos green); machine-check
artifacts (Lean/TLC/ProVerif) taken at their corpus status, not re-run (that
is the proofs cluster's lane; the ProVerif *models* were read to check what
shape the code must match).

Statuses: **CONFORMING** (clause ↔ code agree) · **NOTE** (agree, with a
recorded scope limit) · **DIVERGENT-EXPLAINED** (differ, difference is a
documented decision) · **DIVERGENT** (differ with no covering decision —
triaged below). Divergence dispositions per the brief: *spec wrong* → flagged
for the loop thread (§6); *code wrong* → fixed on this branch with tests (§7).

## 1. Verdict

The implementation is a faithful rendering of the spec corpus on every
load-bearing path I checked: the carve layout, the WC-MAC families (Lean-
faithful, post-fix), pad streams and erase-after-consume, the wire v0 frame,
both guards, resync, the double-entry ledgers and their conservation
identities, split delivery (both SplitStyles), prep, groups semantics,
dispersal per the erratum-corrected menu, entropy sources, and the DD-23
trace harness. Seven divergences found (§3–§4): two are stale spec/draft
sentences describing a *fixed defect* (the fold point), one is a code-vs-model
gap the machine-validated model proves the stronger shape for (FINISH identity
binding — **fixed on this branch**), one is a wire-version byte mismatch
between the draft and the code, one is a size-constant drift (|K| 4 KiB vs the
code's 5 KiB), one is a normative-epoch-advance sentence the code deliberately
deviates from (documented), and one is a stale v0-honesty list. The readiness
ledger predates the hardening wave; its corrections ship as a patch on this
branch.

## 2. Conformance matrix — implementation-spec.md

| Spec clause | Code location | Status | Note |
|---|---|---|---|
| §0 one-sentence shape: no KDF, no derivation, XOR + one universal-hash family + secret sharing (DD-1, DD-12) | `t3s-core/src/pad.rs`, `encrypt.rs`, `mac.rs`; no derivation call exists in the tree | CONFORMING | every "key" is a positional slice; grep for derive/KDF/HKDF: only comments |
| §1 carve `K = [tagpad_send \| tagpad_recv \| otp_allowance \| prep? \| audit_pad]` as a wire-level commitment | `t3s-core/src/carve.rs` `SessionCarve::carve` | CONFORMING | strict `PadTooSmall` refusal |
| §1 "default \|K\| = 4 KiB, `CarveLayout::DEFAULT`" | `carve.rs` `DEFAULT` = 5 × 1024 = **5120 B** | **DIVERGENT** (D-3) | doc 15 says "say 4–16 KB" (soft); implementation-spec hardened 4 KiB; code's DEFAULT is 5 KiB and *its own comment calls it "the 4 KiB session pad"*. The 4-KiB reading matches the layout with `prep = 0`; the shipped default includes the 1 KiB prep slice. Triaged §4 |
| §1 hash key = first 32 B of each direction's tagpad = `(a, b)` | `carve.rs::session_mac` | CONFORMING | caller-side key copy erased; stream copy erased at carve |
| §1 OTP direction split: first half A→B, second half B→A | `t3s-transport/src/session.rs::from_carve` | CONFORMING | positional, no derivation (IMPL-NOTES dev 3) |
| §2 `tag = h_key(m) ⊕ pad`, pad one-time 16 B/order/erased | `t3s-core/src/mac.rs::SessionMac` | CONFORMING | exhaustion → `None`, never reuse |
| §2 `AffineKey`: `h_(a,b)(m) = a·m ⊕ b`, forgery ≤ 2^-128 | `mac.rs::AffineKey` | CONFORMING | exact Lean `affineFamily` |
| §2 "Multi-block messages are folded Horner-style **at the field generator x** (`sign_folded`)" | `mac.rs::sign_folded` → `poly_at_key(self.a, …)` folds **at the secret key element a**, `PolyMac` multiply-last Horner | **DIVERGENT** (D-1) | spec text describes the skeleton's *forgeable* pre-fix fold (RESE-14: bit-flip-pair probability-1 forgery; fixed with regression tests pinning `verify == false`). The code is right; the spec sentence is the pre-fix form. Same stale sentence in the I-D §4.3.2. HIGH doc severity: an implementer following the spec text ships the probability-1 forgery |
| §2 `PolyMac` bound ≤ n/q; ≤ 2^-108 at n ≤ 2^20 blocks | `mac.rs::PolyMac`; transport payload cap 64 KiB → ≤ 4097 blocks | CONFORMING-NOTE | no explicit block-count check; the u16 `pay_len` + 64 KiB link cap hold n ≪ 2^20 structurally. An explicit `n ≤ 2^20` guard is dead code today; fine to leave |
| §2 injective `message_blocks` (length as block 0; header length inside the MAC'd region) | `mac.rs::message_blocks`; `wire.rs::Frame::mac_input` | CONFORMING | both halves of the injectivity argument hold |
| §2 `ct_eq`; failed verify burns its slice exactly as success | `mac.rs::ct_eq`; `SessionMac::verify`; `session.rs::recv_frame` | CONFORMING | slot consumed before verify; burn-and-advance (dev 5) |
| §2 GF(2^128) `x^128+x^7+x^2+x+1` (0x87); GF(2^8) `x^8+x^4+x^3+x^2+1` | `field.rs` (`REDUCE_LOW = 0x87`); `field8.rs` (`0x11D`) | CONFORMING | table-free mask-select multiply; reference-form differential test |
| §3.1 Span A ring: lockstep carve, monotone pointers, mutual FINISH, one round trip | `span.rs::RingSpan::establish_pair`, `mutual_finish` | CONFORMING | lockstep `debug_assert` on offsets |
| §3.2 Span B flow: REQ → BRIDGE → per-KDC share → recombine → FINISH | `span.rs::FederatedSpan::establish_pair` (REQ driven end-to-end incl. encode/verify), `kdc.rs::BridgeTape` + `wire.rs::BridgeMessage` | **DIVERGENT-EXPLAINED** (D-6) | REQ is exercised by the real flow; BRIDGE machinery is implemented, strict, and unit-tested, but **no end-to-end flow drives it**: the in-process span owns all KDCs (a bridge is a local call), and the CLI demo's BRIDGE is the *unauthenticated demo protocol* over localhost (IMPL-NOTES dev 14 named the seam; RESE-15 delivered the wire encodings; dev 16 labels the demo's ceremony). Covered by decisions, but the matrix must say the MAC'd T3S-BRIDGE is machinery, not a driven flow |
| §3.2 no KDC holds K; every delivery leaves XOR-masked; K uniform given any proper subset | `kdc.rs::deliver_share` (masked `s_i ⊕ next(T)`), `random_share`/`threshold_evals` from OWN source; `endpoint_receive_share` | CONFORMING | I12 tests + ProVerif corruption models at 1/3 and 2/3 |
| §3.2 tape consumption O(m·\|K\|) per endpoint; double-entry; custody on ACK | `kdc.rs` (dispatch → holder receive → ack); `t3s-tape` ledger | CONFORMING | threshold style costs O(m²·\|K\|) — documented in code docs and the ledger |
| §3.2 prep 0-RTT: batch-deliver m sealed carves, open exactly once | `span.rs::prep_deliver`; `carve.rs::PrepEpoch::open` → `AlreadyOpened`; `establish/prep.rs` (window ≤ 64, revoke) | CONFORMING | TLC `OneTimePrep` mirror |
| §3.2 "v0 carries the literal XOR flow; t-of-n is an open seam (`SplitStyle`)" | `span.rs::split_style` (`XorAll` default; `Threshold { t }` behind the seam), `split.rs` | CONFORMING | DD-24's resolution implemented exactly (interim default unchanged; threshold tested; default flip needs tape resize) |
| §3.3 Span C physics: `KeySource::fill` the only door; KSV rides physics/federated establishment | `source.rs`; `span.rs` (`ksv: Some` for physics + federated, `None` for ring) | CONFORMING | DD-5 seam; QKD/SKG are TODO(SIM) stubs, labeled |
| §3.4 tier ladder; InterimT2Labeled **burned** on T2 (R-03), never downgraded | `span.rs::Tier::fallback_ladder`; `t3s-tape` `WriteOffReason::BurnedOnSignal` (persisted in T3SL); transport tier announce (downgrades only) | CONFORMING-NOTE | the *mechanism* (burn-not-downgrade, loud labels, persisted reason) is in code; the *T2-trigger wiring* (a flow that fires the burn) is not — the trigger is an institutional input (draft §8.3/§8.4 say the same). No announcement-reactive flip path exists in code, which is exactly the R-02 coverage-gated semantics |
| §3.5 KSV: MAC-checksum under audit key, fixed public pad, accident detector | `span.rs::ksv_tag` (`Tag([0u8;16])`) | CONFORMING | demo-only labeling per RESE-28 F-1 in code + both demo scripts |
| §4 wire v0: 34 B header, 9 types, tier 0..4, flags bit 0, tag over header‖payload, offset off-wire, strict parse, 64 KiB link cap | `t3s-transport/src/wire.rs`, `link.rs` | CONFORMING | layout byte-identical to the spec table; strict errors: magic/version/type/flags/truncation/trailing |
| §4 (draft §4.1) "`ver` — format version" | code `WIRE_VERSION = 0`; **draft says ver = 1** ("fixed at 1 in this document") | **DIVERGENT** (D-2) | draft-vs-code mismatch: a draft-conformant peer (ver=1) is rejected by the code (`BadVersion`). See §4 |
| §5 send guard epoch-coupled (`consume_slot` refuses full window) | `session.rs::SendGuard::consume_slot` | CONFORMING | exact corrected-TLC-guard shape |
| §5 "`advance_epoch` requires BOTH directions fully consumed (`sent == recv == msgs_per_epoch`)" | `SendGuard::advance_epoch` checks **this direction only**; receiver auto-advances at its boundary | **DIVERGENT-EXPLAINED** (D-4) | IMPL-NOTES dev 15 + RESE-18 decision 3: the byte transport has per-direction pads; the label can never outrun *its own* pointer; the joint advance is the TLC model's single-shared-pad abstraction. Documented — but the normative sentence in spec + draft still states the joint form; the loop should restate the normative rule per-direction (see §6) |
| §5 receive guard: only exact (epoch, seq); stale/replay/reorder rejected without consuming pad | `session.rs::RecvGuard::accept` | CONFORMING | auto-advance at the punctual boundary; `EpochWindowFull` on the receive path is unreachable-by-construction (belt-and-braces) |
| §5 resync: align forward, burn tagpad + OTP gap, return burned bytes, never rewind | `session.rs::resync_to_peer`; `resync.rs` (audit-pad-riding exchange, verify-before-align, idempotent) | CONFORMING | matches the spec's exact signature and return contract; ledger write-off via `write_off_outstanding_within` |
| §6 invariant table I1–I12 mirrored as property tests | pad/mac/transport/tape/groups/dispersal test suites; `traces.rs` maps TLC invariants 1.2–1.10 to runtime checks | CONFORMING | spot-verified each row's named test exists and asserts the claimed property; reduced-bounds honesty paragraph matches IMPL-NOTES dev 11 |
| §6 I10 "overhead n/(ℓ−t)" | code: `YamamotoRamp::overhead_ratio = n/L`, `DirectRamp = n/ℓ`, recovery at ℓ+t | CONFORMING in value | COVERAGE DD-8 erratum⁶ routes the per-family restatement to the spine (I10's label). Numerically equal for the layered family (L = ℓ−t); direct-family overhead is unstated in I10. Loop owns the wording; code already per-family |
| §7 entropy: `KeySource::fill` only door; `ConcatSource` ≥ 2; `DeterministicSource` loudly TEST/DEMO; certification = deployment artifact | `source.rs` | CONFORMING | F-11 independence premise untested — stated in doc and code |
| §8 v0 non-goals ("persistence (ledgers are in-memory)"; "the on-wire FINISH exchange (the demo uses KSV comparison)") | `t3s-tape/src/store.rs` + `t3s-cli/src/persist.rs` (persistence shipped); `span.rs::mutual_finish` drives the strict FINISH wire form | **DIVERGENT** (D-5) | §8's list is stale: ledger persistence and FINISH wire encodings shipped in wave 1 (demo-level KSV confirmation remains true and F-1-labeled). Same staleness propagated into I-D Appendix A. Spec-side update for the loop |

## 3. Conformance matrix — IETF draft (institutional/ietf-draft-t3s.md, read-only)

| Draft clause | Code location | Status | Note |
|---|---|---|---|
| §3.2 carve + both positional sub-rules | `carve.rs`, `session.rs` | CONFORMING | erratum IL6's MUST ("byte-boundary map MUST be published before v1") is **still unmet anywhere in the spec corpus** — the map exists only in code (`CarveLayout`). Flagged §6 |
| §3.3.1 ring (+ erratum IL4's scoping) | `span.rs` | CONFORMING | 9.10 µs matches benchmarks.md |
| §3.3.2 federated (flow, SplitStyle seam, O(m·\|K\|), custody-on-ACK, delivery privacy) | `span.rs`, `kdc.rs` | CONFORMING | registry-published flip event = charter III.9 (institutional); code's interim default matches |
| §3.3.3 physics + `KeySource::fill` | `source.rs` | CONFORMING | QKD/SKG stubs honestly labeled |
| §3.4 ladder (erratum IM4 applied) | `span.rs::fallback_ladder`, transport tier announce | CONFORMING | selection rule = corpus's canonical order |
| §3.5 tier labels 0..4 | `wire.rs` TIER_* | CONFORMING | byte values identical |
| §3.6 KSV accident detector | `span.rs::ksv_tag` | CONFORMING | F-1 honesty present |
| §3.7 control/data plane | manifests (`groups/manifest.rs`, `dispersal` `Manifest`) | CONFORMING-NOTE | the DC-net/committee halves are named-not-built (draft doesn't claim code) |
| §4.1 record format + field semantics (incl. erratum IM2's per-direction seq namespace) | `wire.rs` | CONFORMING except `ver` | IM2 matches the code *exactly* (monotone per-direction `total_sent`; stream ids never enter offset derivation); **ver: draft says 1, code says 0** (D-2) |
| §4.2 OTP rules (monotone once, erase behind pointer, direction split) | `pad.rs`, `encrypt.rs`, `session.rs` | CONFORMING | 108 PB/day arithmetic out of code scope |
| §4.3.1 affine family + 1/q | `mac.rs::AffineKey` | CONFORMING | |
| §4.3.2 multi-block "folded Horner-style at the field generator x"; n ≤ 2^20 cap | `mac.rs::sign_folded`/`PolyMac` | **DIVERGENT** (D-1) | same stale fold-point sentence as implementation-spec; the n-cap holds structurally (≤ 4097 blocks) |
| §4.3.3 injective encoding; length inside MAC'd region | `message_blocks`, `mac_input` | CONFORMING | |
| §4.3.4 pad discipline on failure (burn, no rewind) | `SessionMac::verify`, `recv_frame` | CONFORMING | |
| §4.4 monotone consumption / erase-after-consume | `pad.rs` (black_box barrier post-CT-audit) | CONFORMING | hardware premise scoped exactly as the draft says |
| §4.5 epoch machine + guards | `session.rs` guards | CONFORMING except joint-advance sentence (D-4) | |
| §4.6 replay rejection + multi-replica honesty | `RecvGuard`, `PrepEpoch` | CONFORMING | single-endpoint model scope matches F-04's actual coverage |
| §4.7 resync | `session.rs::resync_to_peer`, `resync.rs` | CONFORMING | signature and semantics match verbatim |
| §4.8 prep (m=8 default, 32 KiB stored) | `prep.rs` (cap 64), `carve.rs` | CONFORMING-NOTE | prep epochs are full DEFAULT carves ⇒ 5 KiB each ⇒ 40 KiB at m=8 (the \|K\| drift, D-3); default m=8 is caller-chosen |
| §4.9 trunk encryptor | not implemented | CONFORMING (as a non-goal) | draft claims no code; readiness §9 lists it unbuilt |
| §4.10 all measured figures | `docs/benchmarks.md` | CONFORMING | every number I checked (9.10/46.9/510/3.12 µs, 10.39 µs, 105.8 ns, 21.1–29.6 GiB/s, 214/463, 106/353, 667/2.02, 1.87/53.5/217.5 µs, 8.8 µs, 1.06 ms) exists in benchmarks.md verbatim |
| §5.1 group pins (prep never bridges membership change; removal closes stale epochs) | `t3s-groups` `GroupState` + `model_check.rs` | CONFORMING | TLC-mirror incl. the two diagnostic replays that must fail |
| §5.2 flows; GROUP-EPOCH manifest; relay = mask re-combination (erratum IM1) | `groups/manifest.rs`, `groups/tree.rs` | CONFORMING-NOTE | manifest fields/strict parse match; tree.rs's *doc comment* still says "unmask-and-remask" (the pre-IM1 word) while describing the correct mask-only mechanism — comment aligned on this branch (§7) |
| §5.3 sender-auth defaults (1 tag / n tags / committee) | `groups` `SenderAuth::tags_per_message` | CONFORMING | 8.8 µs / 1.06 ms match benchmarks.md. Minor: the "default" is documented, not a `Default` impl — every caller states the choice explicitly (acceptable; noted) |
| §5.4 scale envelope | arithmetic only | CONFORMING-NOTE | uses 4 KB/epoch — the \|K\| drift (D-3) shifts the illustrative numbers ~25% |
| §6.1 conservation identities (both forms, checked after every mutation) | `t3s-tape/src/ledger.rs` (`conservation_holds` + runtime poisoning) | CONFORMING | identities match token-for-token; "consumption events authenticated between the parties" is realized at delivery/resync/destruction granularity (delivery MACs, audit-pad resync MACs, cert chain), not a per-consumption-event channel — a scope note, not a defect |
| §6.2 custody on ACK; duplicate ACK rejected | `IssuerLedger::ack` → `DoubleAck` | CONFORMING | F-17 pin |
| §6.3 supersession | `supersede` (issuer drains outstanding as `Superseded`) | CONFORMING | |
| §6.4 destruction certs (two-person, IT-authenticated chain) | `DestructionCert::seal`/`CertChain` | CONFORMING | witnesses-not-distinct refused; chain MAC covers prev link |
| §6.5 split-shipping | `DispersalClient::disperse` (jurisdiction-greedy paths) | CONFORMING | institutional requirement, code supports |
| §6.6 fork-freedom; per-update attestation | `replay` + fork-freedom tests | CONFORMING-NOTE | ledger-level property mirrored; the notary-ring attestation machinery itself is not built (v0 scope, stated) |
| §7.1 menu (per-family rates, erratum IH1) | `codec.rs`: Yamamoto n/L, Direct n/ℓ, direct recovers at ℓ+t | CONFORMING | `DirectRamp::recovery_threshold = privacy + recover_width` (= ℓ+t) and `overhead = shares/ℓ` — the corrected per-family forms, exactly |
| §7.2 ramp semantics (direct at ℓ+t, exact bound; (8,4,10)-as-direct invalid) | `DirectRamp::FORMALIZED_ALTERNATIVE (8,4,12)`; no (8,4,10) direct default | CONFORMING | |
| §7.3 Yamamoto (8,4,10) @2.5×, grace `((k−m)/L)·H(X)` | `MENU_DEFAULT`, `grace_leak_profile`/`measured_grace_equivocation` | CONFORMING | F-18's spec-by-code claim checks out |
| §7.4 manifests (fields, per-share tags) | `dispersal::Manifest` (object_id, params, share_tags, seal/verify) | CONFORMING | canonical-bytes pattern; sealed via audit pad |
| §7.5 IDA + three repair routes | `repair_share_masked` / `repair_by_assembly` (+audit) / origin re-upload | CONFORMING | assembly route carries the documented hazard note |
| §7.6 proactive re-sharing without the secret | `reshare` | CONFORMING | |
| §8.1–8.5 migration (coverage-gated flip, burn-on-signal, covert-T3) | `Tier::InterimT2Labeled` + `BurnedOnSignal` + loud tier announce | CONFORMING-NOTE | corrected semantics encoded; trigger wiring is institutional (the draft says so) |
| §9.2 model-vs-reality item 2: "the federated span and the migration span have no machine-checked model yet" | `docs/symbolic/` (ProVerif federated + corruption 1/3, 2/3, resync, KSV-only + label diagnostics — all RUN) | **DIVERGENT** (D-7, stale) | written hours before RESE-28's models ran. Still true: no *TLC state-machine* model of the federated span; but "no machine-checked model" overstates. Loop erratum candidate |
| §9.6 "the constant-time claim for the consume path is design intent pending measurement" | `docs/constant-time-audit.md` (instruction-level verification + dudect suite) | **DIVERGENT** (D-7, stale) | RESE-27 upgraded DD-22 CONJECTURED → EMPIRICAL the same day |
| §9.10 + line 642: "`ver` is fixed at 1 in this document" | `WIRE_VERSION = 0` | **DIVERGENT** (D-2) | see §4 |
| Appendix A invariant list + v0-honesty list | mirrors implementation-spec §6/§8 | CONFORMING except the stale honesty rows (D-5) | |
| Appendix B register F-01..F-18 | FORMAL.md status | CONFORMING | matches the corpus's recorded status (not re-verified here — proofs-cluster lane) |

## 4. Conformance matrix — docs 15/16/07/08/09 (normative claims vs code)

| Doc claim | Code | Status | Note |
|---|---|---|---|
| 15 §3.1 uniform carve ("say 4–16 KB, sized by tier") | `carve.rs` | CONFORMING | soft default; the hardened constant is implementation-spec's (D-3 applies there) |
| 15 §3.2 Span A | `span.rs` | CONFORMING | |
| 15 §3.3 Span B + property restatements (07 §8) | `span.rs`, `kdc.rs` | CONFORMING | tape pricing O(d·\|K\|)/~2–6 KB is doc-08's analyst arithmetic with stated assumptions; the code at m=3 spends ~15 KiB/endpoint — same order, the \|K\| drift again |
| 15 §3.3 "FINISH tag binds (nonce, epoch label, **both endpoint identities**)" (RESE-28 F-2 note) | `kdc.rs::finish_blocks` bound only (nonce ‖ stream_id ‖ epoch0 ‖ mpe) | **DIVERGENT — code wrong → FIXED on this branch** (D-8) | the machine-validated model (`docs/symbolic/t3s-federated.pv`, "the HARDENED form") binds `(dir, A, B, nonce, stream, epoch0, mpe)`; the code implemented only the label half of the routed fix. Fixed to the model's full bound set with tests (§7). Nothing persisted the old tag values, so the wire-form change is safe |
| 15 §4 epochs (no KDF, monotone+erasure, no PCS stated, resync halt-and-resync) | `session.rs`, `pad.rs` | CONFORMING | |
| 15 §5 prep (m=8, \|K\|=4 KB ⇒ 32 KB) | `prep.rs` | CONFORMING-NOTE | 5 KiB/epoch ⇒ 40 KiB at m=8 (D-3); analyst-judgment label in doc |
| 15 §6 selection rule + fallback ladder + loud labels | `fallback_ladder`, `announce_tier` | CONFORMING | doc's ladder (ring → KDC → prep → physics → interim → plaintext) matches the draft's IM4-corrected two-stage reading; the code's span ladder + prep window + announce cover it |
| 16 §3 flows (GROUP-EPOCH, join/remove at the boundary, 0-RTT group opens) | `t3s-groups` | CONFORMING | removal = mail stops exactly |
| 16 §3.2 relay: "unmask-and-remask… each hop holds only its hop's mask" | `tree.rs` (possession-indexed edge masks) | CONFORMING-NOTE | the *mechanism* is the IM1-corrected mask re-combination; the *wording* is the pre-IM1 phrasing. Comment aligned on this branch; **doc 16 itself is loop-owned and still carries the pre-IM1 sentence** — flagged §6 |
| 16 §4 sender-auth price table (1 tag / n tags / committee; 16–32 B tags) | `SenderAuth` | CONFORMING | |
| 07 §3 WC mechanics (ω = 64–128; 16–32 B pad at ω=128; keys amortize; pads one-time) | `mac.rs` | CONFORMING | ω=128 with 16 B pads (within the 16–32 band) |
| 07 §8 worked primitive (REQ → bridge → shares → recombine → FINISH) | `span.rs`, `kdc.rs` | CONFORMING | the D-6/D-8 notes apply (bridge machinery-not-flowed; FINISH binding now complete) |
| 08 §4 scale arithmetic (erratum⁵ applied: ~300 days per cartridge, not 1 day) | arithmetic only | CONFORMING | code consistent in kind; \|K\| drift noted |
| 08 §5.1 split delivery (t-of-n Shamir-class, DD-24 resolution inline, XorAll interim) | `split.rs`, `span.rs` | CONFORMING | the doc and code state the same resolution in the same words |
| 09 §2 encryptor discipline (monotone, zero-reuse, WC tags, KSV) | `pad.rs`, `encrypt.rs` | CONFORMING-NOTE | "frames carry (stream_id, index, length)" — the code carries (stream_id, epoch, seq) and *derives* the offset (implementation-spec §4's explicit decision); same semantics |
| 09 §3 double-entry ledgers, reconciliation, destruction certs, two-person control | `t3s-tape` | CONFORMING | two-person control is an institutional act — the code enforces witness-distinctness at cert creation |

## 5. Baseline re-verification (this branch's starting point, b2ed0ed)

* `scripts/demo.sh` green (exit 0, ~22 s; F-1-labeled KSV line present as
  expected); `scripts/demo-federated.sh` green (exit 0, ~14 s) — re-run on
  this branch after the D-8 fix, still green. `cargo build`: zero warnings.
* **Test count, honestly:** the source tree at b2ed0ed carries **194**
  `#[test]` functions; this branch adds 2 (the D-8 regression tests) for
  **196**, verified by a clean **private-target-dir run: 196 passed,
  0 failed** — the run count equals the source count exactly.
* **Count-discrepancy root-caused (operational finding for the crew):** the
  accepted ledger figure is 194/194, and my first shared-target-dir runs
  measured 199 (and later 197) on unchanged sources. Cause: **sibling review
  threads build concurrently into the shared `CARGO_TARGET_DIR`, and libtest
  binary names collide across clones** — the `-C metadata` hash does not
  cover test-module contents, so another clone's `t3s_groups`/`establishment`
  test binaries (carrying `review_systems_tests` modules) were executed under
  my run. Diffing the test-name lists between runs pinned it exactly
  (three foreign `review_systems_tests` entries appear and disappear with
  build order). **Rule this earns: any authoritative test count must come
  from a private target dir (or a source `#[test]` count) while siblings are
  building — shared-target run counts are not evidence.** The shared-dir runs
  were still useful as *behavior* checks (0 failures across every mix; each
  foreign test passed), but the numbers were not mine.
* The wave-1 per-crate figures vs the merged per-crate counts differ for the
  reason RESE-20 already disclosed (branch sums overlap on rewritten files);
  tape's history shows no deleted test functions (its only revision carries
  the same 7 integration tests).

## 6. Divergences triaged — spec/draft-side (flags for the loop thread; institutional/ is read-only to me)

* **D-1 (HIGH, doc-only): stale fold-point sentence** in implementation-spec
  §2 and I-D §4.3.2 ("folded Horner-style at the field generator x"). The
  generator-x fold is the *forgeable* skeleton form (RESE-14: probability-1
  block-pair forgery; fixed in code with regression tests). Both documents
  should state the corrected rule: fold at the secret key element (n=1 is the
  exact affine family; n>1 carries the Lean `polyFamily` ≤ n/q bound).
  Root cause: the wave-1 fix corrected code + IMPL-NOTES §4 but not the two
  spec texts that quote the old construction.
* **D-2 (MED): wire `ver` byte** — draft says "1 in this document" (§4.1 and
  the version-migration paragraph); implementation-spec's table leaves the
  value unstated; code carries 0. A draft-conformant peer cannot interop with
  the reference implementation. Cheapest alignment: draft → 0 (matches "wire
  format v0" everywhere); alternative: bump code+spec to 1 together.
  Owner: loop (draft) + spine (if bumping).
* **D-3 (MED): the \|K\| constant** — implementation-spec §1 says 4 KiB;
  `CarveLayout::DEFAULT` totals 5 KiB (and its comment calls it "the 4 KiB
  session pad"); doc 15 §5 and draft §4.8 derive 32 KiB stored prep from
  \|K\| = 4 KiB while the code stores 5 KiB/epoch. The layout is a wire-level
  commitment, so the number must match. Options: spec adopts "5 KiB default
  carve (4 KiB of K-slices + 1 KiB prep slice)" — one-line doc fix, no code
  change — or `DEFAULT.prep = 0` in code (ripples through benches/tapes). I
  recommend the doc fix; flagged, not changed (code behavior is deliberate
  and demo-sized).
* **D-4 (MED, decision recorded): joint vs per-direction epoch advance** —
  implementation-spec §5 and draft §4.5 state `advance_epoch` requires both
  directions full; the code advances per-direction (dev 15, RESE-18). The
  security property (label never outruns pointer) holds per direction. The
  normative texts should restate the guard as per-direction with the
  coordination caveat, or the spine should implement the joint gate. Spec
  change routed via COVERAGE per standing practice.
* **D-5 (LOW): stale v0-honesty list** — implementation-spec §8 and I-D
  Appendix A still name "persistence (ledgers are in-memory)" and frame the
  FINISH wire form as not-yet; both shipped in wave 1 (store.rs, persist.rs,
  finish_encode/decode driven in-process). Demo-level KSV confirmation
  remains true and stays F-1-labeled.
* **D-6 (LOW, covered): T3S-BRIDGE is machinery, not a driven flow** — dev 14
  + RESE-15 delivered the MAC'd encodings; no end-to-end flow exercises them
  (in-process spans call KDCs directly; the CLI demo's BRIDGE is the
  unauthenticated demo protocol, labeled). The matrix records it; a wave that
  wires cross-process KDC establishment should drive `BridgeMessage` on the
  real path.
* **D-7 (LOW, time-staleness): two draft sentences superseded same-day** —
  §9.2 item 2 ("federated span… no machine-checked model") and §9.6
  ("constant-time claim… pending measurement"): the ProVerif federated models
  (incl. DD-9 at 2/3 corruption) and the instruction-level CT verification
  landed 2026-12-25 after the draft was written. Erratum candidates; also the
  IL6 byte-map MUST remains unmet (recommend publishing `CarveLayout`'s byte
  map in the spec or the registry).
* **Also flagged:** doc 16 §3.2 still carries the pre-IM1 "unmask-and-remask"
  relay phrasing the draft corrected (the draft's errata note corrected the
  I-D only; doc 16 is loop-owned).

## 7. Divergences triaged — code-side (fixed on this branch)

* **D-8 (MEDIUM → fixed): FINISH identity binding.** 15 §3.3 (normative) and
  the machine-validated ProVerif hardened form bind
  `(direction, A, B, nonce, stream_id, epoch0, msgs_per_epoch)`; the code
  bound only `(nonce, stream_id, epoch0, mpe)` — the routed F-2 fix landed
  the label half but not the identity/direction half the model proves the
  shape for. The omission was defended by the per-direction key structure
  (each direction's proof verifies under its own slice's key), but the
  corpus's stated and machine-validated binding is stronger than shipped —
  a conformance gap by the corpus's own standard. **Fix (this branch, with
  tests):** `finish_blocks` now binds requester ‖ peer (block 0), the
  direction byte + epoch label (tail block) in addition to nonce and stream
  id; the FINISH wire form carries requester and peer (56 → 72 bytes,
  strict-parsed); `mutual_finish` passes the span's endpoint tags. Regression
  tests: a proof signed for (A₁,B₁) fails `check_finish` under an (A₂,B₂)
  context; an AB-direction proof fails under the BA context; wire round-trip
  and strict truncation/trailing checks updated. No persisted artifact holds
  the old tag values (RESE-14's note applies), so the format change is safe.
* **D-9 (trivial → fixed): `tree.rs` doc comment** said "unmask-and-remask"
  (the pre-IM1 wording) while describing the correct mask-only relay
  mechanism; the comment now names mask re-combination in place, matching
  draft §5.2's corrected normative mechanism. Comment-only, no behavior.
* **GuardError::IncompleteEpoch's Display** renders `recv` as the sender's
  count (cosmetic; both fields filled from `sent_this_epoch`). Left as-is —
  message-only, zero conformance content; noted here so it isn't
  rediscovered.

## 8. COVERAGE.md DD ledger — spot-verification of the load-bearing rows

| DD | Ledger claim | Code evidence | Status |
|---|---|---|---|
| DD-9 (07) | federated split-delivery KDC federation, compartmentalized tapes, no unilateral power | `kdc.rs`: per-member shares from own source, XOR-masked deliveries, issuer/holder double-entry, custody on ACK; I12 + ProVerif corruption models at 1/3 and 2/3 | honored |
| DD-12 (15) | the ratchet is a tape index — no KDF, positional carving, monotone consumption + erasure | `pad.rs` ("DD-12 made into a type"), `encrypt.rs`, every key = positional slice; no derivation call exists | honored |
| DD-13 (16) | group sender-auth defaults to membership-MAC (1 tag), per-sender opt-in n×, committee for critical flows | `t3s-groups` `SenderAuth` (`MembershipClaimed` = 1 tag, documented default; `PerSenderAttribution` = n; `CommitteeAttested` = committee); attribution grid `attribution.rs` | honored (the "default" is documentation-level, not a `Default` impl — callers state the choice; acceptable) |
| DD-24 (08/15) | SplitStyle: t-of-n threshold is the design's share construction; literal XOR only as the per-share transport mask; interim default XorAll until tape budgets resize | `span.rs` (`XorAll` default, `with_split_style(Threshold { t })`), `split.rs` threshold evals/recombine over GF(2^8), cost documented | honored exactly as resolved |
| Coverage-gated flip (R-02) | the tier flip is a per-class completion event, never announcement-reactive | no code path flips tiers on announcements; `Tier::InterimT2Labeled` is usable before the signal and `BurnedOnSignal`-written-off after; tier announces only downgrade loudly | the corrected semantics are what the code encodes; the flip/coverage adjudication itself is institutional (as the draft §8.3 states) |
| DD-22 (25) | sequential consumption = the side-channel defense; label EMPIRICAL after RESE-27 | `field.rs` mask-select multiply; `pad.rs` sequential consume; instruction-level verification + dudect suite; black_box erasure barrier | honored |

## 9. deployment-readiness.md re-verification (patched on this branch)

Claim-by-claim against b2ed0ed reality: the ledger's "184 tests" predates the
hardening wave; the accepted figure was 194/194; this branch's source carries
194 + 2 new = **196** (private-target run: 196/196, 0 failed — see §5's
shared-target contamination finding). Zero warnings ✓; both demos green ✓
(re-run after the D-8 fix); per-crate paragraphs ✓ (code read against each
claim); entropy §2 ✓; erasure §3 ✓ (patch adds the CT audit's
binary-vs-source lesson); side-channel §4 (patch adds the instruction-level
DD-22 upgrade); performance §5 (bench numbers match benchmarks.md; not
re-run — session numbers, provenance stated); federation §6 ✓; losses §7 ✓;
certification §8 (patch adds symbolic/fuzzing/CT rows and updates the DD-22
row); not-claimable §9 ✓ (patch notes the ProVerif layer and the still-open
lanes); hardening path §10 (patch marks item 1's first pass and item 2's
first pass done, gates still open). The patch edits only claims whose truth
changed; it adds no new claim the artifacts do not back.

## 10. Honest limits — what this review could not verify

* Machine-check artifacts (Lean sorries/axioms, TLC state counts, ProVerif
  runs) taken at corpus status, not re-executed — the proofs cluster owns
  those; I verified only that the code matches what the artifacts *say* is
  proven (the ProVerif model files were read for the FINISH shape).
* Benchmarks taken from `benchmarks.md` (cited session), not re-run; the
  numbers are internally consistent and draft-cited correctly.
* Fuzz targets not re-run (nightly + cargo-fuzz are installed on the device
  per RESE-26's note, but a 24 h campaign is out of a review's scope; the
  24 h gate is recorded as open).
* The T2-trigger burn path is exercised in tests at the ledger primitive
  level (write-off reason persists and replays); no end-to-end "signal
  arrives → burn fires" flow exists to test, because none is implemented.
* Sibling review threads' concurrent findings (Kani, semantic fuzz) are out
  of my lane; my report does not pre-empt them.
