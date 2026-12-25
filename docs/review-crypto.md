# review-crypto — independent adversarial review of t3s-core and its consumers

**Reviewer:** RESE-32 (crypto-implementor posture: assume the tests lie; verify against the math).
**Base reviewed:** `main` @ b2ed0ed (194/194 green as reported). **Branch:** `impl/review-crypto`.
**Method:** the Lean statements in `proofs/it-primitives/itprim/Itprim/{AffineMac,PolyMac,HashMac}.lean`
were read first and treated as the contract; the Rust was then attacked against those statements,
not against the repo's own test suite. Every finding below is backed by a failing-then-passing
regression test or by a code-level proof with file:line.

## Verdict

The t3s-core primitive layer is **sound against the Lean statements** — field, fold, keying,
encodings, and guards all check out under adversarial reading. The defects are one ring out:
**t3s-groups never received RESE-14's fix and still shipped the probability-1 forgery class in
both of its MAC modes**, and **the establishment layer's authenticated path has been unrunnable
end-to-end since the skeleton** (which is *why* the demo falls back to the demo-only KSV check).
Three erasure-discipline leaks on reachable paths and one availability defect round out the list.
All proven findings are fixed on the branch with regression tests; 203/203 green, zero warnings,
both demos green post-fix.

## Findings

### F1 — HIGH — group membership MAC folded at the fixed public generator (probability-1 forgery)

- **Where:** `crates/t3s-groups/src/field.rs` (`fold_message`), `crates/t3s-groups/src/mac.rs` (`GroupTagpads::tag`).
- **The math:** the tag was `a·H(m) ⊕ b ⊕ pad` with `H` the Horner fold at the **fixed public**
  generator `x = 2`. `H` is an unkeyed compression, so the family is not strongly universal over
  the message space: any `m ≠ m'` with `H(m) = H(m')` gives identical tags for every key and pad.
  Concretely, flipping bit 0 of block n−2 and bit 1 of block n−1 changes the fold by
  `1·x ⊕ 2·1 = 2 ⊕ 2 = 0` — the exact RESE-14 attack, still live here. Any on-path attacker who
  observes one tag (group payload ≥ 17 bytes, i.e. ≥ 2 payload blocks) substitutes content at the
  punctual counter slot with **probability 1**.
- **Root cause:** the crate mirrored the skeleton's `blocks_fold` — the construction RESE-14
  removed from t3s-core — and its module header still claimed bit-compatibility with it. The
  fix wave never reached the sibling crate. Its own `fold_is_injective_on_the_metadata` test
  only covered metadata variations, which do not collide.
- **Fix:** `fold_at_key(a, blocks) ⊕ b ⊕ pad` — the exact Lean `polyFamily` Horner form at the
  secret key element (every block keyed, substitution ≤ n/q); `message_blocks` builder keeps the
  injective [len ‖ epoch‖counter ‖ sender ‖ payload…] layout. Tag values changed (self-consistent;
  nothing persisted). Regression: `two_block_bit_flip_substitution_is_rejected` (mac.rs) and the
  collision-pair assertion in `field.rs`.

### F2 — HIGH — group attribution mode had no key in the tag at all

- **Where:** `crates/t3s-groups/src/attribution.rs` (`AttributionPads::tag`).
- **The math:** the tag was `H(m) ⊕ P_{s,r}[c]` with `H` **public and unkeyed** — documented as a
  deliberate shape ("The fold is PUBLIC… Forgery against a fresh message requires guessing the
  unconsumed pad: ≤ 2^-128"). That claim is false in the substitution model: one intercepted tag
  **reveals the pad** (`P = tag ⊕ H(m)`), so an on-path attacker who suppresses a delivered
  message substitutes any payload at the same counter with **probability 1** — and the same
  public-fold bit-flip collision pair forges outright with no interception at all. A one-time pad
  authenticates only when the hash that precedes it is keyed (the Stinson composition requires a
  secret-keyed SU/ASU family). The doc's "no third member could have produced it" did not hold.
- **Fix:** per-pair affine key `(a_{s,r}, b_{s,r})` carved from each grid block's 32-byte head
  (the same positional rule as `GroupTagpads`/`SessionCarve::session_mac`), tag =
  `fold_at_key(a, blocks) ⊕ b ⊕ pad` (≤ n/q), and `ct_eq` in verify (was a plain `==` — the one
  non-constant-time tag comparison left in the workspace). `ATTR_BLOCK_MIN` 16 → 48 B; at the
  doc's own 48-byte blocks that is exactly one tag per block, so the "n tags per message" price
  story is unchanged. Regression tests: `two_block_bit_flip_substitution_is_rejected`,
  `tag_differences_are_key_dependent_not_public`. Honest note: the in-process mirror still hands
  every member all material (the deniability-by-possession model is unchanged); the keyed
  construction is what makes the attribution claim hold against outsiders under the deployment
  distribution (pads held by the pair only).

### F3 — HIGH (availability/integration) — `mutual_finish` destroyed the sessions it authenticated

- **Where:** `crates/t3s-establish/src/span.rs` (`mutual_finish`), with the ownership transfer in
  `crates/t3s-core/src/carve.rs` (`SessionCarve::session_mac`).
- **The mechanism:** `session_mac` moves the direction's **entire remaining tagpad** out of the
  carve into the `SessionMac` it returns (the carve keeps an empty placeholder), and
  `PadStream::drop` erases everything left. `mutual_finish` created four such MACs and dropped
  all of them at function end — erasing ~1008 of 1024 tagpad bytes per direction. The
  `EstablishedSession`s `establish_pair` returned therefore held **empty tagpads**, and
  `Session::from_carve` failed with `TagpadExhausted`.
- **Why it matters:** the documented authenticated-establishment path could not compose with the
  transport at all — `establish_pair` → `from_carve` never worked. The only end-to-end flow (the
  CLI demo) consequently skips FINISH and falls back to the demo-only KSV check, which is exactly
  the gap RESE-28's F-1 flagged. This is the root cause behind that fallback shape.
- **Fix:** `SessionMac::into_tagpad()` + restore each proof MAC's stream into its carve after its
  last use; error paths still drop-and-erase (correct — a failed establishment discards both
  sessions). Regression: `crates/t3s-cli/tests/establishment_to_session.rs` — establish → open
  both sides → OTP roundtrip both directions (fails with TagpadExhausted pre-fix).
- **Note for the FINISH wiring wave:** post-fix, in-process-established sessions derive their
  transport keys from tagpad offset 48 (after FINISH's 32 B key + 16 B pad per direction); the
  CLI path (no in-process FINISH) starts at offset 0. Each flow is self-consistent across both
  endpoints; the wave that wires real FINISH onto the wire must pin which layout a session used.

### F4 — MEDIUM — one replayed establishment delivery desynced the tape past repair

- **Where:** `crates/t3s-establish/src/kdc.rs` (`endpoint_receive_share`).
- **The defect:** the tag pad was taken and the mask XORed **before** the ledger's
  `range.base == pointer` check ran. A replayed captured delivery therefore burned the next
  stride's tag + mask pads (16 + |share| bytes) before being rejected — the issuer's pointer did
  not move, so every subsequent honest delivery failed its MAC: one replay = permanent desync
  until re-commission. The transport session solved this exact problem with the RecvGuard
  pre-check; the establishment path enforced the same invariant (I4, documented in the function's
  own doc comment) only after the burn.
- **Fix:** punctual pre-check (`share.base == next_offset + 16`) before any consumption; rejects
  move no state; new `SpanError::NonPunctualDelivery`. Regression:
  `crates/t3s-establish/tests/delivery_punctuality.rs` (replay rejected, pointer unmoved, next
  honest delivery still verifies).
- **Test-behavior disclosure (no test weakened silently):** this change required rewriting
  `crates/t3s-establish/tests/establishment.rs`'s
  `reordered_delivery_burns_pads_and_is_recoverable_only_by_resync`, which pinned the
  burn-on-reorder behavior — a behavior that contradicts the spec's own §5 discipline ("replay,
  duplicate, reorder, stale epoch all rejected without touching state") and I4. It is replaced by
  `reordered_delivery_is_rejected_without_burning_pads`, and a new companion test
  (`punctual_delivery_with_bad_tag_still_burns_its_stride`) proves IMPL-NOTES deviation 5's
  burn-on-fail still applies where it belongs: a punctual frame with a bad tag burns its stride.
  The old test's intent (acceptance state never depends on attacker-chosen outcomes) is preserved
  and sharpened.

### F5 — MEDIUM (erasure discipline) — burned/secret pad material in freed heap on reachable paths

- **Sites fixed (all reachable, all same class):**
  - `crates/t3s-core/src/mac.rs` `SessionMac::burn` — every real resync with a gap dropped the
    burned `PadSlice` un-erased (the demo's own "burned 64 tagpad B" path). `PadSlice` has no
    `Drop` by design (its bytes are moved into fresh streams elsewhere), so the consumer must
    erase; burn didn't.
  - `crates/t3s-dispersal/src/client.rs` `pad_for_share` — the forward gap-burn loop, same shape.
  - `crates/t3s-establish/src/kdc.rs` `deliver_share` — mid-stride tape exhaustion dropped the
    carved tag pad and the share copy un-erased via `?`.
  - `crates/t3s-establish/src/kdc.rs` `endpoint_receive_share` — same exhaustion path, plus the
    ledger-refusal paths dropped the now-plaintext share un-erased.
- **The RESE-20 residual, assessed:** `SessionCarve::session_mac`'s
  `if key_bytes.bytes.len() < 32` guard is **unreachable** — proven, not assumed:
  `PadStream::take` returns either `None` or exactly `len` bytes (pinned by the new
  `take_returns_exactly_len_bytes` contract test in `pad.rs`). The guard could only leak if that
  contract changed, so it was latent rather than live; it now erases before the error return
  regardless.
- **Honest severity framing:** the burned pad bytes are cryptographically dead — NO-REUSE
  guarantees they are never served again, and the session pad is fresh uniform entropy, so
  knowing them reveals nothing about any byte that protects anything. This is a violation of the
  stated erasure invariant (I1's "erased behind the pointer"; the deployment threat model treats
  erasure as an oracle), i.e. a forensics/claims-integrity defect, not a forgery vector.
- **Disclosure, not fixed:** `PadStream::xor_into`'s per-chunk stack temporaries (`db`, `pb`)
    hold pad bytes transiently without erasure — erasing per 16-byte chunk would halve the hot
    path; the material is 16 bytes of stack, short-lived. Recorded as accepted-with-reason.

### F6 — LOW — `send_record` accepted unsendable payloads

- **Where:** `crates/t3s-transport/src/session.rs`.
- **The defect:** no length check before `consume_slot`. A payload over 65486 B
  (`MAX_FRAME − HEADER_LEN − TAG_LEN`; also over the header's u16 `pay_len`) burned a message
  slot, OTP pad, and tag pad on a frame every peer must reject (`Truncated`/`TrailingBytes` or
  link `FrameTooLarge`), desyncing the session into a resync. Pad is the scarce resource; the
  burn was self-inflicted.
- **Fix:** pre-consumption check + `SessionError::PayloadTooLong`. Regression:
  `crates/t3s-transport/tests/payload_cap.rs` (refusal consumes no slot; exactly-at-cap works;
  session stays live).

### F7 — LOW — doc/code contradictions (found while verifying the claims the docs make)

- `docs/implementation-spec.md` §2 still described the **pre-RESE-14** construction as current
  ("folded Horner-style at the field generator `x` (`sign_folded`)") — the exact sentence that
  misdescribes a fixed probability-1 forgery as the shipped design. Fixed on this branch.
- `crates/t3s-core/src/pad.rs` module doc claimed "every returned slice is zeroized on drop"
  while `PadSlice` has no `Drop` and its own doc requires callers to erase. Fixed.
- `crates/t3s-groups/src/field.rs` header claimed tag compatibility with t3s-core's **removed**
  `blocks_fold`. Fixed (the compatibility claim is now true against `sign_folded`).

## Honest negatives — attacked and did not break

- **Field construction vs the Lean family.** The Lean theorems are field-parametric
  (`[Field F] [Fintype F]`; PROOF-STATUS flags the field construction itself as out of scope), so
  the load-bearing requirements are: a genuine field of q = 2^128 elements, and an injective,
  sign/verify-consistent byte↔element map. Both hold: `x^128 + x^7 + x^2 + x + 1` is the standard
  irreducible (reduction `0x87` verified by the `x^128` test; multiply differential-pinned to a
  branched reference, exhaustively at GF(2^8)); the u128 big-endian polynomial-basis map is a
  bijection used identically at both endpoints. Byte order cannot "mismatch the proof" — the
  proof fixes no byte order — and the mask/poly construction now matches `polyFamily` exactly
  (`∑ m_i·r^(n−i)`, all exponents ≥ 1, Horner multiply-last; `AffineKey::sign` is the exact
  `affineFamily`; `sign_folded` at n=1 ≡ `sign`, test-pinned).
- **Every block keyed, everywhere.** All consumers route through `sign_folded`/`message_blocks` or
  `PolyMac`: transport (header‖payload incl. pay_len — injective across lengths), establish REQ/
  BRIDGE/DELIVERY/FINISH, tape destruction certs, dispersal share tags and manifest seals. Only
  two field-multiply implementations exist in the workspace (t3s-core, t3s-groups mirror) — both
  now keyed-fold. No path computes a tag over attacker-influenced data before the secret enters.
- **Pad-carve positional arithmetic.** Carve layout order/offsets match spec §1; session key =
  each direction tagpad's first 32 B; OTP allowance split first/second half per direction; wire
  header offsets checked field-by-field (encode ≡ decode, 34 B); tape v1 regions derived
  identically on both sides; REQ(35)/BRIDGE(32)/DELIVERY(44+|m|)/FINISH(56) decode offsets all
  checked. No off-by-one found. Nit: wire scalars are LE while MAC preimages use BE — internally
  consistent each way, no security impact.
- **Key lifecycle.** Every `take()` call site audited; post-fix all erase or move-into-stream.
  `erase_bytes`' `black_box` barrier is present and is the same primitive the CT audit
  disassembly-verified. `PadStream::drop` erases the remainder — the property F3 exploited and
  the error-path fixes rely on. Disclosed non-issues: hash keys `(a,b)` are not zeroized at drop
  (by design — "public within the session"; with fresh one-time pads a known key still gives
  1/q), and `xor_into`'s stack temporaries (F5 disclosure).
- **Constant-time.** `mul`/`field8::mul` are mask-selected with fixed iteration counts; every tag
  comparison post-fix goes through `ct_eq` (attribution's `==` was the last outlier). Code merged
  since the audit branch (130df0f..b2ed0ed: FINISH label binding, ct_eq conversions, tape
  overflow saturation, fuzz harnesses) reviewed line-by-line — no secret-dependent branching
  introduced; the FINISH label blocks are fixed-width injective. My own additions branch only on
  public values (share.base, payload length).
- **Guards and budgets.** Transport receive consumes only on punctual accepts; resync burns are
  bounded by `remaining()` (hostile oversized gap → clean exhaustion); bad-frame and resync
  budgets bound attacker-driven pad drain; prep opens exactly once.

## What I could not verify (honest limits)

- The Lean proofs were **re-read, not re-compiled** (lake + mathlib cache run out of scope for
  this pass); the 0-sorry claim is taken from PROOF-STATUS's own record. My checks bind the Rust
  to the statements **as written**.
- The erasure fixes are verified by construction (erase-before-drop on every audited path) plus
  the existing take-contract and erasure tests; I did not re-run the disassembly check on the new
  call sites (same `erase_bytes` primitive RESE-27 disassembly-verified).
- The ≤ n/q bound at n = 2^20 is a theorem, not a test; my verification is structural (every
  block keyed) plus RESE-14's small-field exhaustive certificates (I11), all still green.
- The attribution layout change (48 B block minimum) is caller-visible: any out-of-workspace
  caller sizing attribution material at 16 B blocks would need updating (none exists in this
  workspace; the bench's own doc example already assumed 48).

## Verification state

`cargo build --workspace --all-targets`: zero warnings. `cargo test --workspace`: **203/203**
(194 baseline + 9 new regression tests; one pre-existing test rewritten with disclosure, F4).
`scripts/demo.sh` and `scripts/demo-federated.sh`: green post-fix. Cost: $0 (device-local, free
route; no network fetches; shared `CARGO_TARGET_DIR`; data volume had ~15 GiB free at start,
checked before every build — no >1 GB fetch occurred).
