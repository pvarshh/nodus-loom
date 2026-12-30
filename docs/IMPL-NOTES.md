# IMPL-NOTES: deviations, decisions, and findings

Every deviation from the research docs is listed in §1, per the repo contract.
§2 records the build recipe. §3 is the findings log: the attacks found, the
fixes, and the rulings. Read §1 before touching the data path.

## 1. Deviations and decisions

1. **Disk and toolchain rule.** No `rust-toolchain.toml` is pinned on purpose:
   builds are verified on rustc 1.99.0, and fetches over 1 GB are flagged
   before they run (the device is disk-capped). See §2.
2. **Wire `flags` byte (was "reserved").** 15 §7's record carries
   `payload|otp_ciphertext`: the receiver must know which. v0 spent the
   reserved byte as flags; bit 0 = OTP-protected payload; unknown bits
   were hard parse errors. v1 packs that bit into the control byte (bit 7)
   and has no spare bits left (see item 3); the extension point is the
   version byte itself.
3. **Wire v1 is a clean break from v0 (the 12-28 wave).** The header
   shrinks to 10 bytes (version, packed type/tier/otp control byte, epoch,
   seq) and the per-frame stream id and payload length are gone: the
   stream is bound by the MAC'd FINISH at establishment with one session
   per link as v1 semantics, and the length rides the link prefix plus the
   fold's block-0 length block. No negotiation, no transition frames (zero
   deployments; a negotiation surface would be a downgrade path). The
   version byte is the future evolution seam. Decision: the integrator's
   ruling on docs/wire-v1-design.md; v0 stays documented in history and
   the corpus.
4. **OTP allowance is direction-split positionally.** One shared undivided
   OTP stream collides under interleaved bidirectional sends; the carve's
   `otp_allowance` divides positionally: first half A→B, second half B→A.
   Zero derivation, a positional rule both endpoints apply identically.
5. **Session hash keys are positional.** The first 32 bytes of each
   direction's tagpad ARE the affine key `(a, b)` (07 §3's "hash-key
   overhead |k| per session, amortized"). Concrete, not derived.
6. **MAC-failure semantics (interpretation of the model).** The TLC machine
   abstracts cryptography, so this case is an implementation decision:
   a failed tag verify BURNS its 16-byte pad slice and ADVANCES the
   receiver's expected slot (pad parity across endpoints is an invariant;
   acceptance state never depends on attacker-chosen verify outcomes). The
   record is treated as lost; recovery is resync/retransmit. Alternative
   (no-advance-on-failure) would desynchronize pad pointers from sequence
   counters and is rejected; the DoS tradeoff (each forged punctual frame
   burns one pad) is bounded and ledger-visible.
7. **Federated span v0 = the docs' literal XOR-share flow** (15 §3.3: each
   KDC generates a full-size share `s_i`, ships `s_i ⊕ next(T)`, endpoints
   recombine `K = ⊕ s_i`). 08 §5.1's "available if 1 is down" (t-of-n)
   needs a DKG-style threshold construction (**open seam**): the `SplitStyle`
   placeholder is named here, and any threshold design must pass the same
   no-single-KDC-holds-K test (I12).
8. **Demo federation collapse.** The demo KDC hosts 3 logical nodes in one
   process. The seam (`KdcNode`) is process-ready; the collapse is a demo
   topology statement, not an architecture one.
9. **Yamamoto equivocation notation.** 11 §2's "(m/4)·H(X)" is read as the
   theorem's equivocation `((k−m)/L)·H(X)` (leakage grows with m). The
   property test checks the linear-algebra form (consistent-secret
   dimension = k−m). Flagged for the research-corpus maintainers to confirm
   or correct; the shorthand there was not changed.
10. **IDA default is non-systematic.** Lean's `ida_leaks` models the
   systematic placement (captured share = plaintext segment). The default
   Cauchy encoding reveals no plaintext-shaped piece; systematic mode
   remains available for repair-read efficiency, with the leak
   classification attached. Either way IDA is availability-only and
   never counted as secrecy (11 §6).
11. **`message_blocks` length-prefixes** the payload (block 0 = length) so
    the poly/affine MAC input is injective; the wire header's length field
    is inside the MAC'd region too. Zero-padding alone would be ambiguous.
    (The original "injective encoding" claim holds only with the key-carried
    fold from §3's core audit findings.)
12. **Model-check mirror bounds are REDUCED** (groups: the TLC config's own
    bounds, i.e. 3 persons, MaxEpochs 2, MaxMsgs 1; transport: randomized deep
    runs at reduced epochs). Full-scale bounds remain the TLC cluster's job
    (it ran 1.22M states). The mirrors exist for CI-speed semantic drift
    detection (DD-23).
13. **Demo entropy default is `DeterministicSource`** (reproducible
    transcripts), loudly labeled TEST/DEMO ONLY; `--os-rng` switches to the
    OS CSPRNG behind the same trait. Neither is a physics supply.
14. **The on-wire FINISH exchange.** The in-process spans perform
    the mutual FINISH MACs; the CLI demo confirms sessions via printed KSV
    tags (the 09 §2 accident check) instead of relaying FINISH frames.
    Control frame types exist in the wire enum for the wire-wiring work.
15. **REQ/BRIDGE are ledger events, not yet wire frames.** The in-process
    federated flow implements the delivery discipline end-to-end; the
    REQ/BRIDGE wire encodings ride with the wire-wiring work.
16. **Epoch advance is per-direction** (found during local verification).
    The TLC machine has ONE shared session pad (`SessUnits`), so its
    `AdvanceEpoch` guard couples all four pointers; the byte-level transport
    gives each direction its OWN pad (direction-split tagpads + positional
    OTP split), so each direction's monotone pointer guards its own slice.
    The TLC-caught hazard (next-epoch consumption under a lagging label) is
    still impossible, per direction. The receiver auto-advances at its
    punctual boundary; the sender advances explicitly. The joint
    both-directions advance is a coordination policy (epoch-confirmation
    frames) left as a transport seam, with the reasoning recorded
    here.
17. **Demo KSV audit key is ceremony-delivered.** The demo KDC ships a
    shared 32-byte audit key (`AUDITKEY` message) so both endpoints compute
    comparable KSVs: each endpoint's own tape keys are per-(endpoint, KDC)
    streams and cannot serve as a shared verifier. Consistent with the
    ceremony model: the audit key is delivered material, and the demo's
    ceremony IS the localhost link (labeled, not hidden).
18. **Verification record.** The workspace builds zero-warnings
    (`cargo build --workspace --all-targets`); current test totals live in
    the README and `docs/benchmarks.md`.
19. **A commission mints its own stream id.** `KdcNode::commission_tape`
    derives each tape's stream id from the node's own entropy (the head
    stays the node's id), so two commissions to the same endpoint are two
    distinct tapes. The former pair-derived identity re-issued the same id
    on every re-commission, which wedged the persisted re-delivery check on
    any second establishment for a pair and let a coordinator retry drive
    fresh deliveries into the previous attempt's tape positions. Freshness
    of identity is the delivery-layer counterpart of freshness of material;
    determinism under a seeded source is preserved.

## 2. Build and verify

```
cargo build --workspace
cargo test --workspace
cargo bench --package t3s-benches --bench pad_throughput   # etc.
```

* Toolchain: built against rustc 1.99.0. No `rust-toolchain.toml` is pinned
  on purpose (it would force a download on disk-capped machines); MSRV is
  untested below 1.99. Flag before pinning.
* `Cargo.lock` is committed (dependency pinning so parallel workers never
  edit manifests).
* Edition 2021; `t3s-core` is `no_std` + `alloc` (DD-17's embedded class).
* Cross-crate edges may only use the workspace-dependency edges already
  declared in the root `Cargo.toml`. Adding an external dependency requires
  review (the dep list is the thesis: nothing computational on the data
  path).

## 3. Findings (append-only)

### The establishment and federation adversarial round (round 2, post-release)

A second, deeper review ran against establishment, federation, group epochs
and dispersal with the model-vs-code seam as its target: the symbolic models
prove what the MODELED endpoint refuses, and this round drove the shipped
binaries through the paths the models do not see (recovery, restart,
re-commission, hostile frames). Claims are classified; the two HIGH findings
are PROVEN with regression tests and fixed.

- **E-1 (HIGH, PROVEN, fixed): the endpoint's share pool accepted
  duplicates, and XOR recombination turns a duplicate into a cancellation.**
  Every accepted delivery was pushed into a plain `Vec` and recombined as
  `K = s1 ⊕ s2 ⊕ s3`; a replayed copy of one delivery XOR-cancelled that
  share, and the pool's completion rule (`shares.len() >= member count`)
  could not notice. With two of three KDCs corrupted plus one injected
  replay of the honest KDC's delivery per endpoint, both endpoints
  recombined to exactly the corrupted pair's shares' XOR: a session pad the
  adversary knows, running under matching KSVs, no loud failure anywhere.
  The replay-acceptance path (the restart recovery) is what made the
  duplicate ACCEPTABLE; the symbolic model's "no replay of DELIVERY" query
  does not transfer, because the modeled endpoint refuses what the shipped
  endpoint accepts. Fixed with `SharePool` (`t3s-cli`): one contribution per
  active tape keyed by the tape's stream id, duplicates and stale-tape
  frames ignored, every share length-checked against the session pad, and
  completion requiring exactly the declared member count with one
  contribution from every active tape. Regression:
  `crates/t3s-cli/tests/share_pool.rs` (the cancellation math is asserted
  in the open, then the pool is shown to stop it).
- **E-2 (HIGH, PROVEN, fixed): the restart recovery could never verify a
  replayed delivery.** The replay branch read the delivery's tag pad at the
  delivery-region-local offset of the PERSISTED envelope, but the persisted
  bytes are the full commission envelope (affine key head, then the req
  region, then the delivery region): the read landed in the key head, every
  replayed delivery failed its tag, and the old code PANICKED on that
  failure. A restart under the documented persistence mode crashed the
  endpoint at the first replayed frame; the runbook's recovery promise never
  held. Found by driving the real binaries through a kill-and-restart drill.
  Fixed: the tag pad and body are read at the envelope offset
  (`TAPE_KEY_BYTES + TAPE_REQ_REGION` added), the drill now re-derives the
  identical session pad across a restart (matching KSVs, three accepted
  replays).
- **E-3 (MEDIUM, PROVEN, fixed): the same-stream-id re-commission class.**
  A commission's stream id was derived from the (KDC, endpoint) pair, so
  every re-commission re-issued the same identity: a second establishment
  for a persisted pair was refused as a conflicting ceremony rewrite
  (`write_tape_bytes`), a coordinator retry after a failed attempt drove
  fresh deliveries into the previous attempt's tape positions and killed the
  endpoints it was recovering, and a recorded delivery from a previous
  commission was indistinguishable from the current commission's recovery
  replay. Fixed at the root (decision 18: per-commission identities) plus
  the pool's stale-tape rule; regression:
  `crates/t3s-establish/tests/commission_identity.rs`.
- **E-4 (MEDIUM, fixed): hostile frames crashed the endpoint.** The
  establishment loop panicked on an unknown-tape delivery, on a replayed
  delivery without a state dir, on a replayed delivery with a bad tag, and
  on any failed unmask at the punctual position. Every one of these is
  reachable by an on-path adversary on the demo link (the frames are
  unMAC'd at the control-channel layer), so one frame meant one process
  kill. All four paths now log and continue; the tape's true pointer is
  persisted after any outcome so the reload stays aligned.
- **E-5 (MEDIUM, documented, code-comment fix): the group channel's
  removed-member send-stop is bounded by the epoch boundary, not
  absolute.** The module doc claimed composing new content "is closed by
  the floor"; the floor is a sender-side gate, so a byzantine removed
  member holding the boundary epoch's material can still hand-craft VALID
  wire messages under it (their own slice, correct counters), and current
  members accept them until the next open erases the boundary epoch (the
  receive gates are possession, punctuality and the tag, none binds the
  composer's current membership). `channel.rs`'s doc now states the
  residual precisely; the governance-grade mitigation stays the committee
  attestation tier (DD-13).
- **E-6 (LOW, fixed at the assembly layer): release-build shape guards.**
  `recombine`'s length equality is a debug assertion only, and a release
  zip truncation would silently XOR to the shortest share; the pool now
  refuses any share that is not the session pad's length before
  recombination, and the endpoint refuses an all-zero session pad (the
  fully-cancelled shape) loudly instead of establishing under it.
- **E-7 (LOW, honest negative): the ConsumeWatermark break attempts
  failed.** The guard-order the bounded proofs pin holds against concrete
  attempts: replay/skip/epoch-regression are refused with no state
  movement, and the u64::MAX edge stays unreachable-by-construction. Two
  caller-owned, fail-closed edges are recorded: the guard accepts a forward
  epoch JUMP at the punctual sequence (the watermark's epoch component can
  leap, locking out the real epoch's remaining slots until resync), and a
  first record anchors the watermark wherever the caller starts it. Both
  require a misbehaving CALLER, not a wire adversary; neither reuses a pad.
- **E-8 (INFO, verified negatives):** share-size uniformity holds (every
  honest delivery is exactly |K| masked bytes, no padding scheme, nothing
  to leak); the recombination and unmask loops are constant-flow over
  public-length data; the dispersal IDA codec is honestly labelled
  availability-only, the ramp's grace-window equivocation is measured
  against its closed form, and the re-sharing period tags make cross-period
  mixing a loud rejection; the masked-repair construction's pad-cancellation
  algebra checks out (every pairwise pad byte lands in exactly two pads).
  The availability-vs-secrecy tension stays where the menu puts it: between
  the privacy threshold (4 of 10) and the recovery threshold (8 of 10) a
  partial leak exists BY DESIGN and is quantified, not claimed away.
- **Model-transfer note (the round's frame):** the symbolic models assume
  the endpoint refuses everything but the exactly-punctual delivery; the
  implementation deliberately arms a recovery path that accepts more. That
  delta is now a stated boundary: the recovery acceptance is safe only
  under the pool's one-contribution-per-tape rule plus per-commission tape
  identities, and the general fix for cross-establishment binding on
  long-lived tapes remains the v1 delivery-tag binding of the establishment
  identity (the same binding the wire-v1 proposal already carries for
  `req_id`).


### t3s-core audit findings

- **The skeleton's multi-block MAC fold was forgeable with probability 1.**
  The skeleton folded multi-block messages at the FIXED PUBLIC generator `x`;
  a bit-flip pair (bit0 of block n−2, bit1 of block n−1; fold difference
  x²⊕2x = 0) let an on-path attacker copy the observed tag and the
  substituted record verified with probability 1 on any MAC input ≥ 2 payload
  blocks (every transport data frame). Fixed in t3s-core: `sign_folded` now
  evaluates the blocks as a polynomial AT the secret key element `a`, masked
  by `b`. n=1 is exactly `affineFamily` (1/q); n>1 carries the Lean
  `polyFamily` substitution bound (≤ n/q). `PolyMac`'s Horner had
  multiply/add inverted (last block key-free: an n=1 tag-flip forgery with
  probability 1); fixed to the Lean `polyFamily` form `acc = (acc ⊕ m_i)·k`.
  Regression tests pin both attacks to `verify == false`. MAC tag VALUES
  changed (self-consistent; nothing persisted).
- **Deviation-10 correction: the optional table-driven GF(2^128) multiply
  is DECLINED, with reason.** Spec §2 locks "table-free" and DD-22 locks
  access-flatness; a secret-indexed table lookup is a cache-timing leak by
  construction. Shipped instead: a mask-selected branch-free multiply
  (differential-pinned, exhaustive GF(2^8)), with a dudect-class canary
  attached (`tests/access_flatness.rs`).

### Establishment notes

- **SplitStyle default remains XorAll** (DD-24 added the dealer-free t-of-n
  threshold alongside it, both tested). Flipping the default costs
  n·|K| per (KDC, endpoint) per session (O(m²·|K|) total against 08 §4's
  linear XOR claim) and would require tape-budget resize: the demo's
  `TAPE_LEN`, the benches' 8 KiB commissions, every
  `FederatedSpan::commission` caller. Threshold keys are *defined by
  delivery*: both endpoints must observe the same active KDC set, and the
  FINISH MACs are the loud agreement check.
- **Tape API evolution (in-crate):** `EndpointTape.mask_stream` →
  `delivery_pads` (+ private `req_pads`, + `next_recv_seq`); delivery ledger
  ranges are delivery-region-local; req pads sit OUTSIDE the ledger
  (ceremony-carved MAC material, re-commission on exhaustion; 16 REQ slots
  per tape). Two skeleton bugs fixed in-branch and verified intact in the
  merge: `mutual_finish` now verifies under the SIGNER's direction key, and
  the endpoint receive sequence is `next_recv_seq` (was hardcoded 1, which
  broke any second delivery per tape).

### Transport decisions

2. **Audit pad split per side** (deviation-15-style): first half =
   initiator's audit emissions, second half = responder's. Two concurrent
   ResyncReqs (both sides reconnecting) collide on a single shared cursor;
   each verifies the peer from the peer's own half. `Session::audit_pad`
   became `audit_pad()`/`audit_offsets()` accessors; the audit sign path
   consumes the MY half.
3. **Resync rides the audit pad** (not slot-consuming tagpad): the punctual
   gate is exactly what a desynced direction cannot pass. One audit slice
   per side per exchange (default carve allows 32 per side;
   `LinkGuard::max_resyncs = 16` trips first). Failed audit verify burns its
   slice and moves no pointer.
4. **Per-direction auto-advance at the window boundary** (sender side,
   mirroring the receiver's auto-advance): the deviation-15 seam resolved;
   the joint both-directions advance stays the TLC model's abstraction.
5. **Cumulative reconnect report:** `reconnect()` returns burns accumulated
   across ALL frames handled during the exchange (a concurrent peer Req is
   often where alignment happens), not just the last frame's.
6. **ESTABLISHED carries member_count** (17-byte payload, demo protocol) so
   the endpoint waits deterministically for exactly N tapes/shares.
7. **Demo loss-drill flags** (`--demo-drop-frame`, `--demo-break-after-reads`)
   are labeled demo-only; lost content stays lost by design (no re-delivery
   on the same pad; app-level retransmit uses fresh slots).
8. **Failed writes burn their slot** (the pad is sealed before the write): a
   flaky link spends pad (documented in `crates/t3s-cli/RUNBOOK.md`).

### Dispersal notes

- **The Manifest seam is shape-aligned, not a declared edge:** no
  t3s-dispersal → t3s-tape edge exists in the root manifest, so
  `Manifest::message_blocks`/`seal` mirror t3s-tape's DestructionCert
  canonical-bytes pattern without a dependency. Any future wiring must add
  the edge explicitly (review per the manifest rule in §2).

### Access-flatness canary calibration

- **The dudect canary is calibrated** (`crates/t3s-core/tests/access_flatness.rs`):
  the flat assertions flaked 4 runs in 6 on the target device. Apple Silicon
  shows a persistent ≤0.8 % value-dependent operand shift (the core audit's
  own lesson: "calibrate before asserting") that a single n=9000 round
  amplifies past the Welch threshold. The flat assertions now take the
  median |t| of five independent n=2000 rounds (fresh seed each); the
  null-pair self-check and the power check are unchanged, and T_FLAT is
  unchanged. A gross leak (the power check's reference separates its classes
  ~50×) still trips every round. Calibrated suite: 10/10 clean runs after
  the change (vs 2/6 before).

### t3s-groups crypto review

- **Groups tag-value change (sibling-propagation failure, HIGH):** the
  keyed-fold fix above had never reached `t3s-groups`' own field/mac
  code: groups' channel MAC and attribution tag still folded at the FIXED
  PUBLIC generator, so a payload substitution at the same counter verified
  with probability 1, and the same bit-flip collision pair forged outright.
  Fixed to the per-pair affine keys carved from each grid block's 32-byte
  head (the same positional rule as `GroupTagpads`/`SessionMac`), tag =
  `fold_at_key(a, blocks) ⊕ b ⊕ pad` (≤ n/q), verified under `ct_eq`
  (the one non-constant-time tag comparison left in the workspace).
  **Attribution/channel MAC tag VALUES in t3s-groups changed**
  (self-consistent; nothing persisted).
- **Attribution layout: `ATTR_BLOCK_MIN` 16 → 48 B.** Caller-visible: the
  attribution grid now costs one 48-byte block (32 B per-pair key head +
  16 B tag pad) per (sender, recipient) pair, exactly the doc's own
  48-byte block size, so the "n tags per message" price story is
  unchanged; any out-of-workspace caller sizing the grid must resize with
  it (the bench's example already assumed 48).
- **F3 (HIGH, availability): `mutual_finish` destroyed the sessions it
  authenticated.** `SessionCarve::session_mac` moves the direction's whole
  remaining tagpad into the `SessionMac`; the four proof MACs were dropped
  at `mutual_finish`'s end, erasing ~1008 of 1024 tagpad bytes per
  direction. `establish_pair → Session::from_carve` failed
  `TagpadExhausted` and NEVER worked. This is the root cause of the CLI
  demo's KSV-only fallback (the exact gap docs/symbolic/README.md's DF-1
  flags). Fixed with `SessionMac::into_tagpad()` and
  restore-after-last-use; error paths still drop-and-erase (a failed
  establishment discards both sessions).
- **F4 (MEDIUM): a replayed establishment delivery desynced the tape past
  repair.** `endpoint_receive_share` consumed tag + mask pads BEFORE the
  punctual `range.base == pointer` check; one replay burned the next
  stride's pads and every subsequent honest delivery failed its MAC until
  re-commission. Fixed: punctual pre-check before ANY consumption; rejects
  move no state; new `SpanError::NonPunctualDelivery`. The pre-existing
  test that asserted the old burn-on-replay behavior was REWRITTEN with
  disclosure (reordered delivery rejected WITHOUT burning pads):
  accepted, not a silent weakening.
- **Key-offset split (documented invariant; see implementation-spec.md
  §3.6):** in-process-established sessions derive transport keys at tagpad
  offset 48 (after FINISH's 32 B key + 16 B pad per direction); the CLI
  path (no in-process FINISH) derives at offset 0. Each flow self-consistent
  across both endpoints; the FINISH-wiring work must record which layout a
  session used.

### The hardware-multiply pass (the impl/perf wave, merged 2026-12-27)

- **The PMULL multiply.** The record path's field multiply now dispatches to
  a Karatsuba 3-instruction `vmull.p64` product when the target has
  `target_feature = "aes"` (baseline on Apple silicon), reduced by fixed
  shift-and-XOR steps; any other target keeps the portable mask-selected
  shift-and-add loop. The two paths are pinned bit-identical by differential
  tests in both consuming crates, which keep the loop as the mathematical
  definition. Measured (Apple M5 Pro, criterion): the per-multiply primitive
  drops from ~377 ns to ~9 ns; session-mac-1500B from ~36 µs to ~2 µs.
- **The single quarantined `unsafe` site.** `t3s-core` and `t3s-groups` keep
  their `#![forbid(unsafe_code)]`. The one instruction that cannot be
  expressed safely (`vmull_p64`) is wrapped as ONE pure function
  (`t3s_clmul::pmul64`) in a workspace-internal crate (`crates/t3s-clmul`,
  no dependencies, not a third-party crate, DD-1 intact): no key material,
  no protocol logic, no state, one vector instruction over two `u64`s,
  compiled only under the same `target_feature = "aes"` gate the consumers
  apply. The safety comment there is the audited surface.
- **The 4-way chunked fold.** `poly_at_key` evaluates the message polynomial
  in four contiguous chunks and recombines with `k`-powers (square-and-
  multiply on public lengths). The VALUE is bit-identical to the sequential
  Horner fold (pinned by `poly_fold_chunked_equals_sequential_over_shapes`
  in the property suite): the chunking is an evaluation-order change only,
  so the Lean forgery bounds (statements about the value of the fold)
  apply verbatim. The exponent loop branches on message lengths, which are
  public on the wire; the same public-metadata stance as `ct_eq`.
- **Zero-copy framing APIs.** `SessionMac::sign_message`/`verify_message`
  fold over byte parts (a `&[&[u8]]` of wire regions) without materializing
  the concatenation or a block vector, with the identical pad discipline
  (16 bytes consumed and erased; a failed verify still burns its slice).
  `wire::encode_header_into` writes the 34-byte header into a caller
  buffer. Tag equality with the block-vector path is pinned by lockstep-pad
  equivalence tests.
- **The table-multiplier first pass is superseded.** The per-session
  shifted-multiples tables (1.5-1.9x) were replaced by the hardware path
  (~40x at the primitive); the table code is gone from the hot path.

### The OpenMLS dev-dependency ruling (maintainer, 2026-12-26)

- **The OpenMLS dev-dependencies in `benches/Cargo.toml` (five crates,
  PQ-ciphersuite draft features) are KEPT.** DD-1's no-crypto-crates rule
  governs the shipped implementation's data path, which was untouched
  (verified by diff: only benches/Cargo.toml + Cargo.lock changed in the
  comparison wave). The comparison harness is the evaluation instrument: an
  MLS comparator cannot exist without the competitor's crate, and its
  measured fan-out numbers (t3s 203-214 µs vs MLS 217-322 ms) back the
  paper's Figure 6. The footprint is bench-only dev-deps.

### The fold-multiply kernel wave (2026-12-29/30)

The 10x dispatch resolved to the fold's multiply-bound evaluation. The
hardware primitive (`pmul64`) was already landed and quarantined; what was
missing was the kernel shape. This wave regroups the Horner fold over fixed
powers of the session key so a group of blocks costs ONE multiply on the
serial chain and ONE delayed reduction, with the independent block-weight
products running off-path (eprint 2025/2171 section 3.1's recurrence
expansion, applied to this codebase's forward-basis representation).

- **The kernel (`t3s-core::kernel`).** `KeyPowers` raises the session fold
  point's powers once per session (`weights[i] = h^i`, seven multiplies);
  `fold_grouped` evaluates `sum m_i k^{n-i}` in groups of `g = 4` below 256
  blocks and `g = 8` at or above, accumulating the per-group block-weight
  products UNREDUCED (a 256-bit polynomial sum, plain XOR) and reducing the
  group's output exactly once with the same `reduce_hi` arithmetic
  `mul_pmull` has always applied (factored, `inline(always)` so the debug
  profile's codegen stays the expression form). `fold_parts_kernel` reads
  the windows straight from the parts' own bytes (a short-header two-part
  reader plus a single-part alias; no block vector is materialized), and
  `fold_parts_interleaved_kernel` is the batch twin. Measured on the mini
  (criterion, 2026-12-30 session, Muse resident, contested window): the
  classic 8-chunk fold cell at 1.94-1.99 GiB/s (8192 B), the kernel's
  parts-form cell 3.48-3.71 GiB/s (1.75-1.91x) and the array-form twin
  4.40-4.92 GiB/s (2.21-2.53x); the quiet-window closing sweep (RESULTS
  section 11) sets the bands other surfaces carry. The honest wave
  statement: the fold component multiplies faster and its wall share
  drops, the fold-pool fan and the block-vector materialization leave the
  record path entirely, and the e2e record path gains by the sweep's
  verdict; the literal 10x e2e is not physical on one TCP connection
  (Go itself demonstrates 1.4 GiB/s there).
- **Bit-identity and the Lean bounds.** Evaluation order only: the kernel's
  value is bit-identical to the sequential fold for every input, pinned by
  the property suite (`kernel_equals_sequential_over_group_boundary_shapes`,
  the two-part straddle twin, the batch twin) over every tail shape below
  49 bytes, every block count around both width tiers with all non-multiple
  tails, and randomized part/straddle shapes. The Kani bounded harnesses
  (`docs/kani/kernel_proofs.rs`) verify the delayed reduction against an
  independent 256-bit-accumulator reference for SYMBOLIC inputs, and the
  group wiring on concrete group and group-plus-tail shapes. The Lean
  forgery bounds carry verbatim, the same argument class the chunked fold
  landed with.
- **Constant-time shape.** Every loop bound derives from the message
  length (public wire metadata, the established public-metadata stance);
  no branches on block or key values, no secret-indexed addressing, the
  product is one fixed instruction sequence. The no-new-unsafe rule held:
  `pmul64` remains the workspace's ONE audited `allow(unsafe_code)` site.
- **The fold fan retired from the hot path.** The transport's four fold
  sites (send, verify, batched receive, echo-seal) call the kernel
  directly over their own buffer regions with the session's `KeyPowers`;
  the materialize-then-fan detour (`message_blocks_of` + `Arc<[FieldElem]>`
  + `FoldPool` dispatch) is out of the record path, and the per-frame pool
  coordination it paid is gone with it. `FoldPool`, `fold_range`,
  `fold_combine`, `fold_message`, `fold_parts_interleaved` and
  `FOLD_FAN_MIN_BLOCKS` stay exported and tested (the mathematical
  definitions and the multi-core fan's API for a later, measured
  follow-up; the profile after the kernel shows whether idle cores are
  worth proposing it for).
- **Kani repair.** The merged tree's pmull multiply silently broke every
  Kani harness whose call graph reaches a symbolic field multiply: Kani
  0.69 cannot translate `vmull_p64` (model-checking issue 4770), so
  `mac_sign_verify_indexing` (certified 12-27 on a pre-pmull branch) fails
  on MAIN with the unsupported-construct verdict - confirmed on the clean
  main checkout, pre-existing. Fixed in this wave: the proof build
  (`cfg(kani)`) takes the soft product (the same Karatsuba shape over a
  shift-add 64x64 primitive, pinned identical to the pmull form by
  `product256_forms_are_identical`) for `FieldElem::mul` and the power
  table; the certified harness verifies again, and the new kernel
  harnesses pass.
- **The batch-target overrun (HIGH, PROVEN, fixed).**
  `FrameBatchReader::read_batch` panicked when a boundary-cut frame
  completed at its full length while the whole frames had already filled
  the batch buffer: `buf.len()` can exceed `FRAME_BATCH_BYTES` by up to one
  frame, and the target subtraction wrapped before the room guard. A peer
  controls segmentation, so the overshoot is remotely reachable (the e2e
  pump reproduced it twice at 256 and 512 MiB cells before the fix; a
  deliberately shaped peer can panic an endpoint deterministically). Fixed
  with `saturating_sub` (one line, public-shape branch only) and pinned by
  `batch_target_overrun_from_a_boundary_cut_frame_is_byte_identical`
  (proven to panic pre-fix; byte-identity with the per-frame reader
  preserved).
- **Debug-profile dudect canaries.** The debug-profile flat assertions for
  `poly_mac_sign` and `pad_xor` flaked in this wave's windows (t past
  T_FLAT on some runs, green on others; the CLEAN control checkout flakes
  too once the kernel module is present, at lower frequency). The
  documented class: the Apple Silicon value-dependent operand shift
  amplified by debug codegen, threshold-marginal on this OS state. The
  RELEASE profile (the deployment configuration) is consistently green;
  the primary DD-22 defense stays the instruction-level CT audit, which
  holds on every changed path (no value branches, fixed sequences).
