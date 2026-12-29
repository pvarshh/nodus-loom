# Constant-Time / Side-Channel Audit, t3s implementation

**Readiness ledger #2 · CT audit · 2026-12-25**
**Auditor: an independent line-by-line source audit · Host: Apple Silicon MacBook Pro, rustc 1.99.0 (b940084d7 2026-09-28), aarch64-apple-darwin, release profile**

---

## 1. Scope and method

Scope (per the audit brief), all four crates' `src/` read line-by-line:

| Crate | Files read in full | Notes |
|---|---|---|
| t3s-core | `field.rs`, `field8.rs`, `mac.rs`, `pad.rs`, `encrypt.rs`, `carve.rs`, `lib.rs` | the hot paths |
| t3s-transport | `wire.rs`, `session.rs`, `conn.rs`, `resync.rs`, `link.rs` | frame parsing, dispatch, pad consumption |
| t3s-tape | `ledger.rs` (head + CertChain + ConservationError in full; the Holder/Issuer bookkeeping middle scanned by grep for secret-adjacent handling, it is public-range bookkeeping), `store.rs`, `audit.rs`, `reconcile.rs`, `lib.rs` | ledger compare paths |
| t3s-establish | `split.rs`, `kdc.rs`, `span.rs`, `wire.rs` (encoding/parse surface), `source.rs`, `prep.rs`, `lib.rs` | split-delivery recombination |

Method, in the order performed:

1. **Manual source audit** of every branch, comparison, loop bound, and
   allocation that can carry secret material (pad bytes, MAC keys, tags,
   shares, tape envelopes, recombined session keys).
2. **Instruction-level verification**: the release binary was emitted as
   assembly (`cargo rustc --release -p <crate> -- --emit=asm`) and the
   hot functions were read at the ISA level, branch structure of the
   field multiply, and whether every erasure's zero-stores survive.
3. **Statistical timing tests**: the original dudect-class canary
   (`tests/access_flatness.rs`) was factored into a reusable harness
   (`crates/t3s-core/tests/dudect/mod.rs`) and extended to the MAC path,
   the block encoder, and the split-delivery recombination (§5).
4. **Honest negatives** recorded for every brief question that came back
   clean (§4).

The findings (§3) and the fixes are **separated**: §3 documents; the
audit's commits carry the
code changes. Nothing in this document is a code change.

---

## 2. Verdict

**DD-22's constant-time claim upgrades from CONJECTURED to EMPIRICAL for
the tested compiler and host.** The GF(2^128) multiply is branch-free at
the instruction level (verified by disassembly, not just statistically),
and every statistically tested path (multiply ×3 forms, WC-MAC sign and
verify, ct_eq position, pad XOR, split-delivery recombination ×2) is
timing-flat within the calibrated noise floor.

**One HIGH finding, and it is not a timing leak.** The pad economy's
*erasure* discipline is not delivered by the release binary: the
optimizer legally deletes the zeroing stores at every call site where
the erased buffer is dead afterward. The source says "erased"; the
binary says "freed, contents intact." This is documented-property-vs-
binary mismatch on a named security property (erase-after-consume), not
an exploitable-from-the-wire defect. Fixed on the branch; §3 CT-1.

Everything else the brief asked about came back clean (§4).

---

## 3. Findings by severity

### CT-1 · HIGH · The optimizer deletes the erasure (t3s-core)

**Sites (source):**
- `crates/t3s-core/src/mac.rs:212-213`: `SessionMac::sign`: `erase_bytes(&mut pad)` + `pad_bytes.erase()`
- `crates/t3s-core/src/mac.rs:227-228`: `SessionMac::verify`: same pair
- `crates/t3s-core/src/carve.rs:96`: `SessionCarve::session_mac`: `key_bytes.erase()` (the 32-byte affine MAC key)
- `crates/t3s-core/src/pad.rs:101-107`: `PadStream::drop`: "Dropping the stream erases everything still unconsumed" (pad.rs:88-90)

**Leak mechanism.** All four sites zero a buffer that is provably dead
immediately afterward (a stack temp going out of scope; a heap slice
dropped at function end; a drop-glue buffer deallocated right after the
drop body). LLVM's dead-store elimination deletes those stores. This is
the exact failure mode the `zeroize` crate exists to prevent; with
`#![forbid(unsafe_code)]` the crate had no volatile writes and no
barrier, plain stores only.

**Evidence (pre-fix disassembly, release, rustc 1.99.0 aarch64):**
- `SessionMac::sign`: after the (correct, branch-free) Horner loop, the
  code goes **directly to `__rust_dealloc`**, no zeroing stores exist
  anywhere in the function. The stack pad array was copy-elided into
  registers and its erase with it; the heap `PadSlice` erase is gone.
- `SessionMac::verify`: same shape, the heap slice pointer is passed
  straight to `verify_folded`, then straight to `__rust_dealloc`.
- `SessionCarve::session_mac`: tail-call straight to `__rust_dealloc`
  on the 32-byte MAC-key slice: `key_bytes.erase()` fully elided.
- `SessionCarve` drop glue (emitted in t3s-establish): **five bare
  `__rust_dealloc` calls, zero stores eliminated**, a dropped
  `SessionCarve` (session end, `PrepWindow::revoke`) leaves up to a full
  4 KiB session pad per buffer intact in freed heap.
- Contrast, storage side: `PadStream::take`'s per-byte source-zeroing
  (`strb wzr`) and `xor_into`'s bulk erase (compiled to `_bzero`)
  **survive**, because the `PadStream` outlives the erase and the
  buffer remains observable. `OtpCryptor::skip`'s sink erase survives
  for the same reason (runtime loop).

**Impact.** Wire-level security is unaffected: the NO-REUSE mechanism is
storage-side erasure, which was never elided, a consumed pad byte is
gone from the stream buffer the moment it is served. What was broken is
the *caller-side and drop-side* erasure the docs claim: one-time pad
slices, session MAC keys, and entire unconsumed pads persist in freed
heap past their documented lifetime, widening the memory-disclosure
window (a later allocation can land on the residue). Volume-bounded
compromise accounting (09 §1.1) treats "consumed ⟹ gone" as the bound;
the binary did not honor it at these sites.

**Fix.** `erase_bytes` ends with
`core::hint::black_box(buf)`, safe Rust, `forbid(unsafe_code)`
respected, making the zeroing stores observable; every erase site
routes through it (`PadSlice::erase`, `PadStream::drop`, `take`,
`xor_into`, take's interleaved copy+zero became copy-then-erase, same
semantics). **Post-fix disassembly:** the zero stores survive at every
site (`stp xzr, xzr, [x19]` before each dealloc; drop glue erases).
Re-check command (§6).

**Test.** `erase_primitives_zero_their_buffers` (pad.rs) pins the
zeroing contract. That the stores *survive optimization* is a
compile-time property, no safe-Rust runtime test can observe it (that
is precisely why the defect was invisible); the disassembly procedure
in §6 is the evidence, and it is re-runnable.

### CT-2 · LOW · Early-exit comparisons one type-system slip away

- `Tag`, `FieldElem`, `Gf8`, `PadSlice bytes`-shaped values all derive
  `PartialEq`. Derived `==` on `[u8; 16]` short-circuits on the first
  differing byte. **No in-scope caller compares secret values with
  `==`/`!=`** (grep-audited across all crates): tag verification goes
  through `ct_eq` / `verify_folded` everywhere, `CertChain::verify_chain`'s
  `prev_link != expected_link` compares two *public* artifact tags, and
  every ledger/dispatch comparison is over public ids, ranges, and
  counters. The hazard is at the type level: a future caller writing
  `received_tag == expected_tag` gets an early-exit compare silently.
  A `Tag::verify_ct`-style API (or a newtype without derived `PartialEq`)
  would make the safe path the easy path.
- One out-of-scope instance, flagged for the CLI wave:
  `crates/t3s-cli/src/persist.rs:316` compares the persisted audit key
  against the in-memory key with `!=` (early-exit). Local-process
  context, pre-session, low value as a target, but it is a
  secret-comparison outside the ct_eq discipline.

### CT-3 · MEDIUM · Audit-path pad residue on the stack (t3s-transport)

**Site:** `crates/t3s-transport/src/session.rs:641-661`:
`Session::audit_sign` / `audit_verify` copy the 16-byte one-time audit
pad slice into a stack array `p`, erase the `PadSlice`, sign/verify:
and never erase `p`.

**Mechanism.** Not an optimizer issue (a source-level gap; the heap
erase did survive at these sites in the pre-fix binary): the raw pad
bytes for resync/audit MACs remain on the stack after return, past
their one-time lifetime. `SessionMac::sign`/`verify` scrubbed both
copies (mac.rs); the audit twins scrubbed one.

**Fix.** Both functions call `erase_bytes(&mut p)` after
use. **Post-fix disassembly:** `audit_sign` now shows the heap-slice
zero (`stp xzr, xzr, [x19]`) *and* the stack zero (`stp xzr, xzr, [sp]`)
after `sign_folded`.

### CT-4 · MEDIUM · CertChain never erased its audit pad slice (t3s-tape)

**Site:** `crates/t3s-tape/src/ledger.rs:1240-1242`:
`CertChain::append` takes the next 16-byte audit pad slice, copies it
into a stack array, seals the certificate, and erases **neither** the
`PadSlice` nor the stack copy. Every destruction certificate leaked one
raw one-time pad slice to the heap and stack.

**Fix.** `erase_bytes(&mut pad); slice.erase();` after
sealing. The certificate's own `pad` field is the shared artifact by
design (possession is the audit authority) and travels, that is
documented in ledger.rs and unchanged.

### CT-5 · MEDIUM · Delivered tapes, share ingredients, and recombine inputs dropped un-erased (t3s-establish)

**Sites and mechanisms (all source-level drops of secret-bearing
buffers; the release binary keeps nothing alive past drop):**
- `kdc.rs:152-164` `EndpointTape::from_delivered` and
  `kdc.rs:470-485` `BridgeTape::from_envelope`: the delivered tape
  envelope: *including the 32-byte positional MAC key head*, is split
  into region copies; the source drops un-zeroed.
- `kdc.rs:521-552` `endpoint_receive_share`: on a failed delivery tag,
  the unmasked share (what a forged delivery tried to plant) drops
  un-zeroed on the error path.
- `split.rs:67-90` `threshold_evals_from`: the KDC's secret polynomial
  coefficients (the joint key's ingredients) drop un-zeroed after
  evaluation.
- `span.rs:374-383` `FederatedSpan::commission`: the in-process path
  drops the returned commission envelopes (full tapes) un-zeroed.
- `span.rs:425-478` `split_deliver`: the unmasked share sets drop
  un-zeroed after recombination, success and error paths alike.

**Fix.** Each site erases through the barriered
`erase_bytes` before drop: envelopes after region split; unmasked share
erased on the reject path; coefficients after evaluation; commission
envelopes in the in-process path; share sets after recombine (both
styles, both endpoints, error paths included by restructuring the
threshold arm to compute-then-erase-then-map_err).

**Explicitly not a leak (honest scope):** the KDC's knowledge of its own
share/polynomial is not a disclosure relative to that node's own
knowledge (DD-9's threat model); the fix is hygiene for heap residue,
not a secrecy change. CLI-side courier flows
(`t3s_kdc.rs`/`t3s_endpoint.rs`) are outside the four-crate scope: a
cross-process courier takes the envelope from `commission_tape`
directly and must erase after delivery, flagged as the CLI wave's
follow-up (with CT-2's persist.rs nit).

### CT-6 · INFO · Debug-only branch on a secret value

`crates/t3s-core/src/field8.rs:52`: `Gf8::inverse`'s
`debug_assert_ne!(self.0, 0, ...)` branches on the (secret) operand in
**debug builds only**; release builds compile it out and the
square-and-multiply loop runs a fixed 8-iteration exponent (Fermat's
constant 254) on public evaluation points only. No action taken; noted
so debug-build timing is not mistaken for a release property.

---

## 4. Honest negatives, what came back clean

**DD-22 sequential consumption is real.** `PadStream::take` and
`xor_into` consume strictly positionally: the index is a position, the
access pattern is three sequential streams, and no branch reads content.
Verified by construction (source), by the existing content-flatness
canary, and by the instruction-level check that the XOR/erase path has
no data-dependent control flow. No early-exit timing leak was found in
the consumption/erase paths: every `None` return (exhaustion) branches
on `remaining()`, which is ledger-public state by design (09 §3).

**The GF(2^128) multiply is branch-free at the instruction level.** The
release code of `FieldElem::mul` (and the `Mul` impl) is a fixed
128-iteration loop of mask-selects (`mvn`/`and`/`eor`/`csel`/`sbfx`)
with a single fixed back-edge branch; no early exit, no data-dependent
branch, no table lookups. The DD-22 mask-selected claim holds on this
compiler, and the differential tests (corners + 2000 random pairs vs
the branched reference) pin correctness independently.

**GF(2^8) is clean.** `Gf8::mul` is the same mask-selected form,
exhaustively differential-tested over all 65536 operand pairs;
`lagrange_at_zero`/`eval_poly` branch only on loop indices (public);
inverses are taken of public evaluation points; the exponent in
`inverse` is the compile-time Fermat constant (CT-6 covers the debug
assert).

**The WC-MAC path is constant-time where it must be.** `ct_eq` walks
every byte into one accumulator (position-flat, verified
statistically); the Horner fold multiplies by the secret key element
with fixed iteration count; `SessionMac::sign`/`verify` consume and
burn the pad slice regardless of verdict (F-04 iii burn-on-fail), and
the verdict branch is the wire-visible acceptance outcome.

**Transport frame parsing is bounds-clean and public-value-branched.**
`decode_frame` checks magic/version/type/flags/declared-length in
sequence with strict rejection (bad magic, version, unknown type,
unknown flag bits, truncation, trailing bytes); all arithmetic is
overflow-free (`declared ≤ 65535`, the truncation error computes
`buf.len() - HEADER_LEN - TAG_LEN` only after the minimum length is
established); every branch is on attacker-visible public bytes. The
link layer caps frame length at 64 KiB before allocation (DoS guard).
Dispatch (`FrameType::from_u8`, the session/connection `match`es) is on
public bytes.

**t3s-tape's ledger compare paths hold no secrets.** The ledger's unit
of account is public metadata (stream ids, byte ranges, counters,
witnesses, cert ids): 09 §3's design premise. Every RangeSet overlap
check, watermark comparison, and conservation identity runs over
public values; timing on ledger operations can only reveal ledger
state, which is the ledger's purpose. The one secret-adjacent
comparison, a certificate's WC tag, goes through `ct_eq`
(`DestructionCert::verify`, ledger.rs:261-264).

**Split-delivery recombination does not branch on share values.**
`threshold_recombine` / `recombine` branch only on public counts
(`contribs.len() < t`), public lengths, and the public split style;
share bytes flow exclusively through XOR and GF(2^8) multiply; the
Lagrange coefficients are computed from the public evaluation points
1..=n. Answered statistically as well (§5), both constructions are
share-value-flat at the T_FLAT threshold.

**Burn/resync discipline is sound.** `RecvGuard::accept` rejects
non-punctual frames before touching pad; accepted-or-failed data frames
burn exactly one tagpad slice; resync aligns forward-only with
saturating gap math and burns through the same checked `take`/`skip`
paths; `resync_to_peer_counts` bounds a hostile oversized gap by
checking remaining before allocating.

---

## 5. Statistical timing tests, method, parameters, results, limits

**Harness.** `crates/t3s-core/tests/dudect/mod.rs` (extracted verbatim
from the original canary, reusable via
`#[path = "../../t3s-core/tests/dudect/mod.rs"] mod dudect;`, used by
`t3s-establish/tests/recombine_flatness.rs`). Per the dudect method
(Reparaz et al. 2017): untimed input setup per sample, randomized
interleaved class schedule, pooled cropping at the 70th percentile,
Welch's t between the cropped classes.

**Calibration (the core audit's lesson, applied and re-confirmed).** Apple
Silicon shows a persistent ≤0.8 % value-dependent shift between
fixed-operand and random-operand classes even on branch-free code.
Null assertions therefore take the **median |t| of five independent
n=2000 rounds** (fresh seed each) against `T_FLAT = 10`, and class
pairs are **value-structure-matched** (e.g. the ct_eq test flips one
byte's bit 7 at position 0 vs 15, so the XOR-result structure is
identical and only the position differs). The null-pair self-check and
the leaky-reference power check (|t| must exceed T_FLAT on a
popcount-shaped reference) keep the harness honest in both directions.

**Coverage added by this audit** (all passing on this host):

| Test | Timed op | Classes |
|---|---|---|
| `session_mac_sign_is_content_flat` | full `SessionMac::sign` (fold + pad carve + erase) | fixed vs random blocks, n=4 |
| `session_mac_verify_is_content_flat` | full `SessionMac::verify` (both classes verify TRUE) | same |
| `poly_mac_sign_is_content_flat` | `PolyMac::sign` (pure fold+mask) | same |
| `message_blocks_encoding_is_length_only_flat` | block encoder | fixed vs random payload, 64 B |
| `threshold_recombine_is_share_value_flat` | full threshold recombine (t=2, n=3, |K|=128) | fixed-pattern vs random shares |
| `xor_recombine_is_share_value_flat` | `kdc::recombine` | same |

plus the original assertions (field mul ×2, GF(2^8) mul, ct_eq position,
pad XOR, null-pair, power check), all still passing.

**An honest flake, and what it teaches.** Mid-audit,
`pad_xor_is_content_flat` failed once while the suite ran concurrently
with a release compile; the immediate serial rerun passed with medians
12208 vs 12250 ns (0.34 % apart). This is the documented flake mode:
scheduler/thermal noise on a non-real-time OS, and the reason the
methodology prescribes: run timing tests serially on an idle machine,
never concurrent with builds. A CI gate that runs them parallel with
compilation **will** flake at this rate; that is a harness-scheduling
constraint, not evidence of a leak.

**Limits, stated plainly.**
- dudect detects *gross* timing dependence (branch-on-secret,
  early-exit, content-dependent access). It cannot see sub-noise
  microarchitectural channels (cache-set conflicts, port contention,
  frequency effects below the calibrated ≤0.8 %), and the generous
  T_FLAT trades sensitivity for CI stability by design.
- Non-real-time OS: absolute times drift with machine state (§6's bench
  note shows a stale baseline read as a +28-51 % regression that a
  same-session A/B refuted). Only same-session comparisons are valid.
- One host, one compiler (rustc 1.99.0, aarch64, release, `-C opt-level=3`
  defaults). A different target (thumbv7em for the embedded class) or a
  different LLVM version can codegen differently, the disassembly check
  (§6) is per-target evidence and should be re-run per supported target.
- No dynamic-instruction-count tooling (valgrind/DynamicTools-style)
  was run; the ISA-level reading of the emitted assembly substitutes
  for it here and is static evidence only.
- The multiply's constant-time claim is EMPIRICAL (statistical + ISA
  on one compiler), not PROVEN. A formal side-channel proof (e.g. a
  constant-time typed DSL or faCT-style verification) remains the
  corpus's open item for the PROVEN rung.

---

## 6. Reproduction commands

```sh
# ISA-level check of the multiply and the erasure sites (per target):
cargo rustc --release -p t3s-core -- --emit=asm
# → target/release/deps/t3s_core-<hash>.s
#   FieldElem::mul: expect a fixed 128-iteration mask-select loop, no
#     data-dependent branches.
#   SessionMac::sign / verify: expect `stp xzr, xzr, [x<N>]` zero stores
#     before each __rust_dealloc (the CT-1 fix; their absence pre-fix).
#   PadStream::take / xor_into: expect the source-zeroing stores/bzero.

# The drop-glue check (CT-1's five-bare-deallocs evidence):
cargo rustc --release -p t3s-establish -- --emit=asm
#   SessionCarve drop glue: expect zero stores before each dealloc.

# Statistical timing tests (serial, idle machine):
cargo test -p t3s-core --test access_flatness --test mac_path_timing
cargo test -p t3s-establish --test recombine_flatness
```

**Bench note (honesty item).** The pad-XOR bench's stored baseline
(2026-12-24) read as +28-51 % "regression" after the CT-1 fix. A
same-session A/B (fixed vs pre-fix `pad.rs`, otherwise identical tree)
refuted it: the pre-fix build is the *slower* side in that session
(13.4 vs 15.0 GiB/s @ 64 KiB; 21.5 vs 23.0 @ 1 MiB). The delta against
the stored baseline is machine-state drift; no regression is
attributable to the fix. Absolute numbers on today's machine state:
15-23 GiB/s vs the recorded 21-30, re-measure the gate table on a
quiet machine before comparing to 29 §5.

---

## 7. Fix index

| Step | Content |
|---|---|
| 1 | dudect harness extracted to `tests/dudect/mod.rs`; MAC-path, encoder, and recombine timing tests (tests only, no behavior change) |
| 2 | CT-1 fix: `black_box` barrier in `erase_bytes`; all t3s-core erase sites routed through it; erasure contract test |
| 3 | CT-3/CT-4/CT-5 fixes: audit-path stack erasure; CertChain slice erasure; establish envelope/coefficient/share-set erasure; reject-path share erasure |
| (this commit) | this report, `docs/constant-time-audit.md` |

**Residual items deliberately left open** (for the owners, not fixed
here): CT-2's type-level `PartialEq` hazard (API hardening beyond this
audit's brief), the CLI courier's erase duty and persist.rs `!=` (CLI
wave), per-target disassembly re-runs (deployment artifact), and the
formal constant-time proof rung (corpus-level open item).

## 8. Wire v1 and the batched bulk path (the 12-28 wave, same stance)

The wire v1 clean break and the batched bulk path re-derive every branch
condition from public wire bytes and public lengths, the same stance the
v0 audit pinned:

* The v1 header encoder (`wire::encode_header_into`, `wire::ctl_byte`)
  writes fixed offsets from public fields; no data-dependent addressing.
* The v1 decoder and the in-place parser (`session::parse_frame_in_buf`)
  branch only on the version byte, the packed type and tier fields, and
  the buffer length, all public wire material; the packed byte is read
  with fixed shifts and masks, never indexed.
* The batched fold (`mac::fold_interleaved_virt`,
  `mac::fold_parts_interleaved`) and the widened 8-chain chunking branch
  only on block counts and chain widths, both derived from public message
  lengths; the chains run in lockstep with no secret-shaped scheduling.
* The batch reader (`link::FrameBatchReader`) branches on prefix lengths
  and read counts (public); its reusable chunk is a fixed-size buffer with
  sequential addressing.
* The batch verify's phase-2 discipline consumes pads in the identical
  order, with the identical burn-on-fail rule, as the sequential path
  (pinned bit-identical by the differential suite, which also pins equal
  acceptance state after every failure shape).

The instruction-level disassembly re-check of these paths was run on the
release binary of the 12-28 tree: `decode_frame`-class parsing shows only
fixed-offset loads and compares against public wire constants (the version
byte 1, type range 9, tier range 4, the 26-byte minimum), the single
variable-offset load in the batch path selects the fold's chunk-width tier
from public block counts, the same public-metadata stance the v0 fold's
chunked evaluation already takes. No secret-indexed memory, no
data-shaped control flow, no variable-latency structures anywhere on the
changed paths.
