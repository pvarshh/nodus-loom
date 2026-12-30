//! Wegman-Carter MAC over GF(2^128), the exact families the Lean cluster
//! proved (`proofs/it-primitives`, namespace `ItPrimitives`).
//!
//! Two instantiations, both one-time-keyed:
//!
//! * [`AffineKey`], single block: `tag = a·m ⊕ b ⊕ pad`, the exact
//!   `ItPrimitives.AffineMac.affineFamily` (strongly universal,
//!   `affineFamily_stronglyUniversal`; one-transcript substitution forgery
//!   ≤ 1/q = 2^-128, `affineFamily_substitution`). Variable-length input is
//!   carried by [`AffineKey::sign_folded`], which evaluates the message's
//!   blocks as a polynomial AT the secret key element `a` and masks by `b`:
//!   n = 1 is the affine family exactly; n > 1 is `polyFamily` at `r = a`
//!   with the `polyFamily_substitution_ratio` bound ≤ n/q.
//! * [`PolyMac`], the deployed multi-block workhorse
//!   (`ItPrimitives.PolyMac.polyFamily`): `tag = ⊕_i m_i·k^{n−i} ⊕ pad` with
//!   a single field element key, every block carrying at least one factor of
//!   the key (Horner multiplies AFTER adding each block). Substitution
//!   forgery ≤ n/q (`polyFamily_substitution_ratio` via
//!   `polyFamily_difference_card`: the difference polynomial has degree ≤ n,
//!   so ≤ n keys satisfy the forgery equation for ANY message difference);
//!   at the transport bound n ≤ 2^20 blocks that is ≤ 2^-108 (07 §3's
//!   ladder). Blocks are length-prefixed by [`message_blocks`] so the
//!   encoding is unambiguous.
//!
//! # Why the fold point must be secret (wave-1 audit finding)
//!
//! The first skeleton revision folded multi-block messages at the FIXED
//! PUBLIC generator `x` (`acc = acc·x ⊕ m`) before the affine mask. That
//! fold does not depend on the key, so an on-path attacker can pick a block
//! pair `(Δ, Δ·x)` (e.g. flip bit 0 of block n−2 and bit 1 of block n−1)
//! whose fold difference is 0, copy the observed tag, and the substituted
//! record verifies with probability 1, the fixed point made the fold an
//! unkeyed, forgeable compression. Evaluating at the secret `a` (and, for
//! [`PolyMac`], multiplying the last block by the key) restores the
//! Lean-proved bounds; the regression tests below pin both attacks to
//! `verify == false`.
//!
//! One-time discipline lives OUTSIDE these types: pads come from a
//! [`crate::pad::PadStream`] (erase-after-consume), and
//! [`SessionMac`] fuses the two so a caller physically cannot sign twice
//! under the same pad. Hash keys `(a, b)` / `k` are per-session and MAY be
//! reused across the session's messages for these SU families (Stinson 1994,
//! 07 §3); the pads may not, that is the whole security argument.
use crate::field::FieldElem;
use crate::pad::{erase_bytes, PadStream};

// The fold-multiply kernel rides this module's surface: the transport
// imports the kernel twins here alongside the sequential folds they must
// reproduce bit for bit.
pub use crate::kernel::{fold_parts_interleaved_kernel, fold_parts_kernel, KeyPowers};

/// A 128-bit MAC tag. Also used as the one-time pad carrier (16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Tag(pub [u8; 16]);

/// The direction a tagpad serves. Slices are direction-separated (09 §2):
/// A's `Send` tagpad is the same delivered bytes as B's `Recv` tagpad for the
/// A→B direction; the pairing is by convention of the session carve, not by
/// any derivation.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Direction {
    Send,
    Recv,
}

/// The strongly universal affine family over GF(2^128) (Lean:
/// `affineFamily`, key space `F×F`, |keys| = q²).
///
/// For every pair of distinct messages `x ≠ x'` and every tag pair
/// `(y, y')` exactly one key satisfies both equations
/// (`affineFamily_key_unique`), the perfect SU₂ certificate. With a fresh
/// uniform 128-bit pad per message, any adversary, including one with
/// practical P=NP algorithms, forges with probability ≤ 2^-128.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct AffineKey {
    pub a: FieldElem,
    pub b: FieldElem,
}

impl AffineKey {
    /// `tag = a·m ⊕ b ⊕ pad` (the exact `affineFamily`; domain: one block).
    pub fn sign(&self, message: FieldElem, pad: Tag) -> Tag {
        let masked = self.a.mul(message).xor(self.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Sign a multi-block message by evaluating its blocks as a polynomial
    /// AT the secret key element `a`, then masking by `b` (see
    /// [`poly_at_key`]). n = 1 is the affine family exactly (forgery ≤ 1/q);
    /// n blocks carry the `polyFamily_substitution_ratio` bound ≤ n/q.
    pub fn sign_folded(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        let masked = poly_at_key(self.a, blocks).xor(self.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Verify a folded multi-block message.
    pub fn verify_folded(&self, blocks: &[FieldElem], pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign_folded(blocks, pad).0, &tag.0)
    }

    /// Constant-time verification. Consumes nothing, pad consumption is the
    /// [`SessionMac`]'s job.
    pub fn verify(&self, message: FieldElem, pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign(message, pad).0, &tag.0)
    }
}

/// The polynomial (multi-block) CW family (Lean: `polyFamily`).
///
/// One field-element key per session; substitution forgery ≤ n/q for any
/// fixed block count n (`polyFamily_difference_card` gives ≤ n keys satisfying
/// the forgery equation for ANY message difference). The block count is fixed
/// per use exactly as in the Lean module's honest scope note: variable-length
/// extension and Poly1305-style clamping are NOT formalized and are out of
/// scope for this crate.
///
/// The Horner form is multiply-LAST, `acc = (acc ⊕ m_i)·k`, matching the
/// Lean definition `polyFamily n r m = ∑_i m_i·r^(n−i)`: every block carries
/// at least one factor of the key, the difference polynomial has degree ≤ n,
/// and the ≤ n-key bound holds for n = 1 too. (Add-after-multiply leaves the
/// last block key-free, which degenerates the single-block case to a
/// probability-1 tag-flip forgery, the regression test below pins it.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct PolyMac {
    pub k: FieldElem,
}

impl PolyMac {
    /// Horner form `acc = (acc ⊕ m_i)·k` over the blocks, then mask by the
    /// one-time pad, exactly `polyFamily`: the tag polynomial has degree n
    /// in the key, ≤ n keys satisfy any forgery equation.
    pub fn sign(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        let masked = poly_at_key(self.k, blocks).xor(FieldElem::from_be_bytes(&pad.0));
        Tag(masked.to_be_bytes())
    }

    pub fn verify(&self, blocks: &[FieldElem], pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign(blocks, pad).0, &tag.0)
    }
}

/// Unambiguous message encoding for [`PolyMac`]: block 0 carries the payload
/// length (big-endian u64 in the low bytes), followed by zero-padded 16-byte
/// payload blocks. Callers that already MAC a structured header with an
/// explicit length field may MAC header‖payload instead; the encoding must be
/// injective either way.
pub fn message_blocks(payload: &[u8]) -> alloc::vec::Vec<FieldElem> {
    let mut blocks = alloc::vec::Vec::with_capacity(payload.len() / 16 + 2);
    let mut len_block = [0u8; 16];
    len_block[8..].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    blocks.push(FieldElem::from_be_bytes(&len_block));
    for chunk in payload.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blocks.push(FieldElem::from_be_bytes(&blk));
    }
    blocks
}

/// Constant-time byte comparison (data-independent control flow; length is
/// public on the wire and may leak).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// A per-session one-time MAC over a direction-separated tagpad.
///
/// `sign` consumes the next 16 pad bytes of the session's tagpad and erases
/// them behind the pointer (erase-after-consume); `verify` consumes the
/// matching slice on the verifier's side. Tagpad exhaustion returns `None`,
/// the halt-and-resync condition (15 §4), never a reuse. The zero-reuse
/// property (NO-REUSE, F-04 ii) is enforced here by the pad stream's monotone
/// index and re-asserted by property tests in `t3s-transport`.
pub struct SessionMac {
    key: AffineKey,
    tagpad: PadStream,
    direction: Direction,
    /// The fold point's powers, raised once per session for the grouped
    /// kernel: the fold VALUES are unchanged (evaluation order only), the
    /// per-block multiply chain is not.
    powers: KeyPowers,
}

impl SessionMac {
    pub fn new(key: AffineKey, tagpad: PadStream, direction: Direction) -> Self {
        SessionMac {
            powers: KeyPowers::new(key.a),
            key,
            tagpad,
            direction,
        }
    }

    /// The session hash key (public within the session; it is possession,
    /// not secrecy, that the pad consumption enforces).
    pub fn key(&self) -> AffineKey {
        self.key
    }

    /// The session fold point's precomputed powers (the grouped kernel's
    /// per-session constants; same values a fresh `KeyPowers::new` from
    /// `key().a` produces, computed once instead of per frame).
    pub fn fold_powers(&self) -> KeyPowers {
        self.powers
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Pad bytes consumed so far (the ledger-visible pointer, 09 §3).
    pub fn consumed(&self) -> u64 {
        self.tagpad.next_offset()
    }

    /// Pad bytes remaining unconsumed (the resync pre-check's feasibility
    /// input: a claimed alignment gap is refused whole when the tagpad
    /// cannot cover it, never partially burned).
    pub fn remaining(&self) -> u64 {
        self.tagpad.remaining()
    }

    /// Sign with the next one-time pad slice. `None` = tagpad exhausted.
    ///
    /// The handed-out pad copy is erased the moment it has been folded into
    /// the tag (erase-after-consume reaches the caller-side slice too; the
    /// stream zeroed its own storage at carve time).
    pub fn sign(&mut self, blocks: &[FieldElem]) -> Option<Tag> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let tag = self.key.sign_folded(blocks, Tag(pad));
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(tag)
    }

    /// The tag `fold_message` would sign with: the message encoding of the
    /// concatenated parts (length block ‖ zero-padded chunks) evaluated AT
    /// the secret fold point `a`, masked by `b` and the pad, exactly
    /// [`AffineKey::sign_folded`]'s structure over the virtual blocks.
    fn tag_for_parts(&self, parts: &[&[u8]], pad: Tag) -> Tag {
        let masked = fold_message(self.key.a, parts).xor(self.key.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Sign the message encoding of `parts`, the same tag [`Self::sign`]
    /// produces for `message_blocks(&concat(parts))` (pinned by the
    /// lockstep-pad equivalence test), with the next one-time pad slice,
    /// without materializing the concatenation or a block vector. This is
    /// the zero-copy framing path: a transport folds over its own wire
    /// regions (header buffer ‖ payload slice). Pad semantics identical:
    /// 16 bytes consumed, erased, one tag. `None` = tagpad exhausted.
    pub fn sign_message(&mut self, parts: &[&[u8]]) -> Option<Tag> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let tag = self.tag_for_parts(parts, Tag(pad));
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(tag)
    }

    /// Sign with a PRECOMPUTED fold value: the caller evaluated the message
    /// encoding's fold (possibly fanned across cores with [`fold_range`] +
    /// [`fold_combine`] over [`message_blocks_of`] blocks) and hands the
    /// value here. Consumes the next one-time pad slice exactly as
    /// [`Self::sign_message`] does; the tag is bit-identical for the same
    /// fold value. `None` = tagpad exhausted.
    pub fn sign_message_folded(&mut self, fold: FieldElem) -> Option<Tag> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let masked = fold.xor(self.key.b);
        let tag = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(tag)
    }

    /// Verify against a PRECOMPUTED fold value, the cross-core twin of
    /// [`Self::verify_message`]. Same consumption discipline: a failed tag
    /// burns the slice exactly as a successful one does.
    pub fn verify_message_folded(&mut self, fold: FieldElem, tag: &Tag) -> Option<bool> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let masked = fold.xor(self.key.b);
        let expected = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        let ok = ct_eq(&expected.0, &tag.0);
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(ok)
    }

    /// Verify the message encoding of `parts` against `tag` with the next
    /// one-time pad slice, the zero-copy twin of [`Self::verify`]. Same
    /// consumption discipline: on `Some(false)` the pad is still consumed
    /// (a failed tag burns the slice exactly as a successful one does).
    pub fn verify_message(&mut self, parts: &[&[u8]], tag: &Tag) -> Option<bool> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let ok = ct_eq(&self.tag_for_parts(parts, Tag(pad)).0, &tag.0);
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(ok)
    }

    /// Verify with the next one-time pad slice. `None` = tagpad exhausted.
    /// On `Some(false)` the pad is still consumed: a failed tag burns the
    /// slice exactly as a successful one does, acceptance state must never
    /// depend on whether an attacker made us verify (replay discipline,
    /// F-04 iii). The pad copy is erased exactly as in [`SessionMac::sign`].
    pub fn verify(&mut self, blocks: &[FieldElem], tag: &Tag) -> Option<bool> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let ok = self.key.verify_folded(blocks, Tag(pad), tag);
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(ok)
    }

    /// Burn `bytes` of pad (resync: the gap is aligned forward and the pad
    /// is destroyed, never re-served, 15 §4's halt-and-resync). The burned
    /// bytes are erased exactly as consumed ones are.
    ///
    /// The slice must be erased BEFORE it drops: `PadSlice` has no `Drop`
    /// (its bytes are legitimately moved into fresh streams elsewhere), so a
    /// bare `take(bytes).map(|_| ())` left every burned slice in freed heap
    /// un-zeroed, reachable on every real resync with a gap (the erasure
    /// review found this sibling of the sign/verify CT findings).
    pub fn burn(&mut self, bytes: usize) -> Option<()> {
        self.tagpad.take(bytes).map(|mut slice| {
            slice.erase();
        })
    }

    /// Take the remaining tagpad stream back out of this MAC.
    ///
    /// [`crate::carve::SessionCarve::session_mac`] moves the direction's
    /// whole remaining tagpad into the `SessionMac` it returns (the carve is
    /// left holding an empty placeholder). A caller that signs a few proofs
    /// and then needs the carve to keep working, `mutual_finish` returning
    /// sessions the transport can open, must hand the stream back before
    /// dropping this value: dropping it erases everything left
    /// (`PadStream::drop`), which is exactly what stranded the
    /// `establish_pair` carves (review-crypto finding).
    pub fn into_tagpad(self) -> PadStream {
        self.tagpad
    }
}

/// Evaluate the blocks as a polynomial AT the key element `r`, the exact
/// Lean `polyFamily n r m = ∑_i m_i·r^(n−i)`: Horner adds each block and THEN
/// multiplies by `r`, so every block carries a factor of the key and the
/// difference polynomial has degree ≤ n (≤ n keys satisfy any forgery
/// equation; `polyFamily_difference_card`). The fold point is the SECRET key
/// element, a fixed public fold point would be an unkeyed compression with
/// algebraic, probability-1 block-pair forgeries (see the module header).
///
/// # Evaluation order (4-way chunked fold)
///
/// For ≥ 16 blocks the SUM is evaluated as four contiguous sub-sums with a
/// power-of-`r` weight combine:
///
/// ```text
/// fold([0,n)) = ⊕_c fold([s_c,e_c)) · r^{n−e_c}
/// ```
///
/// exactly, Horner over a contiguous range [s,e) evaluates
/// `∑_{i∈[s,e)} m_i·r^{e−i}` (multiply-last semantics preserved: the range's
/// last block still carries r¹), and multiplying by `r^{n−e_c}` re-enters
/// the remaining powers. The four chains are independent, which breaks the
/// serial multiply-latency chain four ways. This changes the EVALUATION
/// ORDER ONLY: the tag is bit-identical to the sequential fold (pinned by
/// `poly_fold_chunked_equals_sequential` in the property suite), so the
/// Lean forgery bounds, statements about the VALUE of `∑_i m_i·r^{n−i}`,
/// i.e. about the difference polynomial's degree ≤ n, apply to the chunked
/// evaluation verbatim. The weight exponents derive from the message
/// length, which is public on the wire (the same public-metadata stance
/// [`ct_eq`] takes), so the exponent loop is not a secret-dependent branch.
fn poly_at_key(key: FieldElem, blocks: &[FieldElem]) -> FieldElem {
    fold_chunks(key, blocks.len(), &|i| blocks[i])
}

/// Horner fold over a contiguous block range: exactly
/// `∑_{i∈[start,end)} block(i)·k^{end−i}` (multiply-after-add semantics,
/// the range's last block carrying k¹). The building block of the chunked
/// evaluation and of a cross-core fan: each worker folds one range, the
/// caller recombines with [`fold_combine`].
pub fn fold_range_virt(
    key: FieldElem,
    start: usize,
    end: usize,
    block: &impl Fn(usize) -> FieldElem,
) -> FieldElem {
    let mut acc = FieldElem::ZERO;
    for i in start..end {
        acc = acc.xor(block(i)).mul(key);
    }
    acc
}

/// Horner fold over a contiguous range of a MATERIALIZED block slice: the
/// same `∑_{i∈[start,end)} m_i·k^{end−i}`, the form a cross-core fan hands
/// to workers on shared blocks.
pub fn fold_range(key: FieldElem, blocks: &[FieldElem], start: usize, end: usize) -> FieldElem {
    fold_range_virt(key, start, end, &|i| blocks[i])
}

/// Combine ordered chunk partials into the whole-fold value: each entry is
/// `(partial_c, end_c)` for a contiguous chunk that ended at block index
/// `end_c` over an n-block message; the result is exactly
/// `∑_c partial_c·k^{n−end_c} = ∑_i m_i·k^{n−i}`, the same tag value the
/// sequential fold produces (pinned by `fold_combine_equals_sequential`).
///
/// An `end_c` beyond `n` violates the contract; the weight saturates to
/// `k^0` (the partial passes through raw) instead of wrapping the exponent
/// into garbage or panicking on the subtraction, the same total-geometry
/// stance `ByteRange::end` takes. Pinned by
/// `fold_combine_chunk_end_beyond_n_is_defined_not_a_panic`.
pub fn fold_combine(key: FieldElem, partials: &[(FieldElem, usize)], n: usize) -> FieldElem {
    let mut acc = FieldElem::ZERO;
    for &(p, end) in partials {
        acc = acc.xor(p.mul(poly_pow(key, n.saturating_sub(end))));
    }
    acc
}

/// The chunked evaluation applied to a virtual block source (the same
/// contiguous-chunk structure `poly_at_key` uses, evaluation order only;
/// see that function's comment for the exactness argument). Chunk width
/// scales with the message: one chain below 16 blocks (weights would cost
/// more than they save), four chains to 1023 blocks, eight above (the fold
/// is a serial multiply-latency chain, wider chunking breaks it further;
/// the weight exponent derives from the public message length, so the
/// width choice is not a secret-dependent branch).
fn fold_chunks(key: FieldElem, n: usize, block: &impl Fn(usize) -> FieldElem) -> FieldElem {
    if n < 16 {
        return fold_range_virt(key, 0, n, block);
    }
    if n < 1024 {
        return fold_chunks_wide(key, n, 4, block);
    }
    fold_chunks_wide(key, n, 8, block)
}

/// The width-`w` chunked fold over a virtual source: `w` contiguous ranges
/// folded independently, recombined with [`fold_combine`]. Bit-identical to
/// the sequential fold for every `w` (pinned by the chunked-equals-
/// sequential property suite over both width tiers).
fn fold_chunks_wide(
    key: FieldElem,
    n: usize,
    w: usize,
    block: &impl Fn(usize) -> FieldElem,
) -> FieldElem {
    debug_assert!(w >= 2 && w <= 8 && n >= w);
    let q = n / w;
    let r = n % w;
    let mut starts = [0usize; 9];
    for c in 0..w {
        starts[c + 1] = starts[c] + q + if c < r { 1 } else { 0 };
    }
    let mut partials = [(FieldElem::ZERO, 0usize); 8];
    for c in 0..w {
        partials[c] = (
            fold_range_virt(key, starts[c], starts[c + 1], block),
            starts[c + 1],
        );
    }
    fold_combine(key, &partials[..w], n)
}

/// Interleaved evaluation of K independent Horner folds under ONE key: the
/// K chains run in lockstep, block i of every chain in one pass, which
/// breaks the serial multiply-latency chain K ways ACROSS messages. Each
/// chain evaluates exactly `∑_i block(f, i)·k^{counts[f]−i}`, the same
/// value a sequential [`fold_range`] over that message's blocks produces
/// (multiply-last semantics preserved; pinned by
/// `fold_interleaved_equals_sequential`). Evaluation order only: no tag
/// changes, the Lean forgery bounds apply to each chain's value verbatim.
/// The block counts are public wire lengths, so the per-chain loop bounds
/// branch on public metadata, the same stance [`ct_eq`] and [`poly_pow`]
/// take.
pub fn fold_interleaved_virt(
    key: FieldElem,
    counts: &[usize],
    block: &impl Fn(usize, usize) -> FieldElem,
) -> alloc::vec::Vec<FieldElem> {
    let mut accs = alloc::vec![FieldElem::ZERO; counts.len()];
    let max_n = counts.iter().copied().max().unwrap_or(0);
    for i in 0..max_n {
        for (f, acc) in accs.iter_mut().enumerate() {
            if i < counts[f] {
                *acc = acc.xor(block(f, i)).mul(key);
            }
        }
    }
    accs
}

/// The MATERIALIZED block vector of the parts encoding, exactly the
/// blocks [`fold_message`] walks (length block first, then zero-padded
/// 16-byte windows of the concatenated parts, no concatenation buffer).
/// This is what a cross-core fold fans on: build the shared block vector
/// once, hand each worker a contiguous range with [`fold_range`], combine
/// with [`fold_combine`]. Bit-identical to `message_blocks(&concat(parts))`
/// (same equivalence tests as [`fold_message`]).
pub fn message_blocks_of(parts: &[&[u8]]) -> alloc::vec::Vec<FieldElem> {
    assert!(
        parts.len() <= 8,
        "message_blocks_of supports at most 8 parts"
    );
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let n = 1 + total.div_ceil(16);
    let mut ends = [0usize; 9];
    for (i, p) in parts.iter().enumerate() {
        ends[i + 1] = ends[i] + p.len();
    }
    let mut out = alloc::vec::Vec::with_capacity(n);
    for i in 0..n {
        if i == 0 {
            let mut len_block = [0u8; 16];
            len_block[8..].copy_from_slice(&(total as u64).to_be_bytes());
            out.push(FieldElem::from_be_bytes(&len_block));
            continue;
        }
        let lo = (i - 1) * 16;
        let hi = (lo + 16).min(total);
        let mut pi = 1;
        while pi < parts.len() && ends[pi] <= lo {
            pi += 1;
        }
        let part = parts[pi - 1];
        let start = lo - ends[pi - 1];
        if hi <= ends[pi] && hi - lo == 16 {
            out.push(FieldElem::from_be_bytes(
                part[start..start + 16]
                    .try_into()
                    .expect("full 16-byte window"),
            ));
        } else {
            let mut blk = [0u8; 16];
            let mut written = 0;
            let mut p = pi - 1;
            let mut off = start;
            while written < hi - lo {
                let take = (parts[p].len() - off).min(16 - written);
                blk[written..written + take].copy_from_slice(&parts[p][off..off + take]);
                written += take;
                p += 1;
                off = 0;
            }
            out.push(FieldElem::from_be_bytes(&blk));
        }
    }
    out
}

/// `key^exp` by square-and-multiply. `exp` is derived from the message
/// length (public on the wire), so branching on its bits is not a
/// secret-dependent branch, the same public-metadata stance [`ct_eq`]
/// takes and the shape [`crate::field8::Gf8::inverse`] already uses.
fn poly_pow(key: FieldElem, exp: usize) -> FieldElem {
    if exp == 0 {
        return FieldElem::ONE;
    }
    let mut result = FieldElem::ONE;
    let mut base = key;
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result = result.mul(base);
        }
        base = base.mul(base);
        e >>= 1;
    }
    result
}

/// Fold the message encoding of `parts`, exactly the encoding
/// [`message_blocks`] produces for the concatenated parts (block 0 carries
/// the total length big-endian in its low 8 bytes, then zero-padded 16-byte
/// chunks), WITHOUT materializing the concatenation or the block vector:
/// a 16-byte window lying fully inside one part loads straight from that
/// part's memory, a window straddling a part boundary is assembled into one
/// 16-byte stack buffer (at most one per boundary), and the final short
/// window zero-pads. The chunked 4-way evaluation rides on top. The
/// materialized encoding is the mathematical definition: bit-identity is
/// pinned by `fold_message_equals_materialized_encoding` in the property
/// suite.
pub fn fold_message(key: FieldElem, parts: &[&[u8]]) -> FieldElem {
    assert!(parts.len() <= 8, "fold_message supports at most 8 parts");
    let w = PartsWindows::new(parts);
    fold_chunks(key, w.count(), &|i| w.block(i))
}

/// The virtual block source of one message encoding: block 0 carries the
/// total length big-endian in its low 8 bytes, then zero-padded 16-byte
/// windows over the concatenated parts, no concatenation buffer. The exact
/// blocks [`fold_message`] walks (its closure, factored out so the
/// interleaved twin below walks the identical encoding); the materialized
/// encoding remains the mathematical definition, bit-identity pinned by the
/// same property tests.
pub(crate) struct PartsWindows<'a> {
    parts: &'a [&'a [u8]],
    ends: [usize; 9],
    total: usize,
}

impl<'a> PartsWindows<'a> {
    pub(crate) fn new(parts: &'a [&'a [u8]]) -> PartsWindows<'a> {
        debug_assert!(parts.len() <= 8);
        let mut ends = [0usize; 9];
        for (i, p) in parts.iter().enumerate() {
            ends[i + 1] = ends[i] + p.len();
        }
        PartsWindows {
            parts,
            ends,
            total: ends[parts.len()],
        }
    }

    pub(crate) fn count(&self) -> usize {
        1 + self.total.div_ceil(16)
    }

    pub(crate) fn block(&self, i: usize) -> FieldElem {
        if i == 0 {
            let mut len_block = [0u8; 16];
            len_block[8..].copy_from_slice(&(self.total as u64).to_be_bytes());
            return FieldElem::from_be_bytes(&len_block);
        }
        let lo = (i - 1) * 16;
        let hi = (lo + 16).min(self.total);
        let mut pi = 1;
        while pi < self.parts.len() && self.ends[pi] <= lo {
            pi += 1;
        }
        let part = self.parts[pi - 1];
        let start = lo - self.ends[pi - 1];
        if hi <= self.ends[pi] && hi - lo == 16 {
            FieldElem::from_be_bytes(
                part[start..start + 16]
                    .try_into()
                    .expect("full 16-byte window"),
            )
        } else {
            let mut blk = [0u8; 16];
            let mut written = 0;
            let mut p = pi - 1;
            let mut off = start;
            while written < hi - lo {
                let take = (self.parts[p].len() - off).min(16 - written);
                blk[written..written + take].copy_from_slice(&self.parts[p][off..off + take]);
                written += take;
                p += 1;
                off = 0;
            }
            FieldElem::from_be_bytes(&blk)
        }
    }
}

/// The interleaved twin of [`fold_message`] over K frames: frame f's value
/// is bit-identical to `fold_message(key, frames[f])` (pinned by
/// `fold_parts_interleaved_equals_fold_message`), the K chains run in
/// lockstep so the serial multiply-latency chain breaks K ways across the
/// frames ([`fold_interleaved_virt`]). Each frame's parts list holds at
/// most 8 parts, the same bound `fold_message` takes.
pub fn fold_parts_interleaved(key: FieldElem, frames: &[&[&[u8]]]) -> alloc::vec::Vec<FieldElem> {
    let windows: alloc::vec::Vec<PartsWindows> = frames
        .iter()
        .map(|fs| {
            assert!(fs.len() <= 8, "frame parts lists hold at most 8 parts");
            PartsWindows::new(fs)
        })
        .collect();
    let counts: alloc::vec::Vec<usize> = windows.iter().map(|w| w.count()).collect();
    fold_interleaved_virt(key, &counts, &|f, i| windows[f].block(i))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pad::{PadStream, StreamId};

    fn test_pad(len: usize, seed: u8) -> PadStream {
        let bytes: alloc::vec::Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed))
            .collect();
        PadStream::new(StreamId([7; 16]), bytes.into())
    }

    #[test]
    fn affine_tag_is_deterministic_and_pad_sensitive() {
        let key = AffineKey {
            a: FieldElem(0x1234),
            b: FieldElem(0x5678),
        };
        let m = FieldElem(0xdead_beef_u64 as u128);
        let pad = Tag([3u8; 16]);
        let t1 = key.sign(m, pad);
        let t2 = key.sign(m, pad);
        assert_eq!(t1, t2);
        assert!(key.verify(m, pad, &t1));
        // A different pad must give a different tag (masking is XOR).
        let other = key.sign(m, Tag([4u8; 16]));
        assert_ne!(t1, other);
        assert!(!key.verify(m, Tag([4u8; 16]), &t1));
    }

    #[test]
    fn affine_tag_is_message_and_key_sensitive() {
        let pad = Tag([0u8; 16]);
        let k1 = AffineKey {
            a: FieldElem(1),
            b: FieldElem(0),
        }; // identity hash
        let k2 = AffineKey {
            a: FieldElem(2),
            b: FieldElem(0),
        };
        let m1 = FieldElem(10);
        let m2 = FieldElem(11);
        assert_ne!(k1.sign(m1, pad), k1.sign(m2, pad));
        assert_ne!(k1.sign(m1, pad), k2.sign(m1, pad));
    }

    #[test]
    fn poly_mac_roundtrip_and_block_sensitivity() {
        let mac = PolyMac {
            k: FieldElem(0xa5a5_5a5a_u64 as u128),
        };
        let pad = Tag([9u8; 16]);
        let msg = b"hello t3s data path";
        let blocks = message_blocks(msg);
        let tag = mac.sign(&blocks, pad);
        assert!(mac.verify(&blocks, pad, &tag));
        let mut tampered = blocks.clone();
        tampered[1] = tampered[1].xor(FieldElem(1));
        assert!(!mac.verify(&tampered, pad, &tag));
    }

    #[test]
    fn message_blocks_encodes_length_injectively() {
        let a = message_blocks(b"ab");
        let b = message_blocks(b"ab\x00");
        // Different lengths ⟹ different length block ⟹ different encoding.
        assert_ne!(a[0], b[0]);
        assert_eq!(a.len(), 2);
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn session_mac_consumes_pad_monotonically_and_never_reuses() {
        let mut mac = SessionMac::new(
            AffineKey {
                a: FieldElem(0xff),
                b: FieldElem(0),
            },
            test_pad(64, 5),
            Direction::Send,
        );
        let blocks = message_blocks(b"one");
        let t1 = mac.sign(&blocks).expect("pad available");
        assert_eq!(mac.consumed(), 16);
        let t2 = mac.sign(&blocks).expect("pad available");
        assert_ne!(t1, t2, "fresh pad per message ⟹ tags differ");
        assert_eq!(mac.consumed(), 32);
        // Exhaust: 64-byte pad ⟹ 4 messages total.
        assert!(mac.sign(&blocks).is_some());
        assert!(mac.sign(&blocks).is_some());
        assert!(
            mac.sign(&blocks).is_none(),
            "exhausted tagpad must refuse, not reuse"
        );
    }

    /// n = 1 must be the EXACT affine family: `sign_folded(&[m]) == sign(m)`.
    /// (The first skeleton revision folded at the public generator, so the
    /// single-block path ignored `a` entirely, a probability-1 tag-flip
    /// forgery; this pins the Lean `affineFamily` identity.)
    #[test]
    fn folded_single_block_is_the_exact_affine_family() {
        let key = AffineKey {
            a: FieldElem(0x1234_5678_9abc_def0_u64 as u128),
            b: FieldElem(42),
        };
        let m = FieldElem(0xdead_beef_cafe_f00d_u64 as u128);
        let pad = Tag([7u8; 16]);
        assert_eq!(key.sign_folded(&[m], pad), key.sign(m, pad));
        assert!(key.verify_folded(&[m], pad, &key.sign(m, pad)));
    }

    /// Wave-1 regression: the old fixed-public-point fold (`acc·x ⊕ m` at
    /// x = the generator) let an attacker flip bit 0 of block n−2's low byte
    /// and bit 1 of block n−1's low byte, fold difference `1·x² ⊕ 2·x = 4 ⊕ 4
    /// = 0`, and copy the observed tag; the substituted record verified with
    /// probability 1. The key-carried fold must reject it deterministically.
    #[test]
    fn folded_multi_block_rejects_public_fold_collision_pair() {
        let key = AffineKey {
            a: FieldElem(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
            b: FieldElem(0xfedc_ba98_7654_3210),
        };
        assert_ne!(key.a, FieldElem(0), "collision pair needs a not in 0, x");
        assert_ne!(key.a, FieldElem(2));
        let payload: alloc::vec::Vec<u8> = (0..64u32).map(|i| i as u8).collect();
        let blocks = message_blocks(&payload);
        let pad = Tag([0x33u8; 16]);
        let tag = key.sign_folded(&blocks, pad);
        assert!(key.verify_folded(&blocks, pad, &tag), "untampered verifies");
        // The attack: block n−2 low byte bit 0 ^= 1, block n−1 low byte bit 1 ^= 2.
        let mut attacked = payload.clone();
        let n = attacked.len();
        attacked[15] ^= 0x01;
        attacked[n - 1] ^= 0x02;
        assert!(
            !key.verify_folded(&message_blocks(&attacked), pad, &tag),
            "fold-collision pair must be rejected (was a probability-1 forgery)"
        );
    }

    /// Wave-1 regression for [`PolyMac`]: the old add-then-multiply Horner
    /// left the last block key-free, so for n = 1 the difference `m' ⊕ m` was
    /// key-independent and flipping the tag by that known difference forged
    /// with probability 1. Multiply-last Horner makes the difference a
    /// degree-n polynomial in the secret key (≤ n keys hit any target).
    #[test]
    fn poly_mac_single_block_rejects_tag_flip_forgery() {
        let mac = PolyMac {
            k: FieldElem(0xa5a5_5a5a_5a5a_a5a5_a5a5_5a5a_5a5a_a5a5),
        };
        assert_ne!(mac.k, FieldElem(0));
        assert_ne!(
            mac.k,
            FieldElem(1),
            "k = 1 is the one key the tag-flip survives"
        );
        let m = FieldElem(0x1122_3344_5566_7788_u64 as u128);
        let m2 = m.xor(FieldElem(0xabcd));
        let pad = Tag([5u8; 16]);
        let tag = mac.sign(&[m], pad);
        let mut tag_flip = tag;
        let diff = m.xor(m2);
        for i in 0..16 {
            tag_flip.0[i] ^= diff.to_be_bytes()[i];
        }
        assert!(
            !mac.verify(&[m2], pad, &tag_flip),
            "known-difference tag flip must be rejected (was probability-1 forgery)"
        );
        assert!(mac.verify(&[m], pad, &tag));
    }

    /// The interleaved fold is evaluation order only: every chain's value is
    /// bit-identical to the sequential fold over that message's blocks, over
    /// ragged chain lengths (including an empty chain) that cover the
    /// lockstep loop's short-chain skip.
    #[test]
    fn fold_interleaved_equals_sequential() {
        let key = FieldElem(0x0f0f_f0f0_a5a5_5a5a_1234_5678_9abc_def0);
        let mut s: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((s >> 32) as u128) << 64 | (s as u128)
        };
        for k in [1usize, 2, 4, 8, 16] {
            let counts: alloc::vec::Vec<usize> = (0..k)
                .map(|f| if f == 3 { 0 } else { 1 + (f * 37) % 500 })
                .collect();
            let inputs: alloc::vec::Vec<alloc::vec::Vec<FieldElem>> = counts
                .iter()
                .map(|&n| (0..n).map(|_| FieldElem(next())).collect())
                .collect();
            let view: alloc::vec::Vec<&[FieldElem]> = inputs.iter().map(|v| v.as_slice()).collect();
            let got = fold_interleaved_virt(key, &counts, &|f, i| view[f][i]);
            for f in 0..k {
                let want = fold_range(key, &inputs[f], 0, counts[f]);
                assert_eq!(got[f], want, "chain {f} ({} blocks) diverged", counts[f]);
            }
        }
    }

    /// The parts-interleaved twin folds each frame's exact `fold_message`
    /// encoding: ragged parts lists, a zero-length payload, straddling
    /// windows, and a large frame past the width-tier boundary all walk the
    /// same blocks as the sequential call.
    #[test]
    fn fold_parts_interleaved_equals_fold_message() {
        let key = FieldElem(0xdead_beef_cafe_f00d_0123_4567_89ab_cdef);
        let mk = |len: usize, seed: u8| -> alloc::vec::Vec<u8> {
            (0..len)
                .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed))
                .collect()
        };
        let payloads = [
            mk(1500, 3),    // the small-frame bulk shape
            mk(1, 5),       // one short window
            mk(0, 7),       // length block only
            mk(65_000, 11), // the 64 KiB bulk shape, past the 8-chain tier
            mk(31, 13),     // straddle + short tail
        ];
        let hdr = [0x5au8; 12];
        let mut parts: alloc::vec::Vec<alloc::vec::Vec<&[u8]>> = alloc::vec::Vec::new();
        for (i, p) in payloads.iter().enumerate() {
            if i % 2 == 0 {
                parts.push(alloc::vec![p.as_slice()]);
            } else {
                parts.push(alloc::vec![hdr.as_slice(), p.as_slice()]);
            }
        }
        let view: alloc::vec::Vec<&[&[u8]]> = parts.iter().map(|v| v.as_slice()).collect();
        let got = fold_parts_interleaved(key, &view);
        for f in 0..view.len() {
            assert_eq!(got[f], fold_message(key, view[f]), "frame {f} diverged");
        }
    }
}
