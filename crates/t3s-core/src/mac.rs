//! Wegman–Carter MAC over GF(2^128) — the exact families the Lean cluster
//! proved (`proofs/it-primitives`, namespace `ItPrimitives`).
//!
//! Two instantiations, both one-time-keyed:
//!
//! * [`AffineKey`] — single block: `tag = a·m ⊕ b ⊕ pad`, the exact
//!   `ItPrimitives.AffineMac.affineFamily` (strongly universal,
//!   `affineFamily_stronglyUniversal`; one-transcript substitution forgery
//!   ≤ 1/q = 2^-128, `affineFamily_substitution`). Variable-length input is
//!   carried by [`AffineKey::sign_folded`], which evaluates the message's
//!   blocks as a polynomial AT the secret key element `a` and masks by `b`:
//!   n = 1 is the affine family exactly; n > 1 is `polyFamily` at `r = a`
//!   with the `polyFamily_substitution_ratio` bound ≤ n/q.
//! * [`PolyMac`] — the deployed multi-block workhorse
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
//! # Why the fold point must be secret (core-audit finding)
//!
//! The first skeleton revision folded multi-block messages at the FIXED
//! PUBLIC generator `x` (`acc = acc·x ⊕ m`) before the affine mask. That
//! fold does not depend on the key, so an on-path attacker can pick a block
//! pair `(Δ, Δ·x)` (e.g. flip bit 0 of block n−2 and bit 1 of block n−1)
//! whose fold difference is 0, copy the observed tag, and the substituted
//! record verifies with probability 1 — the fixed point made the fold an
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
//! 07 §3); the pads may not — that is the whole security argument.
use crate::field::FieldElem;
use crate::pad::{erase_bytes, PadStream};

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
/// (`affineFamily_key_unique`) — the perfect SU₂ certificate. With a fresh
/// uniform 128-bit pad per message, any adversary — including one with
/// practical P=NP algorithms — forges with probability ≤ 2^-128.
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
    /// `poly_at_key`). n = 1 is the affine family exactly (forgery ≤ 1/q);
    /// n blocks carry the `polyFamily_substitution_ratio` bound ≤ n/q.
    pub fn sign_folded(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        let masked = poly_at_key(self.a, blocks).xor(self.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Verify a folded multi-block message.
    pub fn verify_folded(&self, blocks: &[FieldElem], pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign_folded(blocks, pad).0, &tag.0)
    }

    /// Sign without materializing blocks: folds `header` blocks then the
    /// length-prefixed payload blocks at the secret key element `a`
    /// (allocation-free; same function as [`Self::sign_folded`] over
    /// [`message_blocks`] of the payload, bit for bit). The caller composes
    /// `header` from fixed-width fields; [`crate::mac::poly_tag_eval`]
    /// defines the exact layout.
    pub fn sign_parts(&self, header: &[u8], payload: &[u8], pad: Tag) -> Tag {
        let masked = poly_tag_eval(self.a, header, payload).xor(self.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Verify [`Self::sign_parts`] tags in constant time.
    pub fn verify_parts(&self, header: &[u8], payload: &[u8], pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign_parts(header, payload, pad).0, &tag.0)
    }

    /// Constant-time verification. Consumes nothing — pad consumption is the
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
/// The Horner form is multiply-LAST — `acc = (acc ⊕ m_i)·k` — matching the
/// Lean definition `polyFamily n r m = ∑_i m_i·r^(n−i)`: every block carries
/// at least one factor of the key, the difference polynomial has degree ≤ n,
/// and the ≤ n-key bound holds for n = 1 too. (Add-after-multiply leaves the
/// last block key-free, which degenerates the single-block case to a
/// probability-1 tag-flip forgery — the regression test below pins it.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct PolyMac {
    pub k: FieldElem,
}

impl PolyMac {
    /// Horner form `acc = (acc ⊕ m_i)·k` over the blocks, then mask by the
    /// one-time pad — exactly `polyFamily`: the tag polynomial has degree n
    /// in the key, ≤ n keys satisfy any forgery equation.
    pub fn sign(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        // Per-call table: the 128-step build (cheap shift-reduce steps)
        // amortizes over any multi-block fold and turns every multiply
        // into a flat mask-select pass over precomputed shifted multiples
        // (bit-identical to the reference `poly_at_key`; differential
        // test in `field.rs`).
        let table = crate::field::FieldMulTable::build(self.k);
        let masked =
            fold_blocks_with(&|x| table.mul_table(x), blocks).xor(FieldElem::from_be_bytes(&pad.0));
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
/// Horner fold over raw bytes: `acc = (acc ⊕ m_i)·k` applied to every
/// 16-byte big-endian block of `data` (zero-padded final partial block),
/// starting from the given accumulator. Consumes nothing and allocates
/// nothing; the caller supplies the starting accumulator (0 for a fresh
/// fold, or a value for streamed chunking — the fold is associative in the
/// caller's chunk boundaries only if the caller preserves block alignment;
/// the transport always MACs header‖payload as one block-aligned stream).
///
/// `pad_low8`: the fold's secret evaluation point. The per-block reduction
/// is a fixed arithmetic sequence (mask-selected multiply, XOR) — identical
/// instructions for every operand, per DD-22.
pub fn fold_bytes_at_key(k: FieldElem, acc: FieldElem, data: &[u8]) -> FieldElem {
    let mut a = acc;
    let chunks = data.chunks_exact(16);
    let rem = chunks.remainder();
    for chunk in chunks {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        a = a.xor(FieldElem::from_be_bytes(&blk)).mul(k);
    }
    if !rem.is_empty() {
        let mut blk = [0u8; 16];
        blk[..rem.len()].copy_from_slice(rem);
        a = a.xor(FieldElem::from_be_bytes(&blk)).mul(k);
    }
    a
}

/// Sign a raw byte slice (header‖payload or payload alone) under a session
/// hash key WITHOUT materializing block vectors: the length prefix and the
/// blocks are folded in place. `header` must be 16-byte aligned in length
/// (the wire v0 header is exactly 34 bytes, so callers pass the 32-byte
/// static prefix and the 2-byte length together as `header`; see
/// `poly_tag_eval` for the fused form). Semantics match
/// [`message_blocks`] followed by `poly_at_key` bit for bit: the length
/// block covers the payload length, then the payload blocks (zero-padded).
pub fn poly_tag_bytes(k: FieldElem, header: &[u8], payload: &[u8], pad: Tag) -> Tag {
    let masked = poly_tag_eval(k, header, payload).xor(FieldElem::from_be_bytes(&pad.0));
    Tag(masked.to_be_bytes())
}

/// Verify [`poly_tag_bytes`]-style tags in constant time.
pub fn poly_verify_bytes(k: FieldElem, header: &[u8], payload: &[u8], pad: Tag, tag: &Tag) -> bool {
    ct_eq(&poly_tag_bytes(k, header, payload, pad).0, &tag.0)
}

/// The fold value for [`poly_tag_bytes`]: the length block over
/// `header.len() + payload.len()` FIRST (big-endian u64 in the low bytes),
/// then the zero-padded blocks of `header` and of `payload`, all folded at
/// `k`. This is bit-for-bit [`message_blocks`] followed by `poly_at_key`
/// over `header ‖ payload` — no allocation, no copies.
pub fn poly_tag_eval(k: FieldElem, header: &[u8], payload: &[u8]) -> FieldElem {
    fold_parts_with(&|x| x.mul(k), header, payload)
}

/// Horner fold over pre-built blocks through a caller-supplied multiply
/// operation (the reference path passes `|x| x.mul(k)`; hot paths pass a
/// [`crate::field::FieldMulTable`] closure). Bit-identical to
/// `poly_at_key` for the reference operation.
pub fn fold_blocks_with<F: Fn(FieldElem) -> FieldElem>(op: &F, blocks: &[FieldElem]) -> FieldElem {
    let mut acc = FieldElem::ZERO;
    for b in blocks {
        acc = op(acc.xor(*b));
    }
    acc
}

/// [`poly_tag_eval`]'s length-block + boundary-walking fold through a
/// caller-supplied multiply operation. Bit-identical to the reference
/// version for the reference operation (differential-tested via the
/// SessionMac parts equivalence below).
pub fn fold_parts_with<F: Fn(FieldElem) -> FieldElem>(
    op: &F,
    header: &[u8],
    payload: &[u8],
) -> FieldElem {
    let mut len_block = [0u8; 16];
    len_block[8..].copy_from_slice(&((header.len() + payload.len()) as u64).to_be_bytes());
    let mut acc = op(FieldElem::from_be_bytes(&len_block));
    let mut h = header;
    let mut p = payload;
    let mut blk = [0u8; 16];
    loop {
        if h.is_empty() && p.is_empty() {
            break;
        }
        let mut n = 0;
        if !h.is_empty() {
            n = core::cmp::min(16, h.len());
            blk[..n].copy_from_slice(&h[..n]);
            h = &h[n..];
        }
        if n < 16 && !p.is_empty() {
            let m = core::cmp::min(16 - n, p.len());
            blk[n..n + m].copy_from_slice(&p[..m]);
            p = &p[m..];
            n += m;
        }
        if n < 16 {
            for b in blk[n..].iter_mut() {
                *b = 0;
            }
            acc = op(acc.xor(FieldElem::from_be_bytes(&blk)));
            break;
        }
        acc = op(acc.xor(FieldElem::from_be_bytes(&blk)));
    }
    acc
}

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
/// matching slice on the verifier's side. Tagpad exhaustion returns `None` —
/// the halt-and-resync condition (15 §4), never a reuse. The zero-reuse
/// property (NO-REUSE, F-04 ii) is enforced here by the pad stream's monotone
/// index and re-asserted by property tests in `t3s-transport`.
pub struct SessionMac {
    key: AffineKey,
    table: crate::field::FieldMulTable,
    tagpad: PadStream,
    direction: Direction,
}

impl SessionMac {
    pub fn new(key: AffineKey, tagpad: PadStream, direction: Direction) -> Self {
        // One table per session: built once from the hash key, reused by
        // every sign/verify on this direction (bit-identical to the
        // reference multiply; differential test in `field.rs`).
        let table = crate::field::FieldMulTable::build(key.a);
        SessionMac {
            key,
            table,
            tagpad,
            direction,
        }
    }

    /// The session hash key (public within the session; it is possession,
    /// not secrecy, that the pad consumption enforces).
    pub fn key(&self) -> AffineKey {
        self.key
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Pad bytes consumed so far (the ledger-visible pointer, 09 §3).
    pub fn consumed(&self) -> u64 {
        self.tagpad.next_offset()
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
        let masked = fold_blocks_with(&|x| self.table.mul_table(x), blocks).xor(self.key.b);
        let tag = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(tag)
    }

    /// Verify with the next one-time pad slice. `None` = tagpad exhausted.
    /// On `Some(false)` the pad is still consumed: a failed tag burns the
    /// slice exactly as a successful one does — acceptance state must never
    /// depend on whether an attacker made us verify (replay discipline,
    /// F-04 iii). The pad copy is erased exactly as in [`SessionMac::sign`].
    pub fn verify(&mut self, blocks: &[FieldElem], tag: &Tag) -> Option<bool> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let masked = fold_blocks_with(&|x| self.table.mul_table(x), blocks).xor(self.key.b);
        let computed = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        let ok = ct_eq(&computed.0, &tag.0);
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(ok)
    }

    /// Sign over raw byte parts (no block-vector materialization): the
    /// length block over `header.len() + payload.len()`, then header and
    /// payload blocks, folded at the session's hash key — the identical
    /// fold [`Self::sign`] computes over `message_blocks(header‖payload)`,
    /// bit for bit. One pad slice, erased exactly as in [`Self::sign`].
    pub fn sign_parts(&mut self, header: &[u8], payload: &[u8]) -> Option<Tag> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let masked = fold_parts_with(&|x| self.table.mul_table(x), header, payload).xor(self.key.b);
        let tag = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(tag)
    }

    /// Verify over raw byte parts. A failed tag still consumes and erases
    /// its pad slice, exactly as in [`Self::verify`].
    pub fn verify_parts(&mut self, header: &[u8], payload: &[u8], tag: &Tag) -> Option<bool> {
        let mut pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        let masked = fold_parts_with(&|x| self.table.mul_table(x), header, payload).xor(self.key.b);
        let computed = Tag(masked.xor(FieldElem::from_be_bytes(&pad)).to_be_bytes());
        let ok = ct_eq(&computed.0, &tag.0);
        erase_bytes(&mut pad);
        pad_bytes.erase();
        Some(ok)
    }

    /// Burn `bytes` of pad (resync: the gap is aligned forward and the pad
    /// is destroyed, never re-served — 15 §4's halt-and-resync). The burned
    /// bytes are erased exactly as consumed ones are.
    ///
    /// The slice must be erased BEFORE it drops: `PadSlice` has no `Drop`
    /// (its bytes are legitimately moved into fresh streams elsewhere), so a
    /// bare `take(bytes).map(|_| ())` left every burned slice in freed heap
    /// un-zeroed — reachable on every real resync with a gap (the erasure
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
    /// and then needs the carve to keep working — `mutual_finish` returning
    /// sessions the transport can open — must hand the stream back before
    /// dropping this value: dropping it erases everything left
    /// (`PadStream::drop`), which is exactly what stranded the
    /// `establish_pair` carves (review-crypto finding).
    pub fn into_tagpad(self) -> PadStream {
        self.tagpad
    }
}

/// Evaluate the blocks as a polynomial AT the key element `r` — the exact
/// Lean `polyFamily n r m = ∑_i m_i·r^(n−i)`: Horner adds each block and THEN
/// multiplies by `r`, so every block carries a factor of the key and the
/// difference polynomial has degree ≤ n (≤ n keys satisfy any forgery
/// equation; `polyFamily_difference_card`). The fold point is the SECRET key
/// element — a fixed public fold point would be an unkeyed compression with
/// algebraic, probability-1 block-pair forgeries (see the module header).
fn poly_at_key(key: FieldElem, blocks: &[FieldElem]) -> FieldElem {
    let mut acc = FieldElem::ZERO;
    for &m in blocks {
        acc = acc.xor(m).mul(key);
    }
    acc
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
    /// single-block path ignored `a` entirely — a probability-1 tag-flip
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
    /// and bit 1 of block n−1's low byte — fold difference `1·x² ⊕ 2·x = 4 ⊕ 4
    /// = 0` — and copy the observed tag; the substituted record verified with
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

    /// The parts-based transport fold must be bit-for-bit the old
    /// block-vector fold: `sign_parts(header, payload)` equals
    /// `sign_folded(message_blocks(header ‖ payload))` on random vectors.
    #[test]
    fn parts_fold_equals_message_blocks_fold() {
        struct Xs(u128);
        impl Xs {
            fn next(&mut self) -> u128 {
                let mut x = self.0;
                x ^= x << 71;
                x ^= x >> 53;
                x ^= x << 19;
                self.0 = x;
                x
            }
        }
        let mut xs = Xs(0x5150_4f4e_4d4c_4b4a);
        for trial in 0..64 {
            let hlen = 34 + (trial % 3) * 16; // wire header is 34 B; also try aligned variants
            let plen = (trial * 37) % 300;
            let mut header = alloc::vec![0u8; hlen];
            for (i, b) in header.iter_mut().enumerate() {
                *b = (i * 7 + trial) as u8;
            }
            let mut payload = alloc::vec![0u8; plen];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = (i * 13 + trial * 3) as u8;
            }
            let k = FieldElem(xs.next());
            let key = AffineKey {
                a: k,
                b: FieldElem(xs.next()),
            };
            let pad = Tag(xs.next().to_be_bytes());
            let mut combined = header.clone();
            combined.extend_from_slice(&payload);
            let via_blocks = key.sign_folded(&message_blocks(&combined), pad);
            let via_parts = key.sign_parts(&header, &payload, pad);
            assert_eq!(via_blocks, via_parts, "trial {trial}");
            // the one-time pad consumer sees the same equivalence
            let mut h2 = header.clone();
            h2[5] = 7; // a different frame type byte still folds identically both ways
            let mut c2 = h2.clone();
            c2.extend_from_slice(&payload);
            assert_eq!(
                key.sign_folded(&message_blocks(&c2), pad),
                key.sign_parts(&h2, &payload, pad)
            );
        }
    }
}
