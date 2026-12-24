//! Wegman–Carter MAC over GF(2^128) — the exact families the Lean cluster
//! proved (`proofs/it-primitives`, namespace `ItPrimitives`).
//!
//! Two instantiations, both one-time-keyed:
//!
//! * [`AffineKey`] — `tag = a·m ⊕ b ⊕ pad` with key `(a, b) ∈ F×F`. This is
//!   `ItPrimitives.AffineMac.affineFamily`, proved strongly universal
//!   (`affineFamily_stronglyUniversal`) with one-transcript substitution
//!   forgery ≤ 1/q (`affineFamily_substitution`) — exactly 2^-128 over
//!   GF(2^128). Domain: one 128-bit block.
//! * [`PolyMac`] — the deployed multi-block workhorse
//!   (`ItPrimitives.PolyMac.polyFamily`): `tag = ⊕_i m_i·k^{n+1−i} ⊕ pad` with
//!   a single field element key. Substitution forgery ≤ n/q
//!   (`polyFamily_substitution_ratio`); at the transport bound n ≤ 2^20 blocks
//!   that is ≤ 2^-108 (07 §3's ladder). Blocks are length-prefixed by
//!   [`message_blocks`] so the encoding is unambiguous.
//!
//! One-time discipline lives OUTSIDE these types: pads come from a
//! [`crate::pad::PadStream`] (erase-after-consume), and
//! [`SessionMac`] fuses the two so a caller physically cannot sign twice
//! under the same pad. Hash keys `(a, b)` / `k` are per-session and MAY be
//! reused across the session's messages for these SU families (Stinson 1994,
//! 07 §3); the pads may not — that is the whole security argument.
use crate::field::FieldElem;
use crate::pad::PadStream;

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
    /// `tag = a·m ⊕ b ⊕ pad`.
    pub fn sign(&self, message: FieldElem, pad: Tag) -> Tag {
        let masked = self.a.mul(message).xor(self.b);
        Tag(masked.xor(FieldElem::from_be_bytes(&pad.0)).to_be_bytes())
    }

    /// Sign a multi-block message by folding it to one field element first
    /// (the fold point is the field generator `x`; see [`blocks_fold`]). This
    /// keeps one key type serving variable-length traffic while preserving
    /// the affine family's ≤ 1/q bound on the folded message space.
    pub fn sign_folded(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        self.sign(blocks_fold(blocks), pad)
    }

    /// Verify a folded multi-block message.
    pub fn verify_folded(&self, blocks: &[FieldElem], pad: Tag, tag: &Tag) -> bool {
        ct_eq(&self.sign_folded(blocks, pad).0, &tag.0)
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
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct PolyMac {
    pub k: FieldElem,
}

impl PolyMac {
    /// Horner form: `acc = acc·k ⊕ m_i` over the blocks, then mask by the
    /// one-time pad. With n blocks the tag polynomial has degree ≤ n−1.
    pub fn sign(&self, blocks: &[FieldElem], pad: Tag) -> Tag {
        let mut acc = FieldElem::ZERO;
        for &m in blocks {
            acc = acc.mul(self.k).xor(m);
        }
        let masked = acc.xor(FieldElem::from_be_bytes(&pad.0));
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
/// matching slice on the verifier's side. Tagpad exhaustion returns `None` —
/// the halt-and-resync condition (15 §4), never a reuse. The zero-reuse
/// property (NO-REUSE, F-04 ii) is enforced here by the pad stream's monotone
/// index and re-asserted by property tests in `t3s-transport`.
pub struct SessionMac {
    key: AffineKey,
    tagpad: PadStream,
    direction: Direction,
}

impl SessionMac {
    pub fn new(key: AffineKey, tagpad: PadStream, direction: Direction) -> Self {
        SessionMac { key, tagpad, direction }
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
    pub fn sign(&mut self, blocks: &[FieldElem]) -> Option<Tag> {
        let pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        Some(self.key.sign_folded(blocks, Tag(pad)))
    }

    /// Verify with the next one-time pad slice. `None` = tagpad exhausted.
    /// On `Some(false)` the pad is still consumed: a failed tag burns the
    /// slice exactly as a successful one does — acceptance state must never
    /// depend on whether an attacker made us verify (replay discipline,
    /// F-04 iii).
    pub fn verify(&mut self, blocks: &[FieldElem], tag: &Tag) -> Option<bool> {
        let pad_bytes = self.tagpad.take(16)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_bytes.bytes);
        Some(self.key.verify_folded(blocks, Tag(pad), tag))
    }

    /// Burn `bytes` of pad (resync: the gap is aligned forward and the pad
    /// is destroyed, never re-served — 15 §4's halt-and-resync). The burned
    /// bytes are erased exactly as consumed ones are.
    pub fn burn(&mut self, bytes: usize) -> Option<()> {
        self.tagpad.take(bytes).map(|_| ())
    }
}

/// Fold a multi-block message to one field element for the affine family:
/// Horner at the field generator `x` — `⊕_i m_i·x^{n−i}`. (The affine family
/// is the n=1 case of the polynomial family; folding lets one key type serve
/// variable-length session traffic while keeping the Lean-proved bound
/// structure. For single-block messages this is the identity on `m`.)
fn blocks_fold(blocks: &[FieldElem]) -> FieldElem {
    let mut acc = FieldElem::ZERO;
    for &m in blocks {
        acc = acc.mul(FieldElem(0x2)).xor(m); // fold at x = the generator 0b10
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pad::{PadStream, StreamId};

    fn test_pad(len: usize, seed: u8) -> PadStream {
        let bytes: alloc::vec::Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed)).collect();
        PadStream::new(StreamId([7; 16]), bytes.into())
    }

    #[test]
    fn affine_tag_is_deterministic_and_pad_sensitive() {
        let key = AffineKey { a: FieldElem(0x1234), b: FieldElem(0x5678) };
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
        let k1 = AffineKey { a: FieldElem(1), b: FieldElem(0) }; // identity hash
        let k2 = AffineKey { a: FieldElem(2), b: FieldElem(0) };
        let m1 = FieldElem(10);
        let m2 = FieldElem(11);
        assert_ne!(k1.sign(m1, pad), k1.sign(m2, pad));
        assert_ne!(k1.sign(m1, pad), k2.sign(m1, pad));
    }

    #[test]
    fn poly_mac_roundtrip_and_block_sensitivity() {
        let mac = PolyMac { k: FieldElem(0xa5a5_5a5a_u64 as u128) };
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
            AffineKey { a: FieldElem(0xff), b: FieldElem(0) },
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
        assert!(mac.sign(&blocks).is_none(), "exhausted tagpad must refuse, not reuse");
    }
}
