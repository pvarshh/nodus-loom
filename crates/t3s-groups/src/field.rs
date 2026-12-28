//! GF(2^128), the group crate's private mirror of `t3s-core::field`.
//!
//! The duplication is deliberate and documented: this crate is manifest-locked
//! dependency-free (IMPL-NOTES §2, the specialist waves never edit
//! manifests), while the membership-MAC runtime still needs the same
//! strongly-universal affine family the Lean cluster proved
//! (`ItPrimitives.AffineMac`, forgery ≤ 1/q = 2^-128). The representation is
//! bit-for-bit identical to `t3s-core`: polynomial-basis `u128`, irreducible
//! polynomial `x^128 + x^7 + x^2 + x + 1` (reduction constant `0x87` on a
//! left-shift overflow), big-endian byte order, Horner fold AT THE SECRET
//! KEY ELEMENT ([`fold_at_key`], the Lean `polyFamily` form, every block
//! carrying a factor of the key). A group tag computed here verifies under
//! `t3s-core`'s `AffineKey::sign_folded` given identical key and pad bytes,
//! and vice versa, the delivery layer can swap in `t3s-core`'s primitives
//! behind [`crate::GroupChannel`]'s seams without changing a single tag
//! byte. (An earlier draft folded at the fixed public generator `x`, the
//! construction the crypto review wave removed from `t3s-core`: probability-1 substitution
//! forgery. The keyed fold is the fix; see [`fold_at_key`] and the
//! regression tests in `mac.rs`/`attribution.rs`.)
//!
//! Multiplication is table-free and branch-flat per bit (DD-22's
//! access-flat discipline), exactly as in `t3s-core`.
#![allow(dead_code)]

use crate::MemberId;
use alloc::vec::Vec;

/// One MAC tag: 16 bytes, the one-time pad carrier's width.
pub const TAG_LEN: usize = 16;

/// An element of GF(2^128) in polynomial basis (bit `i` = coefficient of x^i).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct Field2_128(pub u128);

impl Field2_128 {
    pub const ZERO: Field2_128 = Field2_128(0);
    pub const ONE: Field2_128 = Field2_128(1);

    /// `x^7 + x^2 + x + 1`, the low half of the irreducible polynomial.
    pub const REDUCE_LOW: u128 = 0x87;

    /// Field addition (= subtraction): XOR.
    pub fn xor(self, other: Field2_128) -> Field2_128 {
        Field2_128(self.0 ^ other.0)
    }

    /// Carry-less multiplication reduced mod `x^128 + x^7 + x^2 + x + 1`.
    ///
    /// The 128-iteration mask-selected shift-and-add loop (access-flat: no
    /// secret-dependent branches, no secret-indexed memory access, an
    /// identical instruction sequence for every operand pair, the
    /// mask-selected rewrite of the original branched loop, bit-identical
    /// and pinned by the differential reference test below). This mirror is
    /// INTENTIONALLY dependency-free (this crate is the port of the
    /// TLC-verified GroupEpochs state machine), so it does not take the
    /// workspace's `t3s-clmul` PMULL wrapper; a group tag is not on the
    /// bulk path and the mirror's byte-compatibility with `t3s-core` (same
    /// field, same tags) is what the differential tests keep.
    pub fn mul(self, other: Field2_128) -> Field2_128 {
        Field2_128(mul_shift_add(self.0, other.0))
    }

    pub fn from_be_bytes(bytes: &[u8; 16]) -> Field2_128 {
        Field2_128(u128::from_be_bytes(*bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

/// The 128-iteration mask-selected shift-and-add loop: the mask-selected
/// rewrite of the original branched loop (bit-identical, the differential
/// reference test below pins equality). Access-flat by construction: the
/// running product stays fully reduced, no 256-bit intermediate, and the
/// executed instruction sequence is identical for every operand pair.
fn mul_shift_add(a: u128, b: u128) -> u128 {
    let mut acc: u128 = 0;
    let mut a = a;
    let b = b;
    let mut i = 0;
    while i < 128 {
        acc ^= a & ((b >> i) & 1).wrapping_neg();
        let top = a >> 127;
        a <<= 1;
        a ^= top.wrapping_neg() & Field2_128::REDUCE_LOW;
        i += 1;
    }
    acc
}

/// The injective group-message encoding, as field-element blocks.
///
/// Block layout (fixed, so the encoding is unambiguous and injective):
/// * block 0: payload length, big-endian u64 in the low 8 bytes (the same
///   length-prefix rule `t3s_core::mac::message_blocks` uses, zero-padding
///   alone would be ambiguous);
/// * block 1: epoch (big-endian u64) ‖ counter (big-endian u64), binds the
///   tag to the delivery epoch and the sender's positional slot;
/// * block 2: sender `MemberId` (4 bytes) zero-padded;
/// * blocks 3…: payload in zero-padded 16-byte chunks.
///
/// The blocks are folded AT THE SECRET KEY ELEMENT by [`fold_at_key`], the
/// exact `ItPrimitives.PolyMac.polyFamily` Horner form `acc = (acc ⊕ m_i)·k`:
/// every block carries a factor of the key, the difference polynomial has
/// degree ≤ n, and the substitution forgery bound is ≤ n/q.
pub fn message_blocks(epoch: u64, from: MemberId, counter: u64, payload: &[u8]) -> Vec<Field2_128> {
    let mut blocks: Vec<Field2_128> = Vec::with_capacity(payload.len() / 16 + 4);
    let mut len_block = [0u8; 16];
    len_block[8..].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    blocks.push(Field2_128::from_be_bytes(&len_block));
    let mut meta = [0u8; 16];
    meta[..8].copy_from_slice(&epoch.to_be_bytes());
    meta[8..].copy_from_slice(&counter.to_be_bytes());
    blocks.push(Field2_128::from_be_bytes(&meta));
    let mut sender = [0u8; 16];
    sender[..4].copy_from_slice(&from.0);
    blocks.push(Field2_128::from_be_bytes(&sender));
    for chunk in payload.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blocks.push(Field2_128::from_be_bytes(&blk));
    }
    blocks
}

/// Evaluate the message blocks as a polynomial AT the secret key element,
/// the exact Lean `polyFamily n r m = ∑_i m_i·r^(n−i)` (Horner adds each
/// block and THEN multiplies by the key, so every block carries a factor of
/// the key and the difference polynomial has degree ≤ n: ≤ n keys satisfy
/// any forgery equation, `polyFamily_difference_card`).
///
/// The fold point being the SECRET key is load-bearing. A fixed public fold
/// point (`acc = acc·x ⊕ m` at the generator `x = 2`) is an unkeyed
/// compression: flipping bit 0 of block n−2 and bit 1 of block n−1 changes
/// the fold by `1·x ⊕ 2·1 = 2 ⊕ 2 = 0`, so the observed tag verifies for the
/// substituted payload with probability 1, the exact defect class the
/// crypto review wave removed from `t3s-core` (`blocks_fold`), which this crate's first draft
/// inherited. The regression tests in `mac.rs` and `attribution.rs` pin the
/// attack to `verify == false`.
///
/// # Evaluation order (4-way chunked fold, mirrors `t3s-core::mac`)
///
/// For ≥ 16 blocks the sum is evaluated as four contiguous sub-folds with
/// power weights: `fold([0,n)) = ⊕_c fold([s_c,e_c))·k^{n−e_c}`, exactly
/// (Horner over a contiguous range is `∑ m_i·k^{e−i}`; the weights re-enter
/// the remaining powers). Evaluation order only, the tag is bit-identical
/// to the sequential fold (pinned by `fold_chunked_equals_sequential`
/// below), so the Lean forgery bounds apply verbatim.
pub fn fold_at_key(key: Field2_128, blocks: &[Field2_128]) -> Field2_128 {
    let n = blocks.len();
    if n < 16 {
        let mut acc = Field2_128::ZERO;
        for &m in blocks {
            acc = acc.xor(m).mul(key);
        }
        return acc;
    }
    let q = n / 4;
    let r = n % 4;
    let mut starts = [0usize; 5];
    for c in 0..4 {
        starts[c + 1] = starts[c] + q + if c < r { 1 } else { 0 };
    }
    let (p0, p1, p2, p3) = (
        fold_range(key, blocks, starts[0], starts[1]),
        fold_range(key, blocks, starts[1], starts[2]),
        fold_range(key, blocks, starts[2], starts[3]),
        fold_range(key, blocks, starts[3], starts[4]),
    );
    p0.mul(pow(key, starts[4] - starts[1]))
        .xor(p1.mul(pow(key, starts[4] - starts[2])))
        .xor(p2.mul(pow(key, starts[4] - starts[3])))
        .xor(p3)
}

/// Horner fold over a contiguous block range: exactly
/// `∑_{i∈[start,end)} m_i·k^{end−i}`.
fn fold_range(key: Field2_128, blocks: &[Field2_128], start: usize, end: usize) -> Field2_128 {
    let mut acc = Field2_128::ZERO;
    for &m in &blocks[start..end] {
        acc = acc.xor(m).mul(key);
    }
    acc
}

/// `key^exp` by square-and-multiply; `exp` derives from the message length
/// (public on the wire), so the bit loop is not a secret-dependent branch.
fn pow(key: Field2_128, exp: usize) -> Field2_128 {
    if exp == 0 {
        return Field2_128::ONE;
    }
    let mut result = Field2_128::ONE;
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

/// Constant-time byte comparison (data-independent control flow; lengths are
/// public on the wire).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny deterministic xorshift for *test* inputs only (the same recipe
    /// `t3s-core`'s tests use; key material never comes from this).
    struct Xs(u64);
    impl Xs {
        fn next(&mut self) -> u128 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            let hi = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            ((hi as u128) << 64) | (self.0 as u128)
        }
    }

    #[test]
    fn generator_satisfies_x128_reduction() {
        // x = 0b10. x^128 must reduce to x^7 + x^2 + x + 1 = 0x87, the same
        // check `t3s-core`'s field tests run, pinning bit-compatibility.
        let x = Field2_128(2);
        let mut acc = Field2_128::ONE;
        for _ in 0..128 {
            acc = acc.mul(x);
        }
        assert_eq!(acc, Field2_128(Field2_128::REDUCE_LOW));
        assert_eq!(
            Field2_128(1u128 << 127).mul(x),
            Field2_128(Field2_128::REDUCE_LOW)
        );
    }

    #[test]
    fn field_axioms_over_random_elements() {
        let mut rng = Xs(0x5eed_1234_abcd_0001);
        for _ in 0..200 {
            let a = Field2_128(rng.next());
            let b = Field2_128(rng.next());
            let c = Field2_128(rng.next());
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(Field2_128::ONE), a);
            assert_eq!(a.mul(Field2_128::ZERO), Field2_128::ZERO);
            assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
            assert_eq!(a.mul(b.xor(c)), a.mul(b).xor(a.mul(c)));
            assert_eq!(a.xor(b).xor(b), a);
        }
    }

    #[test]
    fn byte_roundtrip() {
        let mut rng = Xs(99);
        for _ in 0..50 {
            let e = Field2_128(rng.next());
            assert_eq!(Field2_128::from_be_bytes(&e.to_be_bytes()), e);
        }
    }

    /// The mathematical definition of the multiply: the plain branched
    /// shift-and-XOR form the production `mul` previously shipped. The
    /// PMULL/mask-selected rewrite may not change a single result, this is
    /// the same differential pin `t3s-core::field` carries, keeping the two
    /// mirrors byte-compatible.
    fn mul_reference(a: u128, b: u128) -> u128 {
        let mut acc: u128 = 0;
        let mut a = a;
        let b = b;
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                acc ^= a;
            }
            let top = a >> 127;
            a <<= 1;
            if top == 1 {
                a ^= Field2_128::REDUCE_LOW;
            }
        }
        acc
    }

    #[test]
    fn mul_matches_branched_reference_over_random_operands() {
        let mut rng = Xs(0xfeed_beef_1234_0007);
        let corners = [0u128, 1, 2, Field2_128::REDUCE_LOW, 1u128 << 127, u128::MAX];
        for &a in &corners {
            for &b in &corners {
                assert_eq!(Field2_128(a).mul(Field2_128(b)).0, mul_reference(a, b));
            }
        }
        for _ in 0..2000 {
            let (a, b) = (rng.next(), rng.next());
            assert_eq!(Field2_128(a).mul(Field2_128(b)).0, mul_reference(a, b));
        }
    }

    /// The chunked `fold_at_key` must be bit-identical to the sequential
    /// Horner fold, evaluation order only, so the Lean forgery bounds (the
    /// sum's value) apply verbatim. Pinned over the small sequential shapes,
    /// the 16-boundary, and random mid-size shapes (mirrors
    /// `t3s-core`'s `poly_fold_chunked_equals_sequential_over_shapes`).
    #[test]
    fn fold_chunked_equals_sequential_over_shapes() {
        let mut rng = Xs(0xfeed_c0de_2026_0002);
        let mut shapes: alloc::vec::Vec<usize> = alloc::vec![
            0, 1, 2, 3, 4, 5, 7, 15, 16, 17, 63, 64, 65, 95, 96, 512, 513, 1024, 1025, 2048, 4096,
            4097, 16385, 65537
        ];
        for _ in 0..10 {
            shapes.push((rng.next() % 600) as usize);
        }
        for &n in &shapes {
            let key = Field2_128(rng.next());
            let blocks: alloc::vec::Vec<Field2_128> =
                (0..n).map(|_| Field2_128(rng.next())).collect();
            let mut acc = Field2_128::ZERO;
            for &m in &blocks {
                acc = acc.xor(m).mul(key);
            }
            assert_eq!(
                fold_at_key(key, &blocks),
                acc,
                "chunked fold diverged at n={n}"
            );
        }
    }

    #[test]
    fn encoding_is_injective_on_the_metadata() {
        // Distinct (epoch, sender, counter) triples with identical payloads
        // must encode to distinct block vectors (the keyed fold over
        // distinct vectors is covered by the forgery-bound theorems; the
        // ENCODING's injectivity is what this test pins).
        let a = message_blocks(0, MemberId([1; 4]), 0, b"same");
        let b = message_blocks(1, MemberId([1; 4]), 0, b"same");
        let c = message_blocks(0, MemberId([2; 4]), 0, b"same");
        let d = message_blocks(0, MemberId([1; 4]), 1, b"same");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        // Trailing-zero payload bytes are not confusable with a longer payload.
        assert_ne!(
            message_blocks(0, MemberId([1; 4]), 0, b"ab"),
            message_blocks(0, MemberId([1; 4]), 0, b"ab\x00")
        );
        // The keyed fold rejects the public-fold collision pair (the crypto
        // review wave's class this crate inherited): bit 0 of block n−2 and bit 1 of
        // block n−1 cancelled exactly under the fixed generator fold.
        let payload: Vec<u8> = (0..32u32).map(|i| i as u8).collect();
        let mut blocks = message_blocks(0, MemberId([1; 4]), 0, &payload);
        let key = Field2_128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let tag_ref = fold_at_key(key, &blocks);
        let n = blocks.len();
        blocks[n - 2].0 ^= 1;
        blocks[n - 1].0 ^= 2;
        assert_ne!(
            fold_at_key(key, &blocks),
            tag_ref,
            "keyed fold must not collapse the collision pair"
        );
    }
}
