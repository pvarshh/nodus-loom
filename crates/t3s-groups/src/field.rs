//! GF(2^128) — the group crate's private mirror of `t3s-core::field`.
//!
//! The duplication is deliberate and documented: this crate is manifest-locked
//! dependency-free (IMPL-NOTES §2 — the specialist waves never edit
//! manifests), while the membership-MAC runtime still needs the same
//! strongly-universal affine family the Lean cluster proved
//! (`ItPrimitives.AffineMac`, forgery ≤ 1/q = 2^-128). The representation is
//! bit-for-bit identical to `t3s-core`: polynomial-basis `u128`, irreducible
//! polynomial `x^128 + x^7 + x^2 + x + 1` (reduction constant `0x87` on a
//! left-shift overflow), big-endian byte order, Horner fold at the field
//! generator `x`. A group tag computed here verifies under `t3s-core`'s
//! `AffineMac` given identical key and pad bytes, and vice versa — the
//! delivery layer can swap in `t3s-core`'s primitives behind
//! [`crate::GroupChannel`]'s seams without changing a single tag byte.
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

    /// `x^7 + x^2 + x + 1` — the low half of the irreducible polynomial.
    pub const REDUCE_LOW: u128 = 0x87;

    /// Field addition (= subtraction): XOR.
    pub fn xor(self, other: Field2_128) -> Field2_128 {
        Field2_128(self.0 ^ other.0)
    }

    /// Carry-less multiplication reduced mod `x^128 + x^7 + x^2 + x + 1`,
    /// LSB-first shift-and-add over 128 iterations (the running product
    /// stays fully reduced; no 256-bit intermediate).
    pub fn mul(self, other: Field2_128) -> Field2_128 {
        let mut acc: u128 = 0;
        let mut a = self.0;
        let b = other.0;
        let mut i = 0;
        while i < 128 {
            if (b >> i) & 1 == 1 {
                acc ^= a;
            }
            let top = a >> 127;
            a <<= 1;
            if top == 1 {
                a ^= Field2_128::REDUCE_LOW;
            }
            i += 1;
        }
        Field2_128(acc)
    }

    pub fn from_be_bytes(bytes: &[u8; 16]) -> Field2_128 {
        Field2_128(u128::from_be_bytes(*bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

/// The injective group-message encoding, folded to one field element.
///
/// Block layout (fixed, so the encoding is unambiguous):
/// * block 0: payload length, big-endian u64 in the low 8 bytes (the same
///   length-prefix rule `t3s_core::mac::message_blocks` uses — zero-padding
///   alone would be ambiguous);
/// * block 1: epoch (big-endian u64) ‖ counter (big-endian u64) — binds the
///   tag to the delivery epoch and the sender's positional slot;
/// * block 2: sender `MemberId` (4 bytes) zero-padded;
/// * blocks 3…: payload in zero-padded 16-byte chunks.
///
/// The fold is Horner at the generator `x` (`⊕_i m_i·x^{n−i}`), matching
/// `t3s-core`'s `blocks_fold`.
pub fn fold_message(epoch: u64, from: MemberId, counter: u64, payload: &[u8]) -> Field2_128 {
    let mut blocks: Vec<[u8; 16]> = Vec::with_capacity(payload.len() / 16 + 4);
    let mut len_block = [0u8; 16];
    len_block[8..].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    blocks.push(len_block);
    let mut meta = [0u8; 16];
    meta[..8].copy_from_slice(&epoch.to_be_bytes());
    meta[8..].copy_from_slice(&counter.to_be_bytes());
    blocks.push(meta);
    let mut sender = [0u8; 16];
    sender[..4].copy_from_slice(&from.0);
    blocks.push(sender);
    for chunk in payload.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blocks.push(blk);
    }
    let mut acc = Field2_128::ZERO;
    for blk in &blocks {
        acc = acc.mul(Field2_128(0x2)).xor(Field2_128::from_be_bytes(blk));
    }
    acc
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
        // x = 0b10. x^128 must reduce to x^7 + x^2 + x + 1 = 0x87 — the same
        // check `t3s-core`'s field tests run, pinning bit-compatibility.
        let x = Field2_128(2);
        let mut acc = Field2_128::ONE;
        for _ in 0..128 {
            acc = acc.mul(x);
        }
        assert_eq!(acc, Field2_128(Field2_128::REDUCE_LOW));
        assert_eq!(Field2_128(1u128 << 127).mul(x), Field2_128(Field2_128::REDUCE_LOW));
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

    #[test]
    fn fold_is_injective_on_the_metadata() {
        // Distinct (epoch, sender, counter) triples with identical payloads
        // must fold to distinct elements.
        let a = fold_message(0, MemberId([1; 4]), 0, b"same");
        let b = fold_message(1, MemberId([1; 4]), 0, b"same");
        let c = fold_message(0, MemberId([2; 4]), 0, b"same");
        let d = fold_message(0, MemberId([1; 4]), 1, b"same");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        // Trailing-zero payload bytes are not confusable with a longer payload.
        assert_ne!(fold_message(0, MemberId([1; 4]), 0, b"ab"), fold_message(0, MemberId([1; 4]), 0, b"ab\x00"));
    }
}
