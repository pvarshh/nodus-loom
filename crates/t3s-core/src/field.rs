//! GF(2^128) — the field the Lean WC-MAC theorems are parametric over.
//!
//! Representation: a `u128` whose bit `i` is the coefficient of `x^i`
//! (polynomial basis). Addition and subtraction are both XOR. Multiplication
//! is carry-less multiplication reduced by the irreducible polynomial
//! `x^128 + x^7 + x^2 + x + 1` — the standard GHASH-class choice; bit order is
//! the plain polynomial basis (NOT GCM's reflected order), so the reduction
//! constant on a left-shift overflow is `0x87` = x^7 + x^2 + x + 1.
//!
//! Field choice rationale: `ItPrimitives.AffineMac` proves the affine family
//! strongly universal over any field F with forgery ≤ 1/|F|; instantiating
//! F = GF(2^128) gives the 2^-128 rung of 07 §3's ladder (GF(2^64) would give
//! 2^-64). Multiplication is table-free and branch-free per bit — a deliberate
//! constant-time-by-construction choice (DD-22's access-flat discipline); a
//! table-driven specialist optimization must preserve it and re-run the
//! property tests below.

/// An element of GF(2^128) in polynomial basis.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct FieldElem(pub u128);

impl FieldElem {
    pub const ZERO: FieldElem = FieldElem(0);
    pub const ONE: FieldElem = FieldElem(1);

    /// `x^7 + x^2 + x + 1` — the low part of the irreducible polynomial
    /// `x^128 + x^7 + x^2 + x + 1`; XOR this when a product's `x^128`
    /// coefficient shifts out during reduction.
    pub const REDUCE_LOW: u128 = 0x87;

    /// Field addition (= subtraction): XOR.
    pub fn xor(self, other: FieldElem) -> FieldElem {
        FieldElem(self.0 ^ other.0)
    }

    /// Carry-less multiplication, reduced mod `x^128 + x^7 + x^2 + x + 1`.
    ///
    /// LSB-first shift-and-add over 128 iterations; each iteration keeps the
    /// running product fully reduced, so no 256-bit intermediate exists.
    ///
    /// Constant-time form (DD-22 access-flat): both per-bit steps are
    /// mask-selected, not branched — the accumulator XOR and the reduction
    /// XOR use an all-ones/all-zeros mask derived from the operand bit, so
    /// the executed instruction sequence is identical for every operand
    /// pair. (The first skeleton revision branched on the operand bits; the
    /// differential test below pins the rewrite to the reference form.)
    pub fn mul(self, other: FieldElem) -> FieldElem {
        let mut acc: u128 = 0;
        let mut a = self.0;
        let b = other.0;
        let mut i = 0;
        while i < 128 {
            // bit.wrapping_neg(): 0 -> 0, 1 -> all-ones (mask select).
            acc ^= a & ((b >> i) & 1).wrapping_neg();
            let top = a >> 127;
            a <<= 1;
            a ^= top.wrapping_neg() & FieldElem::REDUCE_LOW;
            i += 1;
        }
        FieldElem(acc)
    }

    pub fn from_be_bytes(bytes: &[u8; 16]) -> FieldElem {
        FieldElem(u128::from_be_bytes(*bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

/// A per-key shifted-multiples table over GF(2^128): `T[j] = k · x^j mod p`
/// for j = 0..127, built once per session key with cheap shift-reduce steps
/// (128 steps, no full multiplications), then reused for every hot
/// multiply against that key.
///
/// Why it is constant-time (DD-22): `mul_table` runs the SAME 128-iteration
/// instruction sequence for every operand — each iteration is one
/// mask-select (the operand's j-th bit, `bit.wrapping_neg()`) ANDed with
/// `T[j]` and XORed into the accumulator. The only index into the table is
/// the loop position j, which is data-independent; the operand bits select
/// masks, never addresses. No branch, no secret-indexed memory access.
///
/// Correctness: the schoolbook identity `x · k = ⊕_j bit_j(x) · (k · x^j)`
/// holds in any ring; the table holds exactly the reduced `k · x^j`. The
/// differential test below pins `mul_table` to [`FieldElem::mul`] on edge
/// and random vectors — bit for bit.
///
/// The table is keyed material derived from the session hash key, which is
/// public within the session (possession, not secrecy, is the secret); the
/// struct's `Drop` still erases it (the erasure honesty section in
/// `lib.rs`: software erasure inherits the hardware premise).
pub struct FieldMulTable {
    t: [FieldElem; 128],
}

impl FieldMulTable {
    /// Build the table for key `k`: `T[0] = k`, `T[j] = (T[j-1] << 1)`
    /// reduced (the per-step reduction is the same mask-selected `0x87`
    /// XOR the reference multiply uses per iteration).
    pub fn build(k: FieldElem) -> Self {
        let mut t = [FieldElem::ZERO; 128];
        t[0] = k;
        let mut cur = k.0;
        for j in 1..128 {
            let top = cur >> 127;
            cur <<= 1;
            cur ^= top.wrapping_neg() & FieldElem::REDUCE_LOW;
            t[j] = FieldElem(cur);
        }
        FieldMulTable { t }
    }

    /// `x · k` via the table: flat 128-iteration mask-select pass.
    pub fn mul_table(&self, x: FieldElem) -> FieldElem {
        let mut acc: u128 = 0;
        let b = x.0;
        let mut j = 0;
        while j < 128 {
            acc ^= self.t[j].0 & ((b >> j) & 1).wrapping_neg();
            j += 1;
        }
        FieldElem(acc)
    }
}

impl Drop for FieldMulTable {
    fn drop(&mut self) {
        // Element-wise software erasure: write zeros through each element
        // (the compiler cannot dead-store-eliminate a store through a
        // mutable reference that is read afterwards; the CT audit's CT-1
        // barrier applies to the one erasure primitive, `erase_bytes`).
        for e in self.t.iter_mut() {
            e.0 = 0;
            core::hint::black_box(&e.0);
        }
    }
}

impl core::ops::Add for FieldElem {
    type Output = FieldElem;
    fn add(self, other: FieldElem) -> FieldElem {
        self.xor(other)
    }
}

impl core::ops::Mul for FieldElem {
    type Output = FieldElem;
    fn mul(self, other: FieldElem) -> FieldElem {
        FieldElem::mul(self, other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny deterministic xorshift for *test* inputs only. Test vectors and
    /// property-test inputs never need entropy quality; production key
    /// material comes exclusively from a [`t3s-establish`] `KeySource`.
    struct Xs(u64);
    impl Xs {
        fn next(&mut self) -> u128 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            // Two draws widen 64 bits to 128.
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
        // x = 0b10 (bit 1). x^128 must reduce to x^7 + x^2 + x + 1 = 0x87.
        let x = FieldElem(2);
        let mut acc = FieldElem::ONE;
        for _ in 0..128 {
            acc = acc.mul(x);
        }
        assert_eq!(acc, FieldElem(FieldElem::REDUCE_LOW));
        // And directly: x^127 · x = x^128.
        assert_eq!(
            FieldElem(1u128 << 127).mul(x),
            FieldElem(FieldElem::REDUCE_LOW)
        );
    }

    #[test]
    fn field_axioms_over_random_elements() {
        let mut rng = Xs(0x5eed_1234_abcd_0001);
        for _ in 0..200 {
            let a = FieldElem(rng.next());
            let b = FieldElem(rng.next());
            let c = FieldElem(rng.next());
            // commutativity + identity + annihilation
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(FieldElem::ONE), a);
            assert_eq!(a.mul(FieldElem::ZERO), FieldElem::ZERO);
            // associativity and distributivity (the field property the SU2
            // proof leans on)
            assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
            assert_eq!(a.mul(b.xor(c)), a.mul(b).xor(a.mul(c)));
            // add = sub
            assert_eq!(a.xor(b).xor(b), a);
        }
    }

    #[test]
    fn byte_roundtrip() {
        let mut rng = Xs(99);
        for _ in 0..50 {
            let e = FieldElem(rng.next());
            assert_eq!(FieldElem::from_be_bytes(&e.to_be_bytes()), e);
        }
    }

    /// The reference multiply: the plain branched shift-and-XOR form. The
    /// production `mul` is the mask-selected constant-time rewrite; this
    /// pins them to identical outputs (the rewrite may not change results).
    fn mul_reference(self_: u128, other: u128) -> u128 {
        let mut acc: u128 = 0;
        let mut a = self_;
        let b = other;
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                acc ^= a;
            }
            let top = a >> 127;
            a <<= 1;
            if top == 1 {
                a ^= FieldElem::REDUCE_LOW;
            }
        }
        acc
    }

    #[test]
    fn mul_matches_branched_reference_over_random_operands() {
        let mut rng = Xs(0xfeed_beef_1234_0007);
        // Corner operands first.
        let corners = [0u128, 1, 2, FieldElem::REDUCE_LOW, 1u128 << 127, u128::MAX];
        for &a in &corners {
            for &b in &corners {
                assert_eq!(FieldElem(a).mul(FieldElem(b)).0, mul_reference(a, b));
            }
        }
        for _ in 0..2000 {
            let (a, b) = (rng.next(), rng.next());
            assert_eq!(FieldElem(a).mul(FieldElem(b)).0, mul_reference(a, b));
        }
    }

    /// Differential: the per-key table multiply must equal the reference
    /// multiply bit for bit (edge and random vectors).
    #[test]
    fn mul_table_matches_reference() {
        let edges: [u128; 12] = [
            0,
            1,
            2,
            FieldElem::REDUCE_LOW,
            1 << 7,
            1 << 63,
            1 << 64,
            (1 << 64) | 1,
            1 << 126,
            1 << 127,
            u128::MAX,
            u128::MAX - 1,
        ];
        for &k in &edges {
            let table = FieldMulTable::build(FieldElem(k));
            for &x in &edges {
                assert_eq!(
                    table.mul_table(FieldElem(x)),
                    FieldElem(x).mul(FieldElem(k)),
                    "table != ref for {x:#x} * {k:#x}"
                );
            }
        }
        let mut xs = Xs(0x1122_3344_5566_7788);
        for _ in 0..2000 {
            let k = xs.next();
            let x = xs.next();
            let table = FieldMulTable::build(FieldElem(k));
            assert_eq!(
                table.mul_table(FieldElem(x)),
                FieldElem(x).mul(FieldElem(k))
            );
        }
    }
}
