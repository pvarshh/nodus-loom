//! GF(2^128), the field the Lean WC-MAC theorems are parametric over.
//!
//! Representation: a `u128` whose bit `i` is the coefficient of `x^i`
//! (polynomial basis). Addition and subtraction are both XOR. Multiplication
//! is carry-less multiplication reduced by the irreducible polynomial
//! `x^128 + x^7 + x^2 + x + 1`, the standard GHASH-class choice; bit order is
//! the plain polynomial basis (NOT GCM's reflected order), so the reduction
//! constant on a left-shift overflow is `0x87` = x^7 + x^2 + x + 1.
//!
//! Field choice rationale: `ItPrimitives.AffineMac` proves the affine family
//! strongly universal over any field F with forgery ≤ 1/|F|; instantiating
//! F = GF(2^128) gives the 2^-128 rung of 07 §3's ladder (GF(2^64) would give
//! 2^-64). Multiplication is table-free and branch-free per bit, a deliberate
//! constant-time-by-construction choice (DD-22's access-flat discipline); a
//! table-driven specialist optimization must preserve it and re-run the
//! property tests below.

/// An element of GF(2^128) in polynomial basis.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct FieldElem(pub u128);

impl FieldElem {
    pub const ZERO: FieldElem = FieldElem(0);
    pub const ONE: FieldElem = FieldElem(1);

    /// `x^7 + x^2 + x + 1`, the low part of the irreducible polynomial
    /// `x^128 + x^7 + x^2 + x + 1`; XOR this when a product's `x^128`
    /// coefficient shifts out during reduction.
    pub const REDUCE_LOW: u128 = 0x87;

    /// Field addition (= subtraction): XOR.
    pub fn xor(self, other: FieldElem) -> FieldElem {
        FieldElem(self.0 ^ other.0)
    }

    /// Carry-less multiplication, reduced mod `x^128 + x^7 + x^2 + x + 1`.
    ///
    /// Two implementations compute the IDENTICAL field operation; both are
    /// constant-time in DD-22's access-flat sense (no secret-dependent
    /// branches, no secret-indexed memory access, fixed instruction
    /// sequence per call):
    ///
    /// * aarch64 with the `aes` target feature (which implies PMULL, the
    ///   FEAT_AES/FEAT_PMULL crypto pair rustc models together; Apple
    ///   silicon always qualifies): three `vmull.p64` instructions form the
    ///   256-bit carry-less product over the 64-bit halves (Karatsuba), then
    ///   a shift-and-XOR reduction whose shift amounts are constants. This
    ///   is the instruction-level polynomial multiply, still table-free.
    /// * everything else: the 128-iteration mask-selected shift-and-add
    ///   loop (bit-for-bit the prior implementation, unchanged).
    ///
    /// Bit-identity is pinned by `mul_matches_branched_reference_over_random_operands`
    /// below: the rewrite may not change a single result.
    ///
    /// The `kani` proof build takes the soft product instead of the vector
    /// intrinsic: Kani 0.69 cannot translate `vmull_p64` (model-checking
    /// issue 4770), and the proof harnesses were certified against the
    /// shift-add form. The soft form is the same Karatsuba over a shift-add
    /// 64x64 primitive, pinned identical to the pmull form by
    /// `product256_forms_are_identical`, so the proofs reason about the
    /// same field operation.
    pub fn mul(self, other: FieldElem) -> FieldElem {
        #[cfg(kani)]
        {
            let (lo, hi) = crate::kernel::soft::product256_soft(self.0, other.0);
            FieldElem(lo ^ reduce_hi(hi))
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "aes",
            not(kani)
        ))]
        {
            FieldElem(mul_pmull(self.0, other.0))
        }
        #[cfg(not(any(
            kani,
            all(target_arch = "aarch64", target_feature = "aes")
        )))]
        {
            FieldElem(mul_shift_add(self.0, other.0))
        }
    }

    pub fn from_be_bytes(bytes: &[u8; 16]) -> FieldElem {
        FieldElem(u128::from_be_bytes(*bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

/// The `x^128 -> x^7 + x^2 + x + 1` fold of a 128-bit high half: the
/// reduction tail every unreduced product needs, exactly the expression
/// `mul_pmull` has always applied (factored so the fold kernel reuses the
/// identical arithmetic; `mul`'s bit-identity tests keep pinning it). The
/// `inline(always)` keeps the DEBUG profile's codegen identical to the
/// expression form it was factored from (the dudect canaries are
/// debug-profile sensitive to call-boundary codegen; the release profile
/// inlines regardless).
#[inline(always)]
pub(crate) fn reduce_hi(hi: u128) -> u128 {
    let tiny = |s: u128| (s << 7) ^ (s << 2) ^ (s << 1) ^ s;
    (hi << 1)
        ^ (hi << 2)
        ^ (hi << 7)
        ^ hi
        ^ tiny(hi >> 127)
        ^ tiny(hi >> 126)
        ^ tiny(hi >> 121)
}

/// The aarch64 PMULL path: 128×128 carry-less product via three `vmull.p64`
/// instructions (Karatsuba over the 64-bit halves), reduced mod
/// `x^128 + x^7 + x^2 + x + 1` by fixed shift-and-XOR steps.
///
/// # Safety shape (DD-22 access-flat)
///
/// No branches on data, no memory access at all (pure register ALU), and a
/// fixed instruction sequence for every operand pair, the same guarantee
/// class as the shift-add loop it replaces. The one `unsafe` the PMULL
/// instruction needs is quarantined in the workspace-internal `t3s-clmul`
/// crate (a single audited wrapper); THIS crate keeps its
/// `#![forbid(unsafe_code)]` intact. The path exists exclusively under
/// `target_feature = "aes"` (which carries PMULL on every ARMv8.0+ CPU and
/// is baseline on Apple silicon).
///
/// Algebra: with a = a1·x^64 + a0, b = b1·x^64 + b0, the 256-bit product is
/// `l + m·x^64 + h·x^128` where l = a0⊙b0, h = a1⊙b1, m = (a0⊕a1)⊙(b0⊕b1)⊕l⊕h
/// (Karatsuba). Reduction: hi·x^128 ≡ hi·(x^7+x^2+x+1); each left shift of
/// `hi` by a constant j spills its top j bits, which re-enter as
/// `0x87·spill` (spill has degree ≤ 6, so the re-entry product has degree
/// ≤ 13 and cannot spill again).
#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
fn mul_pmull(a: u128, b: u128) -> u128 {
    let clmul = t3s_clmul::pmul64;
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let l = clmul(a0, b0);
    let h = clmul(a1, b1);
    let m = clmul(a0 ^ a1, b0 ^ b1) ^ l ^ h;
    let lo = l ^ (m << 64);
    let hi = h ^ (m >> 64);
    lo ^ reduce_hi(hi)
}

/// The portable path: the original 128-iteration mask-selected shift-and-add
/// loop, verbatim, the running product stays fully reduced, no 256-bit
/// intermediate, no branch on operand bits.
#[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
fn mul_shift_add(a: u128, b: u128) -> u128 {
    let mut acc: u128 = 0;
    let mut a = a;
    let b = b;
    let mut i = 0;
    while i < 128 {
        // bit.wrapping_neg(): 0 -> 0, 1 -> all-ones (mask select).
        acc ^= a & ((b >> i) & 1).wrapping_neg();
        let top = a >> 127;
        a <<= 1;
        a ^= top.wrapping_neg() & FieldElem::REDUCE_LOW;
        i += 1;
    }
    acc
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
}
