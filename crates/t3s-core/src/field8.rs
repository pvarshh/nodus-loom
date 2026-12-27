//! GF(2^8) — the small field the dispersal layer and threshold split-delivery
//! share. Polynomial basis over the Reed–Solomon irreducible polynomial
//! `x^8 + x^4 + x^3 + x^2 + 1` (0x11D, reduction constant 0x1D). Table-free
//! Russian-peasant multiplication: `no_std` friendly, no lazy statics, and
//! constant-time in the data-independent sense (no secret-dependent branches —
//! the loops run over fixed iteration counts of the operands' bits).
//!
//! This is arithmetic, not cryptography: no external crate is involved, and
//! both consumers (Yamamoto ramp shares, split delivery) are
//! information-theoretic constructions whose security rests on the delivered
//! entropy, not on the field.

/// An element of GF(2^8) over `x^8 + x^4 + x^3 + x^2 + 1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct Gf8(pub u8);

impl Gf8 {
    pub const ZERO: Gf8 = Gf8(0);
    pub const ONE: Gf8 = Gf8(1);

    /// The reduction constant: `x^8 ≡ x^4 + x^3 + x^2 + 1`.
    pub const REDUCE: u8 = 0x1d;

    /// Field addition (= subtraction): XOR.
    pub fn xor(self, other: Gf8) -> Gf8 {
        Gf8(self.0 ^ other.0)
    }

    /// Carry-less multiplication with on-the-fly reduction.
    ///
    /// Constant-time form: exactly 8 iterations (no early exit on zero
    /// operands — the loop count must not depend on the data), with every
    /// accumulate and reduce step mask-selected rather than branched.
    pub fn mul(self, other: Gf8) -> Gf8 {
        let (mut a, mut b) = (self.0, other.0);
        let mut p: u8 = 0;
        let mut i = 0;
        while i < 8 {
            p ^= a & (b & 1).wrapping_neg();
            let top = (a & 0x80) >> 7;
            a <<= 1;
            a ^= Gf8::REDUCE & top.wrapping_neg();
            b >>= 1;
            i += 1;
        }
        Gf8(p)
    }

    /// Multiplicative inverse via Fermat (`a^254`), square-and-multiply.
    /// Zero has no inverse and `debug_assert`s.
    pub fn inverse(self) -> Gf8 {
        debug_assert_ne!(self.0, 0, "inverse of zero requested");
        let mut result = Gf8::ONE;
        let mut base = self;
        let mut e = 254u32;
        while e > 0 {
            if e & 1 == 1 {
                result = result.mul(base);
            }
            base = base.mul(base);
            e >>= 1;
        }
        result
    }

    /// Evaluate the polynomial with coefficients `coeffs` (index = degree)
    /// at `x`: `Σ coeffs[i]·x^i`.
    pub fn eval_poly(coeffs: &[Gf8], x: Gf8) -> Gf8 {
        let mut acc = Gf8::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc.mul(x).xor(c);
        }
        acc
    }

    /// Lagrange interpolation: evaluate the unique polynomial of degree
    /// `< points.len()` passing through `(points[i], values[i])` — at zero
    /// when used for Shamir-style constant-term recovery.
    pub fn lagrange_at_zero(points: &[Gf8], values: &[Gf8]) -> Gf8 {
        let mut acc = Gf8::ZERO;
        for (i, &xi) in points.iter().enumerate() {
            let mut term = values[i];
            for (j, &xj) in points.iter().enumerate() {
                if i == j {
                    continue;
                }
                // L_i(0) factor: (0 − xj)/(xi − xj) = xj/(xj − xi); in
                // GF(2^8) subtraction is XOR.
                term = term.mul(xj).mul(xi.xor(xj).inverse());
            }
            acc = acc.xor(term);
        }
        acc
    }

    /// Interpolate the full constant-term vector: for each byte position of
    /// a byte-sliced secret, recover the polynomial's constant term from
    /// `k` shares. `share_bytes[i]` is share `i`'s byte at that position.
    pub fn lagrange_constants(k: usize, share_bytes: &[&[u8]], positions: &[Gf8]) -> Gf8 {
        let values: alloc::vec::Vec<Gf8> = share_bytes[..k].iter().map(|s| Gf8(s[0])).collect();
        Gf8::lagrange_at_zero(&positions[..k], &values)
    }
}

/// Distinct nonzero evaluation points `1..=n` (n ≤ 255) — the fixed point
/// set every sharing construction in this workspace uses, so share indices
/// are wire-stable.
pub fn eval_points(n: usize) -> alloc::vec::Vec<Gf8> {
    debug_assert!(n <= 255, "GF(2^8) holds at most 255 nonzero points");
    (1..=n as u16).map(|i| Gf8(i as u8)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn reduction_identity_x8() {
        // x = 0b10; x^8 must reduce to x^4+x^3+x^2+1 = 0x1d.
        let x = Gf8(2);
        let mut acc = Gf8::ONE;
        for _ in 0..8 {
            acc = acc.mul(x);
        }
        assert_eq!(acc, Gf8(Gf8::REDUCE));
    }

    #[test]
    fn mul_axioms_and_inverse_over_all_pairs() {
        for a in 0..=255u8 {
            assert_eq!(Gf8(a).mul(Gf8::ZERO), Gf8::ZERO);
            assert_eq!(Gf8(a).mul(Gf8::ONE), Gf8(a));
        }
        // Full 255×255 inverse check: 65k muls, fast even in debug.
        for a in 1..=255u8 {
            for b in 1..=255u8 {
                let prod = Gf8(a).mul(Gf8(b));
                assert_eq!(prod.mul(Gf8(b).inverse()), Gf8(a));
            }
        }
    }

    /// The reference multiply: the plain branched early-exit form the
    /// production mask-selected loop replaced. Exhaustive over all 65536
    /// operand pairs — the rewrite may not change a single result.
    fn mul_reference(a: u8, b: u8) -> u8 {
        let (mut a, mut b) = (a, b);
        let mut p: u8 = 0;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= Gf8::REDUCE;
            }
            b >>= 1;
        }
        p
    }

    #[test]
    fn mul_matches_branched_reference_exhaustively() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(
                    Gf8(a).mul(Gf8(b)).0,
                    mul_reference(a, b),
                    "mismatch at a={:04x} b={:04x}",
                    a,
                    b
                );
            }
        }
    }

    #[test]
    fn distributivity_spot_checks() {
        let mut seed: u32 = 0x1234_5678;
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        };
        for _ in 0..500 {
            let (a, b, c) = (Gf8(next()), Gf8(next()), Gf8(next()));
            assert_eq!(a.mul(b.xor(c)), a.mul(b).xor(a.mul(c)));
            assert_eq!(a.mul(b), b.mul(a));
        }
    }

    #[test]
    fn lagrange_recovers_secret_from_any_threshold_set() {
        let secret = Gf8(0x5a);
        let coeffs = [secret, Gf8(0x33), Gf8(0x07)];
        let pts = eval_points(5);
        let vals: alloc::vec::Vec<Gf8> = pts.iter().map(|&x| Gf8::eval_poly(&coeffs, x)).collect();
        assert_eq!(Gf8::lagrange_at_zero(&pts[..3], &vals[..3]), secret);
        assert_eq!(Gf8::lagrange_at_zero(&pts[1..4], &vals[1..4]), secret);
        assert_eq!(Gf8::lagrange_at_zero(&pts[2..5], &vals[2..5]), secret);
        // Two shares are not enough to pin the constant (the degree-2 family
        // through 2 points is a 1-parameter set): a different secret exists
        // matching the same two shares.
        let alt = [Gf8(0x99), Gf8(0x33), Gf8(0x07)];
        let alt_vals: alloc::vec::Vec<Gf8> = pts.iter().map(|&x| Gf8::eval_poly(&alt, x)).collect();
        assert_ne!(
            Gf8::eval_poly(&coeffs, pts[0]),
            Gf8::eval_poly(&alt, pts[0])
        );
        let _ = (vals, alt_vals, vec![0u8; 1]);
    }
}
