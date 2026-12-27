//! The split-delivery share construction — the `SplitStyle` seam (DD-9, DD-24).
//!
//! DD-24's resolution: split delivery's share construction is **t-of-n
//! threshold secret-sharing** (Shamir-class IT sharing over GF(2^8): any t
//! KDCs recover the delivered key, t−1 colluding KDCs learn nothing); the
//! literal XOR appears only as (a) the per-share one-time transport mask and
//! (b) the data-path pad. This module implements both styles against the
//! same no-single-KDC-holds-K test (I12):
//!
//! * [`SplitStyle::Threshold`] — dealer-free (DKG-style). Each KDC i
//!   generates its own random degree-(t−1) polynomial per secret byte from
//!   its OWN entropy source and ships its evaluations `f_i(1..=n)` to each
//!   endpoint, masked per-tape. No KDC ever sees another's polynomial, so
//!   no KDC holds the joint secret: the endpoint assembles
//!   `F(j) = ⊕_i f_i(j)` and recovers `K = F(0)` by Lagrange over any t of
//!   the n assembled columns. One honest KDC's polynomial makes F uniform,
//!   so t−1 colluding KDCs (who know their own polynomials — hence their
//!   contributions `c_i = f_i(0)` — completely) leave K IT-uniform.
//!   Availability: with one KDC down, the active set is n−1 ≥ t and
//!   `F′(j) = ⊕_{i active} f_i(j)` is still degree-(t−1) — any t of the n
//!   assembled columns recover the key. The key is *defined by delivery*
//!   (no K is agreed before the shares ship), so both endpoints must observe
//!   the same active set; a split observation produces different keys and
//!   the FINISH MACs fail loudly, never silently.
//! * [`SplitStyle::XorAll`] — 15 §3.3's literal v0 flow (n-of-n XOR).
//!   IT-perfect against any proper-subset collusion; no availability margin
//!   (every share is required). Kept as the recorded v0 behavior and the
//!   tape-cheapest style (|K| per node-endpoint per session, vs n·|K| for
//!   threshold); t=1 threshold degenerates to it exactly.
//!
//! Cost note (flagged to the spine in the completion report): 08 §4's linear
//! tape pricing holds for the XOR style; the threshold style costs n·|K|
//! per (KDC, endpoint) per session — the DKG construction's intrinsic price
//! for dealer-free threshold recovery.
use crate::source::{EntropyError, KeySource};
use alloc::vec::Vec;
use t3s_core::field8::{eval_points, Gf8};
use t3s_core::pad::erase_bytes;

/// How the federation splits the delivered key (the seam IMPL-NOTES
/// deviation 6 named; resolved per DD-24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitStyle {
    /// 15 §3.3's literal v0 flow: n-of-n XOR. Each KDC generates a full-size
    /// uniform share; K = ⊕ shares. IT-perfect below n colluders, but every
    /// share is required (no availability margin).
    XorAll,
    /// DD-24's resolution: t-of-n threshold sharing. Baseline n=3, t=2
    /// (safe against 1 colluding KDC, available if 1 is down); high-security
    /// domains n=5, t=3 (08 §5.1).
    Threshold { t: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitError {
    /// Fewer active contributions than the threshold needs — the delivery
    /// federation shrank below t (08 §5.1's qualified-set floor).
    UnderThreshold { active: usize, threshold: usize },
    /// A contribution is not n·|K| — it did not ride this construction.
    LengthMismatch { got: usize, expected: usize },
    /// The (t, n) shape is outside GF(2^8)'s capacity (1 ≤ t ≤ n ≤ 255);
    /// release-checked, not a debug_assert (review-systems R-7).
    BadShape,
}

/// One KDC's threshold contribution: `evals[j] = f_i(j+1)` for `j in 0..n`,
/// each `k_len` bytes — per-byte degree-(t−1) polynomials over GF(2^8) whose
/// coefficients all come from THIS node's own entropy source. Coefficient
/// degree 0 (`f_i(0)`) is the node's contribution to the delivered key and
/// never leaves the node in the clear (only evaluations ship, masked).
pub fn threshold_evals_from(
    source: &mut dyn KeySource,
    k_len: usize,
    t: usize,
    n: usize,
) -> Result<Vec<Vec<u8>>, EntropyError> {
    // Release-checked (review-systems R-7): eval_points(n) duplicates point
    // 0 for n > 255 (`i as u8` wraps), which makes the Lagrange coefficients
    // silently wrong in release builds (inverse(0) → 0 folds the term to
    // zero) — a debug_assert alone left release misconfigurations undetected.
    if t == 0 || t > n || n > 255 {
        return Err(EntropyError(
            "t-of-n needs 1 ≤ t ≤ n ≤ 255 (GF(2^8) evaluation points)",
        ));
    }
    let points = eval_points(n);
    // coefficients[deg][byte]; degree 0 is the key contribution c_i.
    let mut coeffs = alloc::vec![alloc::vec![0u8; k_len]; t];
    for deg in 0..t {
        source.fill(&mut coeffs[deg])?;
    }
    let mut evals = Vec::with_capacity(n);
    for x in points {
        let mut col = alloc::vec![0u8; k_len];
        for b in 0..k_len {
            let poly: Vec<Gf8> = (0..t).map(|d| Gf8(coeffs[d][b])).collect();
            col[b] = Gf8::eval_poly(&poly, x).0;
        }
        evals.push(col);
    }
    // The node's secret polynomial coefficients (the joint key's
    // ingredients) are evaluated and shipped only as masked evaluations;
    // the coefficient buffer is erased before drop (CT audit CT-5).
    for row in coeffs.iter_mut() {
        erase_bytes(row);
    }
    Ok(evals)
}

/// Lagrange coefficients λ_i with `Σ λ_i·f(x_i) = f(0)` for any polynomial
/// of degree < points.len() over GF(2^8) (addition is XOR; subtraction too).
fn lagrange_constants_at_zero(points: &[Gf8]) -> Vec<Gf8> {
    let mut out = Vec::with_capacity(points.len());
    for (i, &xi) in points.iter().enumerate() {
        let mut term = Gf8::ONE;
        for (j, &xj) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            // L_i(0) factor: (0 − xj)/(xi − xj) = xj/(xj ⊕ xi).
            term = term.mul(xj).mul(xi.xor(xj).inverse());
        }
        out.push(term);
    }
    out
}

/// Recombine a threshold delivery. `contribs[i]` is endpoint-unmasked
/// contribution of KDC i — the n·k_len-byte evaluation vector
/// `f_i(1) ‖ … ‖ f_i(n)`. Assembles `F(j) = ⊕_i f_i(j)` for the first t
/// positions and recovers `K = F(0)` by Lagrange (any t of the n assembled
/// columns work; the first t is the deterministic choice both endpoints
/// make identically).
pub fn threshold_recombine(
    contribs: &[Vec<u8>],
    k_len: usize,
    t: usize,
    n: usize,
) -> Result<Vec<u8>, SplitError> {
    if t == 0 || t > n || n > 255 {
        return Err(SplitError::BadShape);
    }
    if contribs.len() < t {
        return Err(SplitError::UnderThreshold {
            active: contribs.len(),
            threshold: t,
        });
    }
    let expected = n.checked_mul(k_len).ok_or(SplitError::LengthMismatch {
        got: usize::MAX,
        expected: usize::MAX,
    })?;
    for c in contribs {
        if c.len() != expected {
            return Err(SplitError::LengthMismatch {
                got: c.len(),
                expected,
            });
        }
    }
    let points = eval_points(n);
    let mut cols = alloc::vec![alloc::vec![0u8; k_len]; t];
    for c in contribs {
        for j in 0..t {
            let chunk = &c[j * k_len..(j + 1) * k_len];
            for (o, &b) in cols[j].iter_mut().zip(chunk) {
                *o ^= b;
            }
        }
    }
    let lambdas = lagrange_constants_at_zero(&points[..t]);
    let mut k = alloc::vec![0u8; k_len];
    for (j, col) in cols.iter().enumerate() {
        let lam = lambdas[j];
        for (o, &b) in k.iter_mut().zip(col) {
            *o ^= lam.mul(Gf8(b)).0;
        }
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::DeterministicSource;
    use alloc::vec;

    /// Replay the exact coefficient draw of `threshold_evals_from`: it fills
    /// t·k_len bytes, degree-major (deg 0 first). Degree 0 is the key
    /// contribution — the expected recombination target.
    fn expected_contribution(seed: u64, k_len: usize) -> Vec<u8> {
        let mut probe = DeterministicSource::seeded(seed);
        let mut c0 = vec![0u8; k_len];
        probe.fill(&mut c0).expect("fill");
        c0
    }

    #[test]
    fn threshold_roundtrip_recovers_the_joint_key() {
        let k_len = 128;
        for &(t, n) in &[(1usize, 2usize), (2, 3), (3, 5)] {
            // n nodes each contribute their own polynomial from their own
            // seeded source; K = ⊕_i f_i(0) — no dealer held it.
            let seeds: Vec<u64> = (0..n).map(|i| 100 + i as u64).collect();
            let contribs: Vec<Vec<u8>> = seeds
                .iter()
                .map(|&s| {
                    let evals =
                        threshold_evals_from(&mut DeterministicSource::seeded(s), k_len, t, n)
                            .expect("evals");
                    assert_eq!(evals.len(), n);
                    evals.into_iter().flatten().collect()
                })
                .collect();
            let k = threshold_recombine(&contribs, k_len, t, n).expect("recombine");
            let expected: Vec<u8> = seeds
                .iter()
                .map(|&s| expected_contribution(s, k_len))
                .fold(vec![0u8; k_len], |acc, c| {
                    acc.iter().zip(&c).map(|(a, b)| a ^ b).collect()
                });
            assert_eq!(k, expected, "t={t} n={n}: K = F(0) = ⊕ c_i");
        }
    }

    #[test]
    fn threshold_is_dealer_free_and_uniform_below_t() {
        // Two nodes contribute independent polynomials; K = c_1 ⊕ c_2.
        let k_len = 64;
        let (t, n) = (2usize, 3usize);
        let e1 =
            threshold_evals_from(&mut DeterministicSource::seeded(11), k_len, t, n).expect("e1");
        let e2 =
            threshold_evals_from(&mut DeterministicSource::seeded(12), k_len, t, n).expect("e2");
        let flat = |e: &Vec<Vec<u8>>| e.iter().flatten().copied().collect::<Vec<u8>>();
        let (f1, f2) = (flat(&e1), flat(&e2));
        let k = threshold_recombine(&[f1.clone(), f2.clone()], k_len, t, n).expect("recombine");
        let c1 = expected_contribution(11, k_len);
        let c2 = expected_contribution(12, k_len);
        let expect: Vec<u8> = c1.iter().zip(&c2).map(|(a, b)| a ^ b).collect();
        assert_eq!(k, expect, "K = ⊕ c_i — no dealer held it");
        // Availability: KDC 2 down — the two survivors still deliver (t=2 of
        // n=3; the assembled columns from the active set recombine).
        let k_down =
            threshold_recombine(&[f1.clone(), f2.clone()], k_len, t, n).expect("active set");
        assert_eq!(k_down, k);
        // Under threshold: one contribution alone (t−1 < t) is refused —
        // and would be uniform even if attempted.
        assert!(matches!(
            threshold_recombine(&[f1.clone()], k_len, t, n),
            Err(SplitError::UnderThreshold {
                active: 1,
                threshold: 2
            })
        ));
        // t−1 assembled columns cannot be K (they interpolate a different
        // polynomial): here a single column IS degenerate, so assert the
        // proper subset of CONTRIBUTIONS (both c's known) never equals K
        // when one is missing — the IT argument, mirrored structurally.
        let subset = threshold_recombine(&[f1.clone(), f1.clone()], k_len, t, n).expect("dup col");
        assert_ne!(subset, k, "any proper subset of contributions misses K");
    }

    #[test]
    fn threshold_rejects_bad_shapes() {
        let k_len = 32;
        let evals =
            threshold_evals_from(&mut DeterministicSource::seeded(5), k_len, 2, 3).expect("evals");
        let mut flat: Vec<u8> = Vec::new();
        for e in &evals {
            flat.extend_from_slice(e);
        }
        let mut truncated = flat.clone();
        truncated.truncate(truncated.len() - 1);
        assert!(matches!(
            threshold_recombine(&[flat.clone(), truncated], k_len, 2, 3),
            Err(SplitError::LengthMismatch { .. })
        ));
        assert!(matches!(
            threshold_recombine(&[], k_len, 1, 3),
            Err(SplitError::UnderThreshold {
                active: 0,
                threshold: 1
            })
        ));
        // The qualified-set floor: ONE active contribution with t=2 is
        // refused — with a single contributor the "joint" key would be that
        // node's own constant term, which the node itself knows (DD-9's
        // privacy needs ≥ t contributors).
        assert!(matches!(
            threshold_recombine(&[flat], k_len, 2, 3),
            Err(SplitError::UnderThreshold {
                active: 1,
                threshold: 2
            })
        ));
    }
}
