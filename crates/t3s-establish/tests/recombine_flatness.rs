//! dudect-class timing tests for the split-delivery recombination (CT
//! audit, readiness ledger #2). The brief's question, "does split-delivery
//! control flow depend on share values?", answered statistically here: the
//! timed op is the full recombine (share assembly XOR + GF(2^8) Lagrange at
//! the public evaluation points); the two classes differ ONLY in share
//! byte values, never in shape.
//!
//! The harness is t3s-core's canary harness, included by path (one source
//! of truth for the methodology; see that module's calibration note).

use std::hint::black_box;

#[path = "../../t3s-core/tests/dudect/mod.rs"]
mod dudect;

use t3s_establish::split::threshold_recombine;

use dudect::{dudect_median_of_medians, Xs, T_FLAT};

const K_LEN: usize = 128;
const T: usize = 2;
const N: usize = 3;

fn contribs_of(class: usize, rng: &mut Xs) -> Vec<Vec<u8>> {
    (0..N)
        .map(|node| {
            let mut v = vec![0u8; N * K_LEN];
            for (i, b) in v.iter_mut().enumerate() {
                *b = if class == 0 {
                    // Fixed, value-structured pattern (the "fixed" class).
                    (i as u8) ^ (node as u8).wrapping_mul(0x55).wrapping_add(0x33)
                } else {
                    rng.next_u64() as u8
                };
            }
            v
        })
        .collect()
}

#[test]
fn threshold_recombine_is_share_value_flat() {
    // Full recombine: length checks, share assembly (XOR), Lagrange
    // constants over the public points 1..=t, and the GF(2^8) fold. All
    // control flow here is a function of public counts and lengths; the
    // secret bytes ride only XOR/mul. This test holds the construction to
    // that claim statistically.
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        64,
        &mut |rng: &mut Xs, class| {
            let contribs = contribs_of(class, rng);
            contribs
        },
        &mut |p: &mut Vec<Vec<u8>>| {
            let k = threshold_recombine(p, K_LEN, T, N);
            black_box(k.is_ok());
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "threshold_recombine separates share-value classes: t={t}"
    );
}

#[test]
fn xor_recombine_is_share_value_flat() {
    // The XorAll style: pure XOR over full-size shares.
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        64,
        &mut |rng: &mut Xs, class| {
            let shares: Vec<Vec<u8>> = (0..N)
                .map(|node| {
                    (0..K_LEN)
                        .map(|i| {
                            if class == 0 {
                                (i as u8).wrapping_mul(0xa5).wrapping_add(node as u8)
                            } else {
                                rng.next_u64() as u8
                            }
                        })
                        .collect()
                })
                .collect();
            shares
        },
        &mut |p: &mut Vec<Vec<u8>>| {
            black_box(t3s_establish::kdc::recombine(p));
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "xor recombine separates share-value classes: t={t}"
    );
}
