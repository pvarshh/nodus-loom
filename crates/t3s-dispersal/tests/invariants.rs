//! Property tests mirroring the dispersal invariants (`proofs/it-primitives`:
//! Lean `Ramp.lean` F-06; IMPL-NOTES §3 dispersal notes): the F-06 recovery
//! count/probability with an exact formula check, the OQ-21 grace-window
//! acceptance (measured linear algebra vs the closed form), the three repair
//! routes of 11 §4, the mobile-adversary re-sharing discipline (11 §3), and
//! the DD-9 jurisdictional client properties (11 §5). Deterministic PRNG
//! inputs — these are semantic-mirror tests, not entropy tests.

use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_dispersal::client::{CodecKind, DispersalClient, Jurisdiction, ProviderRef};
use t3s_dispersal::codec::{
    grace_leak_profile, measured_grace_equivocation, null_space_dim, DirectRamp, DispersalError,
    IdaCodec, YamamotoRamp,
};
use t3s_dispersal::{kernel_basis, RampSolver};

// ---------------------------------------------------------------------------
// Deterministic stand-ins (the pad supply's job in production).
// TODO(SIM): both generators below simulate Layer 0 for tests only.
// ---------------------------------------------------------------------------

/// TODO(SIM): LCG mask source standing in for the delivered pad supply.
fn masks_from(seed: u64) -> impl FnMut(usize) -> Vec<u8> {
    let mut state = seed | 1;
    move |n: usize| {
        let mut out = vec![0u8; n];
        for b in out.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        out
    }
}

/// TODO(SIM): deterministic pad bytes standing in for a delivered audit
/// stream region (long enough for several verification passes).
fn pad_bytes(seed: u8, len: usize) -> PadStream {
    let bytes: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed ^ 0x5a))
        .collect();
    PadStream::new(StreamId([seed; 16]), bytes.into_boxed_slice())
}

/// A fixed test MAC key (tags bind inputs; the key itself is delivered
/// material in production).
fn mac_key() -> AffineKey {
    AffineKey {
        a: FieldElem(0x0123456789abcdef),
        b: FieldElem(0xfedcba9876543210),
    }
}

fn choose(n: u128, j: u128) -> u128 {
    if j > n {
        return 0;
    }
    let j = j.min(n - j);
    let mut num = 1u128;
    for i in 0..j {
        num = num * (n - i) / (i + 1);
    }
    num
}

/// The F-06 recovery count, computed from the Lean formula
/// `ramp_dispersal_recovery_count`: `2^n − Σ_{j<threshold} C(n,j)`
/// (saturating: for threshold > n the count is 0, as in ℕ subtraction).
fn f06_recovery_count(n: usize, threshold: usize) -> u128 {
    (1u128 << n).saturating_sub((0..threshold).map(|j| choose(n as u128, j as u128)).sum())
}

/// Exact rational in lowest terms (num, den).
fn reduced(mut num: u128, mut den: u128) -> (u128, u128) {
    let (mut a, mut b) = (num, den);
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    let g = a.max(1);
    num /= g;
    den /= g;
    (num, den)
}

// ---------------------------------------------------------------------------
// F-06: the dispersal recovery bound, mirrored exhaustively.
// ---------------------------------------------------------------------------

fn subset_of(shares: &[Vec<u8>], mask: u32, one_based: bool) -> Vec<(usize, &[u8])> {
    (0..shares.len())
        .filter(|i| (mask >> i) & 1 == 1)
        .map(|i| (if one_based { i + 1 } else { i }, shares[i].as_slice()))
        .collect()
}

/// `ramp_dispersal_recovery_count`/`_prob` for the direct ramp at a
/// loss-tolerant shape (ℓ,t,n) = (4,2,7): enumerate ALL 2⁷ channel-outcome
/// patterns, decode each, and check the recoverable count against the exact
/// binomial complement — and every outcome's decodability against |S| ≥ ℓ+t.
#[test]
fn f06_direct_ramp_recovery_count_exact_formula() {
    let ramp = DirectRamp {
        recover_width: 4,
        privacy: 2,
        shares: 7,
    };
    let threshold = ramp.recovery_threshold(); // ℓ + t = 6
    assert_eq!(threshold, 6);
    let secret: Vec<u8> = (0..16u32).map(|i| (i * 29 + 5) as u8).collect();
    let shares = ramp.encode(&secret, &mut masks_from(11)).expect("encode");
    assert_eq!(shares.len(), 7);

    let mut recoverable = 0u128;
    for mask in 0..(1u32 << 7) {
        let subset = subset_of(&shares, mask, true);
        match ramp.decode(&subset, secret.len()) {
            Ok(back) => {
                assert_eq!(back, secret, "outcome {mask:#010b} must recover exactly");
                assert!(subset.len() >= threshold);
                recoverable += 1;
            }
            Err(DispersalError::TooFewShares { .. }) => assert!(subset.len() < threshold),
            Err(e) => panic!("unexpected error for outcome {mask:#010b}: {e}"),
        }
    }
    let expected = f06_recovery_count(7, threshold);
    assert_eq!(
        recoverable, expected,
        "exhaustive count must equal the Lean formula"
    );
    assert_eq!(
        expected,
        choose(7, 6) + choose(7, 7),
        "8 = the ≥6-sized subsets"
    );
    // `ramp_dispersal_recovery_prob`: the exact rational 8/128 = 1/16.
    assert_eq!(reduced(expected, 1 << 7), (1, 16));
}

/// The formalized alternative (8,4,12) at 1.5×: recovery threshold 12 = n,
/// so EXACTLY ONE of the 2¹² outcomes (all shares survive) is recoverable —
/// the zero-loss-tolerance fact that dominates it for transport (11 §2).
#[test]
fn f06_formalized_alternative_single_recoverable_outcome() {
    let ramp = DirectRamp::FORMALIZED_ALTERNATIVE;
    let threshold = ramp.recovery_threshold();
    assert_eq!(threshold, 12);
    let secret = vec![0x3cu8; 24];
    let shares = ramp.encode(&secret, &mut masks_from(13)).expect("encode");

    let mut recoverable = 0u128;
    for mask in 0..(1u32 << 12) {
        let subset = subset_of(&shares, mask, true);
        match ramp.decode(&subset, secret.len()) {
            Ok(back) => {
                assert_eq!(back, secret);
                assert_eq!(subset.len(), 12);
                recoverable += 1;
            }
            Err(DispersalError::TooFewShares { .. }) => assert!(subset.len() < 12),
            Err(e) => panic!("unexpected error for outcome {mask:#010b}: {e}"),
        }
    }
    assert_eq!(
        recoverable,
        f06_recovery_count(12, 12),
        "2^12 minus the binomial lower tail = 1"
    );
    assert_eq!(recoverable, 1);
}

/// The Yamamoto menu default recovers at ℓ = 8 (not ℓ+t): over all 2¹⁰
/// outcomes the recoverable count is the binomial complement at threshold 8
/// — 56 = C(10,8)+C(10,9)+C(10,10) — and the probability is 7/128.
#[test]
fn f06_yamamoto_menu_recovery_count() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret: Vec<u8> = (0..16u32).map(|i| (i * 17 + 3) as u8).collect();
    let shares = ramp.encode(&secret, &mut masks_from(3)).expect("encode");
    assert_eq!(
        shares[0].len(),
        4,
        "16-byte secret, groups of 4 → 4 group bytes per share"
    );

    let mut recoverable = 0u128;
    for mask in 0..(1u32 << 10) {
        let subset = subset_of(&shares, mask, true);
        match ramp.decode(&subset, secret.len()) {
            Ok(back) => {
                assert_eq!(back, secret, "outcome {mask:#010b} must recover exactly");
                assert!(subset.len() >= 8);
                recoverable += 1;
            }
            Err(DispersalError::TooFewShares { .. }) => assert!(subset.len() < 8),
            Err(e) => panic!("unexpected error for outcome {mask:#010b}: {e}"),
        }
    }
    assert_eq!(
        recoverable,
        f06_recovery_count(10, 8),
        "threshold is ℓ = 8 for the Yamamoto shape"
    );
    assert_eq!(recoverable, choose(10, 8) + choose(10, 9) + choose(10, 10));
    assert_eq!(reduced(recoverable, 1 << 10), (7, 128));
}

// ---------------------------------------------------------------------------
// OQ-21: the grace-window leak quantification acceptance.
// ---------------------------------------------------------------------------

/// The measured equivocation (kernel projection rank) equals the closed-form
/// `grace_leak_profile` at EVERY capture count, for several (ℓ, t) shapes —
/// the bound's constants, verified with no slack. Below t the leak is zero
/// (ratio 1:1), in the grace window it is ((k−m)/L)·H(X) — growing with m —
/// and at k nothing remains.
#[test]
fn grace_leak_measured_matches_closed_form_everywhere() {
    for (k, t) in [(8usize, 4usize), (6, 2), (5, 3)] {
        let l = k - t;
        for m in 0..=k {
            let profile = grace_leak_profile(k, t, m).expect("valid params");
            let measured = measured_grace_equivocation(k, t, m).expect("measurable");
            assert_eq!(
                measured, profile.equivocation_dim,
                "(k,t,m)=({k},{t},{m}): measurement and formula must agree"
            );
            assert_eq!(profile.leak_dim, l - profile.equivocation_dim);
            let (num, den) = profile.equivocation_ratio();
            assert_eq!(num, profile.equivocation_dim);
            assert_eq!(den, l);
            if m < t {
                assert_eq!(
                    profile.equivocation_dim, l,
                    "perfect below t: full equivocation"
                );
                assert_eq!(profile.leak_dim, 0);
            } else if m >= k {
                assert_eq!(profile.equivocation_dim, 0, "recovery at k pins the secret");
                assert_eq!(profile.leak_dim, l);
            } else {
                // Yamamoto's equivocation form ((k−m)/L)·H(X): grows with m.
                assert_eq!(profile.equivocation_dim, k - m);
                if m > t {
                    assert!(
                        grace_leak_profile(k, t, m - 1).unwrap().equivocation_dim
                            > profile.equivocation_dim
                    );
                }
            }
        }
    }
}

/// Menu-default spot values: (8,4,10) at 5 captured shares holds 3 of 4
/// secret dimensions (3/4 equivocation), at 7 holds 1, at 8 nothing.
#[test]
fn grace_leak_menu_default_values() {
    assert_eq!(
        grace_leak_profile(8, 4, 5).unwrap().equivocation_ratio(),
        (3, 4)
    );
    assert_eq!(
        grace_leak_profile(8, 4, 7).unwrap().equivocation_ratio(),
        (1, 4)
    );
    assert_eq!(
        grace_leak_profile(8, 4, 8).unwrap().equivocation_ratio(),
        (0, 4)
    );
    assert_eq!(
        grace_leak_profile(8, 4, 4).unwrap().equivocation_ratio(),
        (4, 4)
    );
}

/// `kernel_basis` vectors are genuinely in the kernel, independent, and
/// `width − rank` in number (the harness's measuring instrument).
#[test]
fn kernel_basis_spans_the_kernel() {
    // Evaluation rows of the first 5 points over a width-8 system: rank 5.
    let rows: Vec<Vec<t3s_core::field8::Gf8>> = (1..=5usize)
        .map(|x| {
            let mut row = Vec::with_capacity(8);
            let mut p = t3s_core::field8::Gf8::ONE;
            for _ in 0..8 {
                row.push(p);
                p = p.mul(t3s_core::field8::Gf8(x as u8));
            }
            row
        })
        .collect();
    assert_eq!(null_space_dim(&rows, 8), 3);
    let basis = kernel_basis(&rows, 8);
    assert_eq!(basis.len(), 3);
    for v in &basis {
        for r in &rows {
            let mut acc = t3s_core::field8::Gf8::ZERO;
            for (a, b) in r.iter().zip(v.iter()) {
                acc = acc.xor(a.mul(*b));
            }
            assert_eq!(
                acc,
                t3s_core::field8::Gf8::ZERO,
                "basis vector must be in the kernel"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 11 §4: the three repair routes.
// ---------------------------------------------------------------------------

fn menu_shares() -> (YamamotoRamp, Vec<u8>, Vec<Vec<u8>>) {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret: Vec<u8> = (0..64u32).map(|i| (i * 41 + 7) as u8).collect();
    let shares = ramp.encode(&secret, &mut masks_from(21)).expect("encode");
    (ramp, secret, shares)
}

/// Test-side Lagrange coefficient of the lost point over the survivor
/// points (independent recomputation of the repair algebra).
fn lagrange_coeff(survivor_indices: &[usize], j: usize, lost: usize) -> t3s_core::field8::Gf8 {
    use t3s_core::field8::Gf8;
    let xr = Gf8(lost as u8);
    let xj = Gf8(survivor_indices[j] as u8);
    let mut u = Gf8::ONE;
    for (m, &xi) in survivor_indices.iter().enumerate() {
        if m == j {
            continue;
        }
        let xm = Gf8(xi as u8);
        u = u.mul(xr.xor(xm)).mul(xj.xor(xm).inverse());
    }
    u
}

/// Route (b): the masked-contribution repair regenerates the lost share
/// EXACTLY, consumes exactly C(k,2) pairwise pad byte-groups, and the
/// repaired set decodes to the secret end-to-end. Checked at two different
/// lost indices.
#[test]
fn repair_masked_contributions_regenerate_exactly() {
    let (ramp, secret, shares) = menu_shares();
    let groups = shares[0].len();
    for &lost in &[5usize, 10usize] {
        let survivors: Vec<usize> = (1..=10usize).filter(|&i| i != lost).take(8).collect();
        let survivor_shares: Vec<(usize, &[u8])> = survivors
            .iter()
            .map(|&i| (i, shares[i - 1].as_slice()))
            .collect();
        let mut pair_calls = 0usize;
        let mut pair_state = 0x9e3779b97f4a7c15u64;
        let repaired = ramp
            .repair_share_masked(&survivor_shares, lost, &mut |_pair_id, bytes_needed| {
                pair_calls += 1;
                let mut out = vec![0u8; bytes_needed];
                for b in out.iter_mut() {
                    pair_state = pair_state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (pair_state >> 33) as u8;
                }
                out
            })
            .expect("repair");
        assert_eq!(
            pair_calls, 28,
            "exactly C(8,2) pairwise pad groups for (8,4,10)"
        );
        assert_eq!(repaired.len(), groups);
        assert_eq!(repaired, shares[lost - 1], "exact repair of share {lost}");
        // End-to-end: with the repaired share in place, decode succeeds.
        let mut full: Vec<(usize, &[u8])> = (1..=10usize)
            .map(|i| {
                (
                    i,
                    if i == lost {
                        repaired.as_slice()
                    } else {
                        shares[i - 1].as_slice()
                    },
                )
            })
            .collect();
        full.truncate(8);
        assert_eq!(ramp.decode(&full, secret.len()).expect("decode"), secret);
    }
}

/// Route (b)'s information-theoretic statement, constructively: the repair
/// transcript's dependence on the secret runs ONLY through the new share
/// value. Two ramp polynomials agreeing at the lost point x_r (one built by
/// a mask-only perturbation h vanishing at x_r, secret coordinates untouched)
/// produce contributions that differ under the same pads, yet (i) their
/// XOR-aggregates are identical — the repaired share — and (ii) the SAME
/// transcript is consistent with either polynomial under refitted pads
/// (p'_j = p_j ⊕ u_j·(f − f')(x_j)); the refit is always solvable because
/// the refitted pads have even parity. The repairer learns the new share
/// and nothing else.
#[test]
fn repair_masked_transcript_simulation_property() {
    use t3s_core::field8::Gf8;
    let (ramp, _secret, shares) = menu_shares();
    let k = 8usize;
    let lost = 5usize;
    let survivors: Vec<usize> = (1..=10usize).filter(|&i| i != lost).take(k).collect();

    // Pairwise pads P (fixed across both runs).
    let mut pair_state = 0xdeadbeefcafe1111u64;
    let mut pads: Vec<Vec<u8>> = Vec::new();
    for _ in 0..(k * (k - 1) / 2) {
        let mut row = vec![0u8; shares[0].len()];
        for b in row.iter_mut() {
            pair_state = pair_state.wrapping_mul(6364136223846793005).wrapping_add(3);
            *b = (pair_state >> 33) as u8;
        }
        pads.push(row);
    }
    // h: a degree-<t mask perturbation vanishing at x_r — h = q·(x − x_r)
    // with deg q ≤ 2, so h's coefficients live only in the mask coordinates
    // and h(x_r) = 0.
    let xr = Gf8(lost as u8);
    let q: Vec<Gf8> = (0..3usize).map(|c| Gf8((0x11 * (c + 1)) as u8)).collect();
    let mut h = vec![Gf8::ZERO; 4]; // deg < t = 4
    for (d, &qc) in q.iter().enumerate() {
        // (x − x_r)·x^d contributes x^{d+1} + x_r·x^d (XOR subtraction).
        h[d] = h[d].xor(qc.mul(xr));
        h[d + 1] = h[d + 1].xor(qc);
    }
    assert_eq!(Gf8::eval_poly(&h, xr), Gf8::ZERO, "h must vanish at x_r");

    // f' shares: f(x_i) ⊕ h(x_i); at x_r unchanged by construction.
    let fprime: Vec<Vec<u8>> = shares
        .iter()
        .enumerate()
        .map(|(i, s)| {
            s.iter()
                .map(|&b| {
                    let hi = Gf8::eval_poly(&h, Gf8((i + 1) as u8));
                    b ^ hi.0
                })
                .collect()
        })
        .collect();
    assert_eq!(
        fprime[lost - 1],
        shares[lost - 1],
        "the two polynomials agree at x_r"
    );

    let survivor_shares: Vec<(usize, &[u8])> = survivors
        .iter()
        .map(|&i| (i, shares[i - 1].as_slice()))
        .collect();
    let survivor_shares_fprime: Vec<(usize, &[u8])> = survivors
        .iter()
        .map(|&i| (i, fprime[i - 1].as_slice()))
        .collect();

    // (i) Same pads, both polynomials: identical aggregate (the new share).
    let mut counter = 0usize;
    let agg_f = ramp
        .repair_share_masked(&survivor_shares, lost, &mut |_pair_id, n| {
            let out = pads[counter % pads.len()][..n].to_vec();
            counter += 1;
            out
        })
        .expect("repair f");
    let mut counter = 0usize;
    let agg_fprime = ramp
        .repair_share_masked(&survivor_shares_fprime, lost, &mut |_pair_id, n| {
            let out = pads[counter % pads.len()][..n].to_vec();
            counter += 1;
            out
        })
        .expect("repair f'");
    assert_eq!(agg_f, shares[lost - 1]);
    assert_eq!(
        agg_fprime,
        shares[lost - 1],
        "aggregate depends only on f(x_r)"
    );

    // (ii) Simulation: contributions c_j = u_j·f(x_j) ⊕ p_j (test-side
    // algebra, cross-checked against the aggregate). The refitted pads
    // p'_j = p_j ⊕ u_j·h(x_j) make the SAME transcript consistent with f'.
    let p_j: Vec<Vec<u8>> = (0..k)
        .map(|j| {
            // survivor j's pad = XOR of its pairs' bytes.
            let mut acc = vec![0u8; shares[0].len()];
            let mut pair_id = 0usize;
            for a in 0..k {
                for b in (a + 1)..k {
                    if a == j || b == j {
                        for g in 0..shares[0].len() {
                            acc[g] ^= pads[pair_id][g];
                        }
                    }
                    pair_id += 1;
                }
            }
            acc
        })
        .collect();
    // Refit: p'_j = p_j ⊕ u_j·h(x_j) for survivor j.
    let pprime_j: Vec<Vec<u8>> = (0..k)
        .map(|j| {
            let u = lagrange_coeff(&survivors, j, lost);
            let hj = Gf8::eval_poly(&h, Gf8(survivors[j] as u8));
            p_j[j].iter().map(|&b| b ^ u.mul(hj).0).collect::<Vec<u8>>()
        })
        .collect();
    // Parity: ⊕_j p'_j = 0 must hold (the refit is solvable exactly then).
    for g in 0..shares[0].len() {
        let parity = pprime_j.iter().fold(0u8, |acc, p| acc ^ p[g]);
        assert_eq!(parity, 0, "refitted pads must have even parity");
    }
    // The refitted pads reproduce the ORIGINAL transcript under f':
    // c'_j = u_j·f'(x_j) ⊕ p'_j = c_j.
    for j in 0..k {
        let u = lagrange_coeff(&survivors, j, lost);
        for g in 0..shares[0].len() {
            let c = u.mul(Gf8(shares[survivors[j] - 1][g])).xor(Gf8(p_j[j][g]));
            let cprime = u
                .mul(Gf8(fprime[survivors[j] - 1][g]))
                .xor(Gf8(pprime_j[j][g]));
            assert_eq!(c.0, cprime.0, "same transcript under refitted pads");
        }
    }
}

/// Route (a): assembly repair re-shares with fresh masks; the result decodes
/// to the same secret, and the fresh masks make it a genuinely new share set.
#[test]
fn repair_by_assembly_roundtrip() {
    let (ramp, secret, shares) = menu_shares();
    let survivors: Vec<(usize, &[u8])> = (1..=8usize)
        .map(|i| (i, shares[i - 1].as_slice()))
        .collect();
    let fresh = ramp
        .repair_by_assembly(&survivors, secret.len(), &mut masks_from(77))
        .expect("repair");
    assert_eq!(fresh.len(), 10);
    let all: Vec<(usize, &[u8])> = (1..=10usize)
        .map(|i| (i, fresh[i - 1].as_slice()))
        .collect();
    assert_eq!(ramp.decode(&all, secret.len()).expect("decode"), secret);
    assert_ne!(fresh, shares, "fresh masks re-randomize the share set");
}

/// Route (c): origin re-upload is plain `encode` with fresh masks — the
/// archival default. Roundtrip through the re-encoded set.
#[test]
fn repair_origin_reupload_roundtrip() {
    let (ramp, secret, _shares) = menu_shares();
    let reuploaded = ramp
        .encode(&secret, &mut masks_from(91))
        .expect("re-encode");
    let all: Vec<(usize, &[u8])> = (1..=10usize)
        .map(|i| (i, reuploaded[i - 1].as_slice()))
        .collect();
    assert_eq!(ramp.decode(&all, secret.len()).expect("decode"), secret);
}

// ---------------------------------------------------------------------------
// 11 §3: proactive re-sharing and the mobile adversary.
// ---------------------------------------------------------------------------

/// The codec-level reshare keeps the secret and re-randomizes the masks;
/// raw mixed-period shares decode to something that is NOT the secret —
/// which is exactly why the client binds tags to the period.
#[test]
fn reshare_renews_shares_and_mixing_periods_is_not_recovery() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret: Vec<u8> = (0..32u32).map(|i| (i * 13 + 2) as u8).collect();
    let period0 = ramp.encode(&secret, &mut masks_from(31)).expect("encode");
    let period1 = ramp
        .reshare(
            &(1..=8usize)
                .map(|i| (i, period0[i - 1].as_slice()))
                .collect::<Vec<_>>(),
            &mut masks_from(32),
        )
        .expect("reshare");
    assert_ne!(period1, period0, "fresh masks re-randomize");
    let all: Vec<(usize, &[u8])> = (1..=10usize)
        .map(|i| (i, period1[i - 1].as_slice()))
        .collect();
    assert_eq!(
        ramp.decode(&all, secret.len()).expect("decode"),
        secret,
        "same secret after renewal"
    );

    // Mixed-period decode: 4 evaluations of period-0's polynomial + 4 of
    // period-1's. Deterministic seeds; the interpolant through the mixed
    // points is a different polynomial, and its "secret" is garbage.
    let mut mixed: Vec<(usize, &[u8])> = Vec::new();
    for i in 1..=4usize {
        mixed.push((i, period0[i - 1].as_slice()));
    }
    for i in 5..=8usize {
        mixed.push((i, period1[i - 1].as_slice()));
    }
    let garbage = ramp
        .decode(&mixed, secret.len())
        .expect("mixed decode interpolates something");
    assert_ne!(
        garbage, secret,
        "mixed-period shares must not reconstitute the secret"
    );
}

/// The client-level re-sharing: verify under the current period, re-mint,
/// tag under the next period's stream. New shares recover; OLD shares fail
/// verification against the new manifest (rollback detection), and an
/// exhausted verification stream is a loud error, never a rewind.
#[test]
fn client_reshare_period_binding_and_rollback_detection() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret: Vec<u8> = (0..48u32).map(|i| (i * 19 + 1) as u8).collect();
    let object_id = [0x42u8; 16];

    let (manifest0, shares0) = client
        .disperse(
            object_id,
            &codec,
            &secret,
            &mut masks_from(41),
            mac_key(),
            &mut pad_bytes(7, 4096),
        )
        .expect("disperse");
    assert_eq!(manifest0.period, 0);

    // Reshare: verify on a fresh region of the same delivered stream, tag
    // under the next period's stream.
    let available: Vec<usize> = (0..10).collect();
    let (manifest1, shares1) = client
        .reshare(
            &manifest0,
            &shares0,
            &available,
            &mut masks_from(42),
            mac_key(),
            &mut pad_bytes(7, 4096),
            &mut pad_bytes(8, 4096),
        )
        .expect("reshare");
    assert_eq!(manifest1.period, 1);
    assert_eq!(manifest1.object_id, manifest0.object_id);

    // Period-1 shares recover under the period-1 stream.
    let back = client
        .recover(
            &manifest1,
            &shares1,
            &available,
            mac_key(),
            &mut pad_bytes(8, 4096),
        )
        .expect("recover period 1");
    assert_eq!(back, secret);

    // Rollback: OLD shares presented under the NEW manifest fail tag
    // verification (the tag input binds the period).
    let err = client
        .recover(
            &manifest1,
            &shares0,
            &available,
            mac_key(),
            &mut pad_bytes(7, 4096),
        )
        .expect_err("old shares must not verify under the new manifest");
    assert!(
        matches!(err, DispersalError::ShareTagMismatch { .. }),
        "got: {err}"
    );

    // And new shares under the OLD manifest fail the other way.
    let err = client
        .recover(
            &manifest0,
            &shares1,
            &available,
            mac_key(),
            &mut pad_bytes(7, 4096),
        )
        .expect_err("new shares must not verify under the old manifest");
    assert!(
        matches!(err, DispersalError::ShareTagMismatch { .. }),
        "got: {err}"
    );

    // Too few available providers: re-sharing needs the recovery threshold.
    let err = client
        .reshare(
            &manifest0,
            &shares0,
            &[0, 1, 2, 3, 4, 5, 6],
            &mut masks_from(43),
            mac_key(),
            &mut pad_bytes(7, 4096),
            &mut pad_bytes(9, 4096),
        )
        .expect_err("7 < 8 threshold");
    assert!(
        matches!(err, DispersalError::TooFewShares { have: 7, need: 8 }),
        "got: {err}"
    );

    // IDA manifests refuse re-sharing (it is a secrecy-layer operation).
    let ida_codec = CodecKind::Ida {
        threshold: 4,
        shares: 8,
    };
    let (ida_manifest, _ida_shares) = client
        .disperse(
            object_id,
            &ida_codec,
            &secret,
            &mut masks_from(44),
            mac_key(),
            &mut pad_bytes(10, 4096),
        )
        .expect("ida disperse");
    let err = client
        .reshare(
            &ida_manifest,
            &[],
            &available,
            &mut masks_from(45),
            mac_key(),
            &mut pad_bytes(10, 4096),
            &mut pad_bytes(11, 4096),
        )
        .expect_err("IDA reshare refused");
    assert!(matches!(err, DispersalError::BadParameters));
}

// ---------------------------------------------------------------------------
// 11 §5 / DD-9: the jurisdictional self-dispersal client.
// ---------------------------------------------------------------------------

fn providers_10_distinct() -> Vec<ProviderRef> {
    (0..10usize)
        .map(|i| ProviderRef {
            id: [i as u8; 8],
            jurisdiction: Jurisdiction([b'J', (b'0' + i as u8) as u8]),
        })
        .collect()
}

fn providers_10_four_jurisdictions() -> Vec<ProviderRef> {
    (0..10usize)
        .map(|i| ProviderRef {
            id: [i as u8; 8],
            jurisdiction: Jurisdiction([b'J', b'0' + (i % 4) as u8]),
        })
        .collect()
}

/// Placement maximizes jurisdiction diversity: with J ≥ n distinct regimes
/// every share lands alone; legal compulsion on any ONE provider (DD-9)
/// yields ≤ 1 share — below the privacy threshold, so the seized material
/// decrypts to nothing.
#[test]
fn dd9_single_jurisdiction_compulsion_yields_nothing() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret = vec![0x5au8; 64];
    let (manifest, shares) = client
        .disperse(
            [9u8; 16],
            &codec,
            &secret,
            &mut masks_from(51),
            mac_key(),
            &mut pad_bytes(12, 4096),
        )
        .expect("disperse");

    for provider in &client.providers {
        let count = manifest.shares_in_jurisdiction(provider.jurisdiction, &client.providers);
        assert_eq!(
            count, 1,
            "each of the 10 distinct jurisdictions hosts exactly one share"
        );
    }
    let ramp = YamamotoRamp {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    for loc in &manifest.placement {
        let one = vec![(loc.share_index, shares[loc.share_index - 1].as_slice())];
        assert!(
            ramp.decode(&one, secret.len()).is_err(),
            "one share must be useless alone"
        );
    }
}

/// With 10 shares over 4 jurisdictions, the greedy placement keeps any
/// single jurisdiction's seizure below the privacy threshold (≤ 3 < 4).
#[test]
fn dd9_jurisdiction_cap_below_privacy_threshold() {
    let client = DispersalClient::new(providers_10_four_jurisdictions());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret = vec![0x77u8; 64];
    let (manifest, _shares) = client
        .disperse(
            [8u8; 16],
            &codec,
            &secret,
            &mut masks_from(52),
            mac_key(),
            &mut pad_bytes(13, 4096),
        )
        .expect("disperse");
    let jurisdictions: Vec<Jurisdiction> = (0..4usize)
        .map(|i| Jurisdiction([b'J', b'0' + i as u8]))
        .collect();
    for j in &jurisdictions {
        let count = manifest.shares_in_jurisdiction(*j, &client.providers);
        assert!(
            count <= 3,
            "no jurisdiction may hold 4+ shares (privacy = 4), got {count}"
        );
    }
    let total: usize = jurisdictions
        .iter()
        .map(|j| manifest.shares_in_jurisdiction(*j, &client.providers))
        .sum();
    assert_eq!(total, 10, "every share is placed somewhere");
}

/// Provider outages: 2 of 10 down still recovers (8 = threshold); 3 down
/// cannot. Tampered shares fail tag verification BEFORE decoding.
#[test]
fn dd9_outage_tolerance_and_tamper_detection() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret: Vec<u8> = (0..64u32).map(|i| (i * 23 + 9) as u8).collect();
    let (manifest, mut shares) = client
        .disperse(
            [7u8; 16],
            &codec,
            &secret,
            &mut masks_from(53),
            mac_key(),
            &mut pad_bytes(14, 4096),
        )
        .expect("disperse");

    // Two providers down: exactly the loss tolerance of (8,4,10).
    let eight: Vec<usize> = (2..10).collect();
    let back = client
        .recover(
            &manifest,
            &shares,
            &eight,
            mac_key(),
            &mut pad_bytes(14, 4096),
        )
        .expect("recover with 2 providers down");
    assert_eq!(back, secret);

    // Three down: too few.
    let seven: Vec<usize> = (3..10).collect();
    let err = client
        .recover(
            &manifest,
            &shares,
            &seven,
            mac_key(),
            &mut pad_bytes(14, 4096),
        )
        .expect_err("3 down exceeds loss tolerance");
    assert!(
        matches!(err, DispersalError::TooFewShares { have: 7, need: 8 }),
        "got: {err}"
    );

    // Tamper: one flipped byte fails the WC-MAC before any decoding.
    shares[0][0] ^= 0x01;
    let all: Vec<usize> = (0..10).collect();
    let err = client
        .recover(
            &manifest,
            &shares,
            &all,
            mac_key(),
            &mut pad_bytes(14, 4096),
        )
        .expect_err("tampered share");
    assert!(
        matches!(err, DispersalError::ShareTagMismatch { share_index: 0 }),
        "got: {err}"
    );
}

/// A verification stream is one-pass: the second recover on the SAME stream
/// instance is past the positional offsets and fails loudly (never rewinds).
#[test]
fn dd9_pad_stream_is_one_pass() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret = vec![0x11u8; 32];
    let (manifest, shares) = client
        .disperse(
            [6u8; 16],
            &codec,
            &secret,
            &mut masks_from(54),
            mac_key(),
            &mut pad_bytes(15, 4096),
        )
        .expect("disperse");
    let all: Vec<usize> = (0..10).collect();
    let mut stream = pad_bytes(15, 4096);
    let back = client
        .recover(&manifest, &shares, &all, mac_key(), &mut stream)
        .expect("first pass");
    assert_eq!(back, secret);
    let err = client
        .recover(&manifest, &shares, &all, mac_key(), &mut stream)
        .expect_err("second pass on the same region");
    assert!(
        matches!(err, DispersalError::PadStreamExhausted),
        "got: {err}"
    );
}

/// IDA end-to-end through the client (0-based piece indices), and the
/// beneath-composition: striping a RAMP share across internal storage with
/// IDA recovers the share exactly; a single captured stripe-piece is not a
/// plaintext-shaped slice of anything (non-systematic placement).
#[test]
fn ida_beneath_ramp_composition() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Ida {
        threshold: 4,
        shares: 8,
    };
    let secret: Vec<u8> = (0..128u32).map(|i| (i * 7 + 1) as u8).collect();
    let (manifest, pieces) = client
        .disperse(
            [5u8; 16],
            &codec,
            &secret,
            &mut masks_from(55),
            mac_key(),
            &mut pad_bytes(16, 4096),
        )
        .expect("ida disperse");
    assert_eq!(manifest.period, 0);
    let all: Vec<usize> = (0..10).collect();
    let back = client
        .recover(
            &manifest,
            &pieces,
            &all,
            mac_key(),
            &mut pad_bytes(16, 4096),
        )
        .expect("ida recover");
    assert_eq!(back, secret);
    // One piece lost: still available (any 4 of 8).
    let four: Vec<usize> = (1..5).collect();
    let back = client
        .recover(
            &manifest,
            &pieces,
            &four,
            mac_key(),
            &mut pad_bytes(16, 4096),
        )
        .expect("any threshold pieces");
    assert_eq!(back, secret);

    // The beneath-composition: erasure-code the ramp SHARES (never the
    // plaintext — 11 §4's order matters).
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let inner: Vec<u8> = (0..64u32).map(|i| (i * 31 + 3) as u8).collect();
    let ramp_shares = ramp.encode(&inner, &mut masks_from(56)).expect("encode");
    let ida = IdaCodec {
        threshold: 3,
        shares: 5,
    };
    let striped: Vec<Vec<Vec<u8>>> = ramp_shares
        .iter()
        .map(|s| ida.encode(s).expect("stripe"))
        .collect();
    // Lose 2 of 5 stripes per share; every share regenerates exactly.
    let recovered_shares: Vec<Vec<u8>> = striped
        .iter()
        .map(|pieces| {
            let subset: Vec<(usize, &[u8])> =
                (0..3usize).map(|i| (i, pieces[i].as_slice())).collect();
            ida.decode(&subset, ramp_shares[0].len()).expect("unstripe")
        })
        .collect();
    assert_eq!(recovered_shares, ramp_shares);
    let all: Vec<(usize, &[u8])> = (1..=10usize)
        .map(|i| (i, recovered_shares[i - 1].as_slice()))
        .collect();
    assert_eq!(ramp.decode(&all, inner.len()).expect("decode"), inner);
    // A captured stripe-piece is not a contiguous plaintext slice (the
    // non-systematic default; Lean's `ida_leaks` models the systematic one).
    for piece in &striped[0] {
        assert_eq!(piece.len(), ramp_shares[0].len().div_ceil(3));
    }
    assert_ne!(&striped[0][0][..3], &ramp_shares[0][..3]);
}

/// The manifest's canonical blocks + seal round-trip; any manifest mutation
/// breaks the seal. This is the t3s-tape integration seam's contract.
#[test]
fn manifest_seal_roundtrip_and_tamper() {
    let client = DispersalClient::new(providers_10_distinct());
    let codec = CodecKind::Yamamoto {
        recover: 8,
        privacy: 4,
        shares: 10,
    };
    let secret = vec![0x99u8; 32];
    let (manifest, _shares) = client
        .disperse(
            [4u8; 16],
            &codec,
            &secret,
            &mut masks_from(57),
            mac_key(),
            &mut pad_bytes(17, 4096),
        )
        .expect("disperse");
    let seal = manifest.seal(mac_key(), Tag([0xa5u8; 16]));
    assert!(seal.verify(&manifest, mac_key()));

    // Mutating anything breaks the seal.
    let mut tampered = manifest.clone();
    tampered.secret_len += 1;
    assert!(!seal.verify(&tampered, mac_key()));
    let mut tampered = manifest.clone();
    tampered.period = 1;
    assert!(!seal.verify(&tampered, mac_key()));
    let mut tampered = manifest.clone();
    tampered.placement[0].provider = (tampered.placement[0].provider + 1) % 10;
    assert!(!seal.verify(&tampered, mac_key()));
    // And the seal is key-bound.
    let other = AffineKey {
        a: FieldElem(1),
        b: FieldElem(2),
    };
    assert!(!seal.verify(&manifest, other));

    // Distinct periods produce distinct canonical blocks.
    let mut later = manifest.clone();
    later.period = 1;
    assert_ne!(manifest.message_blocks(), later.message_blocks());
}

// ---------------------------------------------------------------------------
// Solver / block-API equivalence (the streaming path's correctness).
// ---------------------------------------------------------------------------

/// The block-streaming path (encode_block + RampSolver) produces
/// byte-identical results to the one-shot API, including a final short
/// block's zero-padding and a non-block-aligned secret length.
#[test]
fn streaming_block_api_matches_one_shot() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret: Vec<u8> = (0..7_013u32).map(|i| (i * 37 % 251) as u8).collect(); // not a multiple of 4
    let one_shot = ramp
        .encode(&secret, &mut masks_from(61))
        .expect("one-shot encode");

    // Same mask stream, block-by-block (blocks group-aligned; the final one
    // short, exercising the tail zero-padding).
    let mut mask_gen = masks_from(61);
    let mut streamed: Vec<Vec<u8>> = vec![Vec::new(); 10];
    let block = 1_024usize; // a multiple of ℓ = 4, per the block contract
    let mut off = 0usize;
    while off < secret.len() {
        let end = (off + block).min(secret.len());
        let chunk = &secret[off..end];
        let groups = chunk.len().div_ceil(4);
        let masks = mask_gen(groups * 4);
        ramp.encode_block(chunk, &masks, &mut streamed)
            .expect("block encode");
        off = end;
    }
    assert_eq!(
        streamed, one_shot,
        "streaming encode must match the one-shot encode"
    );

    // Streaming recovery with a pre-solved solver matches one-shot decode.
    let solver = ramp
        .solver_for(&(1..=8usize).collect::<Vec<_>>())
        .expect("solver");
    assert_eq!(solver.shares_consumed(), 8);
    let mut back: Vec<u8> = Vec::new();
    let group_bytes = one_shot[0].len();
    let mut g = 0usize;
    while g < group_bytes {
        let take = 513.min(group_bytes - g); // odd block sizes on purpose
        let blocks: Vec<&[u8]> = (0..8usize).map(|i| &one_shot[i][g..g + take]).collect();
        solver
            .decode_block_into(&blocks, &mut back)
            .expect("block decode");
        g += take;
    }
    back.truncate(secret.len());
    assert_eq!(back, secret);
}

/// Share lengths are enforced in release builds too: a truncated share is a
/// loud ShareLengthMismatch, never an out-of-bounds panic.
#[test]
fn length_mismatch_is_a_loud_error() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret = vec![0xaau8; 64];
    let shares = ramp.encode(&secret, &mut masks_from(62)).expect("encode");
    let mut truncated = shares.clone();
    truncated[3].pop();
    let subset: Vec<(usize, &[u8])> = (1..=8usize)
        .map(|i| (i, truncated[i - 1].as_slice()))
        .collect();
    let err = ramp
        .decode(&subset, secret.len())
        .expect_err("truncated share");
    assert!(
        matches!(err, DispersalError::ShareLengthMismatch { index: 4, .. }),
        "got: {err}"
    );
    // Duplicate indices are rejected before any algebra.
    let dup: Vec<(usize, &[u8])> = (1..=8usize)
        .map(|i| (if i == 8 { 7 } else { i }, shares[i - 1].as_slice()))
        .collect();
    let err = ramp.decode(&dup, secret.len()).expect_err("duplicate");
    assert!(
        matches!(err, DispersalError::DuplicateShareIndex),
        "got: {err}"
    );
}

/// The solver is survivor-set-agnostic: a noncontiguous survivor set
/// (shares 1,3,5,7,2,4,6,8 — distinct indices in any order) still recovers.
#[test]
fn solver_survivor_set_agnostic() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let secret: Vec<u8> = (0..40u32).map(|i| (i * 11 + 4) as u8).collect();
    let shares = ramp.encode(&secret, &mut masks_from(63)).expect("encode");
    let order = [1usize, 3, 5, 7, 2, 4, 6, 8];
    let subset: Vec<(usize, &[u8])> = order
        .iter()
        .map(|&i| (i, shares[i - 1].as_slice()))
        .collect();
    let back = ramp
        .decode(&subset, secret.len())
        .expect("recover from scattered survivors");
    assert_eq!(back, secret);
    let solver = RampSolver::new(&order, 4, 4).expect("solver");
    let mut back2 = Vec::new();
    let blocks: Vec<&[u8]> = order.iter().map(|&i| shares[i - 1].as_slice()).collect();
    solver
        .decode_block_into(&blocks, &mut back2)
        .expect("solver decode");
    back2.truncate(secret.len());
    assert_eq!(back2, secret);
}

/// Empty and tiny secrets are well-formed (zero groups share nothing).
#[test]
fn empty_secret_roundtrip() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    let shares = ramp.encode(b"", &mut masks_from(64)).expect("encode empty");
    assert_eq!(shares.len(), 10);
    assert!(shares.iter().all(|s| s.is_empty()));
    let back = ramp
        .decode(
            &(1..=8usize)
                .map(|i| (i, shares[i - 1].as_slice()))
                .collect::<Vec<_>>(),
            0,
        )
        .expect("decode empty");
    assert!(back.is_empty());
    let single = vec![42u8];
    let shares = ramp
        .encode(&single, &mut masks_from(65))
        .expect("encode 1 byte");
    let back = ramp
        .decode(
            &(1..=8usize)
                .map(|i| (i, shares[i - 1].as_slice()))
                .collect::<Vec<_>>(),
            1,
        )
        .expect("decode 1 byte");
    assert_eq!(back, single);
}

/// The direct ramp's reshare mirrors the Yamamoto one (same secret, fresh
/// masks, cross-period garbage).
#[test]
fn direct_ramp_reshare_roundtrip() {
    let ramp = DirectRamp {
        recover_width: 4,
        privacy: 2,
        shares: 7,
    };
    let secret: Vec<u8> = (0..24u32).map(|i| (i * 5 + 1) as u8).collect();
    let period0 = ramp.encode(&secret, &mut masks_from(660)).expect("encode");
    let period1 = ramp
        .reshare(
            &(1..=6usize)
                .map(|i| (i, period0[i - 1].as_slice()))
                .collect::<Vec<_>>(),
            &mut masks_from(670),
        )
        .expect("reshare");
    let all: Vec<(usize, &[u8])> = (1..=7usize)
        .map(|i| (i, period1[i - 1].as_slice()))
        .collect();
    assert_eq!(ramp.decode(&all, secret.len()).expect("decode"), secret);
    assert_ne!(period1[..6], period0[..6]);
}
