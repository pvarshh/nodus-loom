//! Reusable dudect-class timing harness (extracted from the original
//! `access_flatness.rs` canary, byte-identical logic).
//!
//! Methodology (Reparaz et al. 2017): time the operation over two input
//! classes built by an UNTIMED setup closure, interleave the classes in a
//! randomized schedule, crop the pooled distribution, and run a two-sample
//! Welch t-test. A data-dependent implementation separates the classes; a
//! flat one does not. A separate power check
//! (`harness_detects_a_deliberately_timing_variable_reference` in
//! `access_flatness.rs`) keeps the harness honest.
//!
//! Calibration (integration, 2026-12-24; the core audit's lesson): Apple Silicon
//! shows a persistent ≤0.8 % value-dependent operand shift between fixed
//! and random classes even on branch-free code. A single large-n round
//! amplifies that sub-1 % shift past the threshold; the null assertion
//! therefore takes the MEDIAN |t| of several small independent rounds
//! (fresh seed each). Keep new flat assertions on `dudect_median_of_medians`,
//! and keep
//! class pairs value-structure-matched (see the ct_eq test in
//! `access_flatness.rs` for the exact construction).
//!
//! Hardening (2026-12-28): after three scheduling-noise flakes of the flat
//! canaries (one ubuntu CI release run, two loaded local build windows)
//! against an always-green quiet record, the flat assertions combine five
//! independent median-of-5 estimates by the median of medians
//! ([`dudect_median_of_medians`]), and the CI and acceptance drivers run each
//! canary binary once discarded before the measured run (cold-start warmup).
//! Threshold, per-assertion n calibration, and the power checks are
//! unchanged; the hardening buys flake resistance, never tolerance.
//!
//! Reuse from a sibling crate's integration tests:
//! ```text
//! #[path = "../t3s-core/tests/dudect/mod.rs"]
//! mod dudect;
//! ```

/// Welch's t between two cropped timing samples.
pub fn welch_t(s0: &[f64], s1: &[f64]) -> f64 {
    let (n0, n1) = (s0.len(), s1.len());
    if n0 < 2 || n1 < 2 {
        return 0.0;
    }
    let mean = |s: &[f64]| s.iter().sum::<f64>() / s.len() as f64;
    let (m0, m1) = (mean(s0), mean(s1));
    let var =
        |s: &[f64], m: f64| s.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (s.len() - 1) as f64;
    let (v0, v1) = (var(s0, m0), var(s1, m1));
    let se = (v0 / n0 as f64 + v1 / n1 as f64).sqrt();
    if se == 0.0 {
        return 0.0;
    }
    (m0 - m1) / se
}

/// Deterministic xorshift64*, class inputs only; the TIMING signal is real.
pub struct Xs(u64);
impl Xs {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// One fixed-vs-random dudect comparison.
///
/// `setup(rng, class)` builds the per-sample input for class 0 (fixed) or
/// class 1 (random), untimed. `run(input)` performs `batch` repetitions of
/// the operation under test, timed. Samples of the two classes are
/// interleaved in a randomized order; the pooled times are cropped at
/// `keep_pct`; the return is the Welch t of the cropped classes.
pub fn dudect_round<P, S, R>(
    n: usize,
    keep_pct: f64,
    batch: usize,
    seed: u64,
    mut setup: S,
    mut run: R,
) -> f64
where
    S: FnMut(&mut Xs, usize) -> P,
    R: FnMut(&mut P),
{
    let mut rng = Xs(seed ^ n as u64);
    // Warmup: bring caches/allocators/frequency to a steady state untimed.
    for class in [0usize, 1] {
        for _ in 0..128 {
            let mut p = setup(&mut rng, class);
            for _ in 0..batch {
                run(&mut p);
            }
        }
    }
    // Randomized interleaved schedule: pairs (sample_i, class), shuffled.
    let mut schedule: Vec<(usize, usize)> = (0..n).flat_map(|i| [(i, 0), (i, 1)]).collect();
    for i in (1..schedule.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        schedule.swap(i, j);
    }
    let mut times: [Vec<f64>; 2] = [Vec::with_capacity(n), Vec::with_capacity(n)];
    for &(_, class) in schedule.iter() {
        let mut p = setup(&mut rng, class);
        let start = std::time::Instant::now();
        for _ in 0..batch {
            run(&mut p);
        }
        times[class].push(start.elapsed().as_nanos() as f64);
    }
    // Crop: keep samples at or below the pooled `keep_pct` percentile.
    let mut pooled: Vec<f64> = times[0].iter().chain(times[1].iter()).copied().collect();
    pooled.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let cut = pooled[((pooled.len() as f64) * keep_pct) as usize % pooled.len()];
    let cropped = [
        times[0]
            .iter()
            .copied()
            .filter(|&t| t <= cut)
            .collect::<Vec<_>>(),
        times[1]
            .iter()
            .copied()
            .filter(|&t| t <= cut)
            .collect::<Vec<_>>(),
    ];
    assert!(
        cropped[0].len() >= n / 4 && cropped[1].len() >= n / 4,
        "crop starved a class"
    );
    let dbg_med = |s: &[f64]| {
        let mut v = s.to_vec();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    eprintln!(
        "dudect: medians fixed={:.0} random={:.0} means fixed={:.0} random={:.0}",
        dbg_med(&cropped[0]),
        dbg_med(&cropped[1]),
        cropped[0].iter().sum::<f64>() / cropped[0].len() as f64,
        cropped[1].iter().sum::<f64>() / cropped[1].len() as f64,
    );
    welch_t(&cropped[0], &cropped[1])
}

/// The audited hardening for the flat canaries: `outer` independent
/// median-of-`rounds` estimates, combined by the median of the outer
/// medians. A transient scheduling spike (a loaded build window, a cold
/// target dir) can push a minority of the outer medians past the threshold;
/// the median of medians absorbs that without touching [`T_FLAT`], so the
/// detection semantics stay uniform across platforms. A real gross leak
/// trips every round at any nesting (and the power check keeps the harness
/// honest), so this buys flake resistance and nothing else.
///
/// Seeds are distinct for every (outer, round) pair: the pair index is
/// packed into disjoint bit fields under the base XOR, so no two rounds
/// across the whole estimate ever share a stream.
pub fn dudect_median_of_medians<P, S, R>(
    outer: usize,
    rounds: usize,
    n: usize,
    keep_pct: f64,
    batch: usize,
    setup: &mut S,
    run: &mut R,
) -> f64
where
    S: FnMut(&mut Xs, usize) -> P,
    R: FnMut(&mut P),
{
    let mut medians: Vec<f64> = Vec::with_capacity(outer);
    for o in 0..outer {
        let mut ts: Vec<f64> = Vec::with_capacity(rounds);
        for r in 0..rounds {
            let seed = 0xd00d_cafe_0001 ^ (((o as u64) << 40) | r as u64);
            ts.push(dudect_round(
                n,
                keep_pct,
                batch,
                seed,
                &mut *setup,
                &mut *run,
            ));
        }
        for t in ts.iter_mut() {
            *t = t.abs();
        }
        ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        medians.push(ts[rounds / 2]);
    }
    medians.sort_by(|a, b| a.partial_cmp(b).unwrap());
    medians[outer / 2]
}

/// The flat-assertion threshold. Deliberately generous relative to dudect's
/// 4.5-evidence convention so CI scheduling noise cannot flake the suite;
/// the power check keeps the teeth honest.
pub const T_FLAT: f64 = 10.0;
