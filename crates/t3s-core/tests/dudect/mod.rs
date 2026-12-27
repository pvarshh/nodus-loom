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
//! (fresh seed each). Keep new flat assertions on `dudect_median`, and keep
//! class pairs value-structure-matched (see the ct_eq test in
//! `access_flatness.rs` for the exact construction).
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

/// Deterministic xorshift64* — class inputs only; the TIMING signal is real.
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
/// class 1 (random) — untimed. `run(input)` performs `batch` repetitions of
/// the operation under test — timed. Samples of the two classes are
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

/// `rounds` INDEPENDENT dudect comparisons (fresh rng seed per round); the
/// return is the median |t|. See the calibration note in the module header:
/// the dudect discipline for a null assertion is many SMALL rounds with
/// fresh randomization, combined by the median.
pub fn dudect_median<P, S, R>(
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
    let mut ts: Vec<f64> = Vec::with_capacity(rounds);
    for r in 0..rounds {
        ts.push(dudect_round(
            n,
            keep_pct,
            batch,
            0xd00d_cafe_0001 ^ (r as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
            &mut *setup,
            &mut *run,
        ));
    }
    for t in ts.iter_mut() {
        *t = t.abs();
    }
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    ts[rounds / 2]
}

/// The flat-assertion threshold. Deliberately generous relative to dudect's
/// 4.5-evidence convention so CI scheduling noise cannot flake the suite;
/// the power check keeps the teeth honest.
pub const T_FLAT: f64 = 10.0;
