//! The cross-core fold fan must be bit-identical to the sequential fold.
//!
//! The fan dispatches contiguous chunk folds to worker threads and
//! recombines with the core's `fold_combine`; the core's equivalence test
//! pins the algebra, this one pins the POOL's wiring (dispatch, collect,
//! caller's own chunk, chunk-count clamps) against the materialized
//! encoding for shapes across the fan threshold.

use std::sync::Arc;

use t3s_core::field::FieldElem;
use t3s_core::mac::{PolyMac, Tag};
use t3s_transport::FoldPool;

/// Deterministic xorshift, test inputs only.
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
fn pool_fold_matches_sequential_at_and_across_the_threshold() {
    let mut rng = Xs(0x5eed_fa01_2026_0006);
    // Below the fan threshold (serial path), just above it, and a 64KiB-class
    // shape; also a shape that forces the chunk-count clamp (n/256 < workers).
    let shapes = [64usize, 1023, 1024, 1025, 4100, 8192];
    for &n in &shapes {
        let key = FieldElem(rng.next());
        let blocks: Vec<FieldElem> = (0..n).map(|_| FieldElem(rng.next())).collect();
        let mac = PolyMac { k: key };
        let expect = mac.sign(&blocks, Tag([0u8; 16]));
        for workers in [1usize, 2, 3, 4] {
            let pool = FoldPool::new(workers);
            let got = pool.fold(key, Arc::from(blocks.clone().into_boxed_slice()));
            assert_eq!(
                got.to_be_bytes(),
                expect.0,
                "pool fold diverged: n={n} workers={workers}"
            );
        }
    }
}
