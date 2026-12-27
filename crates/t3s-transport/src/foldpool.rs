//! Cross-core fold fan for large records.
//!
//! The chunked-fold algebra in `t3s-core` (four contiguous sub-folds
//! recombined with `k^(n-e_c)` weights) is exactly what a multi-core fan
//! needs: each worker folds one contiguous range of the shared block
//! vector, the caller folds the last chunk itself, and [`fold_combine`]
//! recombines in order. Bit-identity with the sequential fold is pinned by
//! the core's `fold_combine_equals_sequential_over_random_splits`.
//!
//! The pool is a small set of persistent workers (default 2, overridable
//! with `T3S_FOLD_WORKERS` for measurement) fed through one channel; the
//! fan below dispatches `workers - 1` jobs and computes one chunk inline.
//! No secret-dependent scheduling exists anywhere here: chunk boundaries
//! derive from the public message length, jobs carry plain field elements,
//! and the one-time pad is consumed on the CALLER's thread exactly as the
//! serial path does (same 16-byte take, same erasure, same burn-on-fail).
//!
//! Worker threads are process-lifetime by design (a benchmark/demo crate
//! with long-lived sessions); a dropped `FoldPool` leaves its workers
//! parked on the queue, which the process exit reaps.

use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use t3s_core::field::FieldElem;
use t3s_core::mac::{fold_combine, fold_range};

/// Blocks at or above this count fan across the pool; below it the serial
/// fold wins (the fan's dispatch/collect overhead exceeds the fold win).
pub const FOLD_FAN_MIN_BLOCKS: usize = 1024;

struct Job {
    idx: usize,
    key: FieldElem,
    blocks: Arc<[FieldElem]>,
    start: usize,
    end: usize,
    resp: Sender<(usize, FieldElem)>,
}

/// A persistent fold-worker pool.
pub struct FoldPool {
    tx: Sender<Job>,
    workers: usize,
}

impl FoldPool {
    /// Spawn `workers` fold workers.
    pub fn new(workers: usize) -> FoldPool {
        let workers = workers.max(1);
        let (tx, rx) = channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..workers {
            let rx = rx.clone();
            let spawned = std::thread::Builder::new()
                .name("t3s-fold".into())
                .spawn(move || loop {
                    let job = { rx.lock().expect("fold queue poisoned").recv() };
                    match job {
                        Ok(job) => {
                            let partial = fold_range(job.key, &job.blocks, job.start, job.end);
                            let _ = job.resp.send((job.idx, partial));
                        }
                        Err(_) => return,
                    }
                });
            spawned.expect("fold worker spawn");
        }
        FoldPool { tx, workers }
    }

    /// Number of workers in the pool (the fan uses this many chunks).
    pub fn workers(&self) -> usize {
        self.workers
    }

    /// Fan the fold of `blocks` across the pool and combine. Bit-identical
    /// to the sequential fold.
    pub fn fold(&self, key: FieldElem, blocks: Arc<[FieldElem]>) -> FieldElem {
        let n = blocks.len();
        if n == 0 {
            return FieldElem::ZERO;
        }
        if n < FOLD_FAN_MIN_BLOCKS || self.workers < 2 {
            return fold_range(key, &blocks, 0, n);
        }
        let w = self.workers.min(n / 256).max(2);
        let (resp, resp_rx) = channel();
        let q = n / w;
        let r = n % w;
        let mut starts = vec![0usize; w + 1];
        for c in 0..w {
            starts[c + 1] = starts[c] + q + if c < r { 1 } else { 0 };
        }
        // Dispatch every chunk except the last; the caller folds that one.
        for c in 0..w - 1 {
            let _ = self.tx.send(Job {
                idx: c,
                key,
                blocks: blocks.clone(),
                start: starts[c],
                end: starts[c + 1],
                resp: resp.clone(),
            });
        }
        let mine = fold_range(key, &blocks, starts[w - 1], starts[w]);
        let mut partials = vec![(FieldElem::ZERO, 0usize); w];
        for _ in 0..w - 1 {
            let (idx, p) = resp_rx.recv().expect("fold workers alive");
            partials[idx] = (p, starts[idx + 1]);
        }
        partials[w - 1] = (mine, starts[w]);
        fold_combine(key, &partials, n)
    }
}

/// The process-wide pool. Worker count: `T3S_FOLD_WORKERS` override, else
/// 1 (the serial fold). Measured on the shared mini under memory pressure,
/// the fan LOSES to the serial fold (worker wakeups contend with swap
/// faults on the same pages); the fan is an opt-in for quiet machines.
pub fn fold_pool() -> &'static FoldPool {
    static POOL: OnceLock<FoldPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let w = std::env::var("T3S_FOLD_WORKERS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1);
        FoldPool::new(w)
    })
}
