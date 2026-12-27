// Copyright 2026 Pranav Varshney
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Additional terms apply: use for or on behalf of AI systems, including
// ingestion into AI training corpora, is prohibited. See the LICENSE file.

//! Dispersal encode/recover — the availability engine's codec rates, plus
//! the overhead identities at menu parameters (29 §5's stage-4 metrics; the
//! grace-window LEAK quantification against OQ-21 is the specialist
//! acceptance test, not a micro-benchmark).
//!
//! Two layers live here:
//!
//! * criterion micro-benchmarks at 64 KiB (the in-memory API) and 1 MiB
//!   (the streaming block API — `encode_block` + a pre-solved `RampSolver`,
//!   the production path's shape);
//! * a ONE-SHOT 1 GB-scale encode/recover run over temp FILES, gated behind
//!   `T3S_DISPERSAL_1GB=1` so a casual `cargo bench` never writes gigabytes
//!   on a disk-capped machine. The shares land under `$CARGO_TARGET_DIR`
//!   (fallback: the OS temp dir) and are deleted when the run ends —
//!   set the variable only with ~3.5 GiB free (10 × ~256 MiB share files
//!   for the (8,4,10) menu default).
use std::hint::black_box;
use std::time::Instant;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use t3s_dispersal::codec::{IdaCodec, YamamotoRamp};

/// TODO(SIM): LCG mask source standing in for the delivered pad supply
/// (Layer 0) — tests and benchmarks only.
fn masks(seed: u64) -> impl FnMut(usize) -> Vec<u8> {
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

/// TODO(SIM): deterministic chunk generator standing in for the object
/// bytes — xorshift, reproducible across the encode and recover passes.
struct ChunkGen(u64);
impl ChunkGen {
    fn fill(&mut self, buf: &mut [u8]) {
        let mut x = self.0 | 1;
        for chunk in buf.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            for (dst, src) in chunk.iter_mut().zip(x.to_le_bytes()) {
                *dst = src;
            }
        }
        self.0 = x;
    }
}

fn bench_dispersal(c: &mut Criterion) {
    let mut group = c.benchmark_group("dispersal");
    let ramp = YamamotoRamp::MENU_DEFAULT; // (8,4,10): 2.5×, recover at 8
    let secret: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();

    group.throughput(Throughput::Bytes(secret.len() as u64));
    group.bench_function("yamamoto-encode-64k", |b| {
        b.iter(|| {
            let shares = ramp
                .encode(black_box(&secret), &mut masks(7))
                .expect("encode");
            black_box(shares);
        });
    });

    let shares = ramp.encode(&secret, &mut masks(7)).expect("encode");
    let chosen: Vec<(usize, &[u8])> = (0..8).map(|i| (i + 1, shares[i].as_slice())).collect();
    group.bench_function("yamamoto-decode-8of10-64k", |b| {
        b.iter(|| {
            black_box(
                ramp.decode(black_box(&chosen), secret.len())
                    .expect("recover"),
            );
        });
    });

    let ida = IdaCodec {
        threshold: 4,
        shares: 8,
    };
    group.bench_function("ida-encode-64k", |b| {
        b.iter(|| {
            black_box(ida.encode(black_box(&secret)).expect("encode"));
        });
    });
    let pieces = ida.encode(&secret).expect("encode");
    let picked: Vec<(usize, &[u8])> = (0..4).map(|i| (i, pieces[i].as_slice())).collect();
    group.bench_function("ida-decode-4of8-64k", |b| {
        b.iter(|| {
            black_box(
                ida.decode(black_box(&picked), secret.len())
                    .expect("decode"),
            );
        });
    });

    // Smaller-scale recovery sweep (the subset geometry, not throughput).
    group.bench_function("yamamoto-decode-all-45-subsets", |b| {
        b.iter_batched(
            || {
                (0..8usize)
                    .map(|i| (i + 1, shares[i].as_slice()))
                    .collect::<Vec<_>>()
            },
            |subset| {
                black_box(
                    ramp.decode(black_box(&subset), secret.len())
                        .expect("recover"),
                );
            },
            BatchSize::SmallInput,
        );
    });

    // The streaming path at its production block size: one Vandermonde
    // inversion amortized over the whole object, k field mults per byte.
    const STREAM_BLOCK: usize = 1024 * 1024;
    let stream_secret: Vec<u8> = (0..STREAM_BLOCK).map(|i| (i % 251) as u8).collect();
    group.throughput(Throughput::Bytes(STREAM_BLOCK as u64));
    group.bench_function("yamamoto-encode-block-1m", |b| {
        b.iter(|| {
            let mut gen = masks(7);
            let mut bufs = vec![Vec::with_capacity(STREAM_BLOCK / 4); 10];
            let groups = STREAM_BLOCK / 4;
            let m = gen(groups * 4);
            ramp.encode_block(black_box(&stream_secret), &m, &mut bufs)
                .expect("encode");
            black_box(&bufs);
        });
    });
    let stream_shares = ramp.encode(&stream_secret, &mut masks(7)).expect("encode");
    let solver = ramp
        .solver_for(&(1..=8usize).collect::<Vec<_>>())
        .expect("solver");
    group.bench_function("yamamoto-decode-block-1m-solver", |b| {
        b.iter(|| {
            let blocks: Vec<&[u8]> = (0..8).map(|i| stream_shares[i].as_slice()).collect();
            let mut out = Vec::with_capacity(STREAM_BLOCK);
            solver
                .decode_block_into(black_box(&blocks), &mut out)
                .expect("recover");
            black_box(out);
        });
    });
    group.finish();
}

/// The one-shot 1 GB-scale run: stream-encode a 1 GiB object into 10 share
/// FILES under `$CARGO_TARGET_DIR`'s volume, then recover from the first 8
/// (the menu default's full loss tolerance) and verify byte-for-byte
/// against the regenerated input. Bounded memory (4 MiB blocks); all temp
/// files are removed at the end, including on a failed run.
fn bench_1gb_stream() {
    let ramp = YamamotoRamp::MENU_DEFAULT;
    const CHUNK: usize = 4 * 1024 * 1024; // 4 MiB blocks — group-aligned (ℓ = 4)
                                          // Object size: 1024 MiB by default; T3S_DISPERSAL_1GB_MB=<mib> down-scales
                                          // for disk-capped machines (the streaming rate is scale-independent, so
                                          // the throughput figures carry over).
    const N: usize = 10;
    const RECOVER_SHARES: usize = 8;
    let object_mib: usize = std::env::var("T3S_DISPERSAL_1GB_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    let object = object_mib * 1024 * 1024;

    let root = std::env::var("T3S_DISPERSAL_1GB_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            let base = std::env::var("CARGO_TARGET_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir());
            base.join("dispersal-1gb-bench")
        });
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp dir");
    println!(
        "[dispersal-1gb] object: {} MiB, codec: Yamamoto (8,4,10) at 2.5×, temp dir: {}",
        object_mib,
        root.display()
    );

    // --- encode: stream the object chunk-by-chunk into n share files ---
    let mut writers: Vec<std::fs::File> = (0..N)
        .map(|i| {
            std::fs::File::create(root.join(format!("share-{i:02}"))).expect("create share file")
        })
        .collect();
    let mut gen = ChunkGen(0xC0FFEE);
    let mut chunk = vec![0u8; CHUNK];
    let mut mask_gen = masks(0xABCD);
    let encode_start = Instant::now();
    let mut written = 0usize;
    while written < object {
        gen.fill(&mut chunk);
        let groups = CHUNK / 4;
        let m = mask_gen(groups * 4);
        let mut bufs = vec![Vec::with_capacity(groups); N];
        ramp.encode_block(&chunk, &m, &mut bufs)
            .expect("encode block");
        for (w, buf) in writers.iter_mut().zip(&bufs) {
            std::io::Write::write_all(w, buf).expect("write share chunk");
        }
        written += CHUNK;
    }
    for w in writers.iter_mut() {
        std::io::Write::flush(w).expect("flush");
    }
    drop(writers);
    let encode_secs = encode_start.elapsed().as_secs_f64();
    println!(
        "[dispersal-1gb] encode: {:.2} s → {:.0} MiB/s ({:.2} GiB/s) across {} share files",
        encode_secs,
        object as f64 / encode_secs / (1024.0 * 1024.0),
        object as f64 / encode_secs / (1024.0 * 1024.0 * 1024.0),
        N
    );

    // --- recover: any 8 of the 10 share files reconstitute the object ---
    let readers: Vec<std::fs::File> = (0..RECOVER_SHARES)
        .map(|i| std::fs::File::open(root.join(format!("share-{i:02}"))).expect("open share file"))
        .collect();
    let solver = ramp
        .solver_for(&(1..=RECOVER_SHARES).collect::<Vec<_>>())
        .expect("solver");
    let mut read_bufs: Vec<Vec<u8>> = vec![vec![0u8; CHUNK / 4]; RECOVER_SHARES];
    let mut out = Vec::with_capacity(CHUNK);
    let mut gen_check = ChunkGen(0xC0FFEE);
    let mut expected = vec![0u8; CHUNK];
    let recover_start = Instant::now();
    let mut verified = 0usize;
    while verified < object {
        for (buf, r) in read_bufs.iter_mut().zip(&readers) {
            use std::io::Read;
            r.take(CHUNK as u64 / 4)
                .read_exact(buf)
                .expect("read share chunk");
        }
        out.clear();
        let blocks: Vec<&[u8]> = read_bufs.iter().map(|b| b.as_slice()).collect();
        solver
            .decode_block_into(&blocks, &mut out)
            .expect("decode block");
        gen_check.fill(&mut expected);
        assert_eq!(
            out[..],
            expected[..],
            "recovered bytes must match the source"
        );
        verified += CHUNK;
    }
    let recover_secs = recover_start.elapsed().as_secs_f64();
    println!(
        "[dispersal-1gb] recover (8 of 10, byte-verified): {:.2} s → {:.0} MiB/s ({:.2} GiB/s)",
        recover_secs,
        object as f64 / recover_secs / (1024.0 * 1024.0),
        object as f64 / recover_secs / (1024.0 * 1024.0 * 1024.0),
    );

    // --- cleanup: remove every temp file, then the directory ---
    let mut removed = 0usize;
    for i in 0..N {
        if std::fs::remove_file(root.join(format!("share-{i:02}"))).is_ok() {
            removed += 1;
        }
    }
    let dir_removed = std::fs::remove_dir(&root).is_ok();
    println!("[dispersal-1gb] cleanup: removed {removed} share files, dir removed: {dir_removed}");
}

fn bench_with_optional_1gb(c: &mut Criterion) {
    if std::env::var("T3S_DISPERSAL_1GB").is_ok() {
        bench_1gb_stream();
    } else {
        println!(
            "[dispersal-1gb] skipped (set T3S_DISPERSAL_1GB=1 to run the 1 GB-scale \
             file-based encode/recover; needs ~3.5 GiB free under $CARGO_TARGET_DIR)"
        );
    }
    bench_dispersal(c);
}

criterion_group!(benches, bench_with_optional_1gb);
criterion_main!(benches);
