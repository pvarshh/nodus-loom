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

//! WC-MAC tag rate, the universal-hash cost model (29 §2's NH kernel,
//! replaced by the actual GF(2^128) families the transport signs with).
//! Honest framing per 29 §3: bandwidth overhead is 1.6-3.2% (16 B tags on
//! 1-2 KB payloads); CPU cost is the GF(2^128) multiply-add chain here.
//!
//! Measured medians, spine device (Apple M-series, rustc 1.99.0, release,
//! criterion defaults, blocks precomputed), first full run 2026-12-24
//! (the key-carried fold and multiply-last Horner):
//! * `gf2128-mul`                      110 ns/op    (~9.1 M mul/s)
//! * `affine-sign-64B`   (1 block)     120 ns/tag   (exact affineFamily)
//! * `affine-folded-64B` (5 blocks)    510 ns/tag
//! * `poly-sign-64B`     (5 blocks)    640 ns/tag
//! * `affine-folded-1500B` (95 blk)    11.9 µs/tag  (~123 MB/s payload)
//! * `poly-sign-1500B`     (95 blk)    15.8 µs/tag  (~91 MB/s payload)
//! * `affine-folded-8192B` (513 blk)   147 µs/tag  , high run-to-run
//!   variance on this device (168-290 ns/block across runs); per-block cost
//!   stays one masked multiply (~110-290 ns/block).
//! * `poly-sign-8192B`     (513 blk)   95.7 µs/tag
//! * `message-blocks-encode-1500B`     0.49 µs     (length-prefix + pad)
//! * `session-mac-1500B` (full record path: pad carve + erase + fold)
//!                                     12.8 µs/tag , pad accounting is
//!                                       noise against the multiply chain.
//! The folded path is linear in blocks at ~125-290 ns/block = one masked
//! multiply per block. 29 §2's contrast baseline is the NH kernel at
//! ~0.64 ns/byte; the honest claim is parity of the security primitive,
//! not a speed win, the data path is memory-bound, the MAC is not.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use t3s_core::field::FieldElem;
use t3s_core::kernel::{fold_blocks_kernel, fold_parts_kernel};
use t3s_core::mac::{message_blocks, AffineKey, Direction, KeyPowers, PolyMac, SessionMac, Tag};
use t3s_core::pad::{PadStream, StreamId};

fn bench_mac(c: &mut Criterion) {
    let mut group = c.benchmark_group("wc-mac");
    let key = AffineKey {
        a: FieldElem(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
        b: FieldElem(0xfedc_ba98_7654_3210_fedc_ba98_7654_3210),
    };
    let poly = PolyMac {
        k: FieldElem(0xa5a5_5a5a_5a5a_a5a5_a5a5_5a5a_5a5a_a5a5),
    };
    let pad = Tag([0x42u8; 16]);

    for &size in &[64usize, 1500, 8192] {
        let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let blocks = message_blocks(&payload);
        group.throughput(Throughput::Bytes(size as u64));
        // Blocks are precomputed for BOTH families: the fold/mask chain is
        // the thing under test; the length-prefix encoding is benched
        // separately below (it allocates).
        group.bench_function(format!("affine-folded-{size}B"), |b| {
            b.iter(|| {
                black_box(key.sign_folded(black_box(&blocks), pad));
            });
        });
        group.bench_function(format!("poly-sign-{size}B"), |b| {
            b.iter(|| {
                black_box(poly.sign(black_box(&blocks), pad));
            });
        });
        group.bench_function(format!("message-blocks-encode-{size}B"), |b| {
            b.iter(|| {
                black_box(message_blocks(black_box(&payload)));
            });
        });
    }
    // The grouped fold-multiply kernel over the same payload class, the
    // transport's fold path since the kernel wave: windows read straight
    // from the bytes, no block vector materialized, one delayed reduction
    // per group of blocks. Bit-identity with the folded cells above is
    // pinned by the core's kernel equivalence suite. The -blocks cells fold
    // the same payload's MATERIALIZED block vector (the array-form twin the
    // differential tests also pin).
    let powers = KeyPowers::new(poly.k);
    for &size in &[1500usize, 8192, 65536] {
        let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let blocks = message_blocks(&payload);
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("kernel-fold-{size}B"), |b| {
            b.iter(|| {
                black_box(fold_parts_kernel(
                    black_box(&powers),
                    black_box(&[&payload]),
                ));
            });
        });
        group.bench_function(format!("kernel-fold-blocks-{size}B"), |b| {
            b.iter(|| {
                black_box(fold_blocks_kernel(black_box(&powers), black_box(&blocks)));
            });
        });
    }
    // The exact affine family on a single block (the 1/q rung).
    group.throughput(Throughput::Bytes(64));
    group.bench_function("affine-sign-64B", |b| {
        let m = FieldElem(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00);
        b.iter(|| {
            black_box(key.sign(black_box(m), pad));
        });
    });
    // The GF(2^128) multiply itself (the primitive the tag rate decomposes
    // into; mask-selected, branch-free, see field.rs's DD-22 note).
    group.bench_function("gf2128-mul", |b| {
        let a = FieldElem(0xdead_beef_cafe_f00d_1234_5678_9abc_def0);
        let m = FieldElem(0x0f0f_0f0f_f0f0_f0f0_5555_5555_aaaa_aaaa);
        b.iter(|| {
            black_box(a.mul(black_box(m)));
        });
    });
    // The full per-record session path: carve the next 16-byte one-time pad
    // (monotone take + erase) AND fold-and-mask the payload, the cost a
    // transport record actually pays per direction.
    let payload: Vec<u8> = (0..1500).map(|i| i as u8).collect();
    let blocks = message_blocks(&payload);
    let tagpad: Vec<u8> = (0..16 * 256).map(|i| (i * 7 + 11) as u8).collect();
    group.throughput(Throughput::Bytes(1500));
    group.bench_function("session-mac-1500B", |b| {
        b.iter_batched(
            || {
                SessionMac::new(
                    key,
                    PadStream::new(StreamId([5; 16]), tagpad.clone().into_boxed_slice()),
                    Direction::Send,
                )
            },
            |mut mac| {
                black_box(mac.sign(black_box(&blocks)));
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_mac);
criterion_main!(benches);
