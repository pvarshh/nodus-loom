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

//! Pad-XOR throughput — the OTP encryptor's cost model (29 §2's corrected
//! kernel, ported to the real data path). Compares against 29's measured
//! ~9.6–10.2 GB/s single-core XOR figure: the honest claim is parity with
//! the computational contrast, not a speed win. Each iteration consumes a
//! fresh pad (consumption IS the protocol — one-time pads), so the bench
//! batch-allocates fresh material in setup and times only the XOR pass.
//!
//! Measured medians, spine device (Apple M-series, rustc 1.99.0, release,
//! criterion defaults), first full run 2026-12-24:
//! * `seal-65536B`   6.18 µs   → 9.88 GiB/s
//! * `seal-1048576B` 68.8 µs   → 14.2 GiB/s
//! * `seal-16777216B` 1.12 ms  → 14.0 GiB/s
//! Parity at L2 scale, above it once the streams run from RAM — the
//! three-stream XOR (pad read, data read, data write) is memory-bound and
//! the 128-bit chunked path saturates it.
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use t3s_core::encrypt::OtpCryptor;
use t3s_core::pad::{PadStream, StreamId};

fn bench_xor(c: &mut Criterion) {
    let mut group = c.benchmark_group("pad-xor");
    for &size in &[64usize * 1024, 1024 * 1024, 16 * 1024 * 1024] {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("seal-{size}B"), |b| {
            b.iter_batched(
                || {
                    // Fresh one-time pad + fresh plaintext per iteration.
                    let pad: Vec<u8> = (0..size)
                        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(31))
                        .collect();
                    (
                        OtpCryptor::new(PadStream::new(StreamId([1; 16]), pad.into_boxed_slice())),
                        vec![0x5au8; size],
                    )
                },
                |(mut cryptor, mut data)| {
                    black_box(cryptor.seal(black_box(&mut data)).expect("pad fits"));
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_xor);
criterion_main!(benches);
