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

//! Handshake latency per establishment span (29 §4: with material
//! pre-delivered, epoch-open is index arithmetic + one MAC; everything a
//! user experiences as latency is the prep-delivery path, which the ledger
//! already recorded). These benches measure the COMPUTE side of each span's
//! establish_pair: ring carve + MAC, federated split generation + masking +
//! recombination, physics carve.
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use t3s_core::carve::CarveLayout;
use t3s_core::field::FieldElem;
use t3s_core::mac::AffineKey;
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::kdc::{KdcId, KdcNode};
use t3s_establish::source::{DeterministicSource, KeySource};
use t3s_establish::span::{EstablishmentSpan, FederatedSpan, PhysicsSpan, RingSpan};
use t3s_tape::EndpointTag;

const LAYOUT: CarveLayout = CarveLayout::DEFAULT;

fn ep(name: u8) -> EndpointTag {
    EndpointTag([name; 8])
}

fn fresh_federated() -> FederatedSpan {
    let nodes = (0..3u8)
        .map(|i| {
            let src: Box<dyn KeySource> = Box::new(DeterministicSource::seeded(1000 + i as u64));
            KdcNode::new(KdcId([i + 1, 0, 0, 0, 0, 0, 0, 0]), src)
        })
        .collect();
    let mut span = FederatedSpan::new(
        nodes,
        LAYOUT,
        AffineKey {
            a: FieldElem(7),
            b: FieldElem(9),
        },
    )
    .expect("federation of 3");
    // 64 KiB per endpoint tape: the merged tape v1 layout costs a full-size
    // share (16 B tag + |K| mask ≈ 4.1 KiB) per split delivery, and the
    // batch8 prep scenario needs the standing session plus 8 × |K| stored
    // prep (≈ 37 KiB) — the spine's 8 KiB commission exhausted the tape
    // (routed in the establishment notes: commission sizes move with the tape layout).
    span.commission(ep(1), 64 * 1024).expect("commission a");
    span.commission(ep(2), 64 * 1024).expect("commission b");
    span
}

fn bench_handshake(c: &mut Criterion) {
    let mut group = c.benchmark_group("handshake");

    group.bench_function("ring-span", |b| {
        b.iter_batched(
            || {
                let ring: Vec<u8> = (0..2 * LAYOUT.total()).map(|i| (i * 7 + 1) as u8).collect();
                RingSpan::new(
                    PadStream::new(StreamId([1; 16]), ring.clone().into_boxed_slice()),
                    PadStream::new(StreamId([1; 16]), ring.into_boxed_slice()),
                    LAYOUT,
                )
            },
            |mut span| {
                black_box(span.establish_pair(ep(1), ep(2)).expect("ring establish"));
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("federated-span-3kdc-split", |b| {
        b.iter_batched(
            fresh_federated,
            |mut span| {
                black_box(
                    span.establish_pair(ep(1), ep(2))
                        .expect("federated establish"),
                );
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("physics-span", |b| {
        let src: Box<dyn KeySource> = Box::new(DeterministicSource::seeded(42));
        let mut span = PhysicsSpan::new(
            src,
            LAYOUT,
            AffineKey {
                a: FieldElem(3),
                b: FieldElem(5),
            },
        );
        b.iter(|| {
            black_box(
                span.establish_pair(ep(1), ep(2))
                    .expect("physics establish"),
            );
        });
    });

    // 0-RTT prep: batch-deliver m prep epochs (15 §5), then open one — the
    // open is the flight-1 cost.
    group.bench_function("prep-open-after-batch8", |b| {
        b.iter_batched(
            || {
                let mut span = fresh_federated();
                let preps = span.prep_deliver(ep(1), ep(2), 8).expect("prep batch");
                (span, preps)
            },
            |(_span, mut preps)| {
                let mut first = preps.remove(0);
                let carve = first.1.open().expect("open prep epoch");
                black_box(carve.stream_id);
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

criterion_group!(benches, bench_handshake);
criterion_main!(benches);
