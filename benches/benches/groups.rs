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

//! Group fan-out scaling — delivery epochs at n members (29 §5's stage-5
//! metrics; OQ-26's delivery trees amortize the O(n) volume, and this bench
//! is the baseline they must beat). Measured work: init epoch + deliver to
//! all members + open (the delivery event's bookkeeping cost, possession
//! logic only — material bytes ride the delivery layer).
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use t3s_groups::{GroupState, MemberId};

fn group_with(n: usize) -> GroupState {
    let members: Vec<MemberId> = (0..n as u8).map(|i| MemberId([i, 0, 0, 1])).collect();
    GroupState::new(members.iter().copied(), members.iter().copied(), 16, 16)
}

fn bench_groups(c: &mut Criterion) {
    let mut group = c.benchmark_group("group-fanout");
    for &n in &[10usize, 100, 1000] {
        group.throughput(Throughput::Elements(n as u64));
        group.bench_function(format!("epoch-delivery-open-{n}"), |b| {
            b.iter_batched(
                || group_with(n),
                |mut g| {
                    let e = g.init_epoch().expect("init");
                    let members: Vec<MemberId> = g.persons.iter().copied().collect();
                    for m in &members {
                        g.deliver(e, *m).expect("deliver");
                    }
                    g.open_epoch(e).expect("open");
                    black_box(&g);
                },
                BatchSize::SmallInput,
            );
        });
        // The membership-change cost: removal closes stale epochs (the
        // composeFloor jump) — measured as one removal + re-open cycle.
        group.bench_function(format!("epoch-with-removal-{n}"), |b| {
            b.iter_batched(
                || {
                    let mut g = group_with(n);
                    let e = g.init_epoch().expect("init");
                    let members: Vec<MemberId> = g.persons.iter().copied().collect();
                    for m in &members {
                        g.deliver(e, *m).expect("deliver");
                    }
                    g.open_epoch(e).expect("open");
                    (g, members)
                },
                |(mut g, members)| {
                    g.remove_member(members[0]).expect("remove");
                    let e2 = g.init_epoch().expect("init");
                    for m in members.iter().skip(1) {
                        g.deliver(e2, *m).expect("deliver");
                    }
                    g.open_epoch(e2).expect("open");
                    black_box(&g);
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_groups);
criterion_main!(benches);
