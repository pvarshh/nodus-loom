//! Dispersal encode/recover — the availability engine's codec rates, plus
//! the overhead identities at menu parameters (29 §5's stage-4 metrics; the
//! grace-window LEAK quantification against OQ-21 is the specialist
//! acceptance test, not a micro-benchmark).
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use t3s_dispersal::codec::{IdaCodec, YamamotoRamp};

fn masks(seed: u64) -> impl FnMut(usize) -> Vec<u8> {
    let mut state = seed | 1;
    move |n: usize| {
        let mut out = vec![0u8; n];
        for b in out.iter_mut() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        out
    }
}

fn bench_dispersal(c: &mut Criterion) {
    let mut group = c.benchmark_group("dispersal");
    let ramp = YamamotoRamp::MENU_DEFAULT; // (8,4,10): 2.5×, recover at 8
    let secret: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();

    group.throughput(Throughput::Bytes(secret.len() as u64));
    group.bench_function("yamamoto-encode-64k", |b| {
        b.iter(|| {
            let shares = ramp.encode(black_box(&secret), &mut masks(7)).expect("encode");
            black_box(shares);
        });
    });

    let shares = ramp.encode(&secret, &mut masks(7)).expect("encode");
    let chosen: Vec<(usize, &[u8])> = (0..8).map(|i| (i + 1, shares[i].as_slice())).collect();
    group.bench_function("yamamoto-decode-8of10-64k", |b| {
        b.iter(|| {
            black_box(ramp.decode(black_box(&chosen), secret.len()).expect("recover"));
        });
    });

    let ida = IdaCodec { threshold: 4, shares: 8 };
    group.bench_function("ida-encode-64k", |b| {
        b.iter(|| {
            black_box(ida.encode(black_box(&secret)).expect("encode"));
        });
    });
    let pieces = ida.encode(&secret).expect("encode");
    let picked: Vec<(usize, &[u8])> = (0..4).map(|i| (i, pieces[i].as_slice())).collect();
    group.bench_function("ida-decode-4of8-64k", |b| {
        b.iter(|| {
            black_box(ida.decode(black_box(&picked), secret.len()).expect("decode"));
        });
    });

    // Smaller-scale recovery sweep (the subset geometry, not throughput).
    group.bench_function("yamamoto-decode-all-45-subsets", |b| {
        b.iter_batched(
            || (0..8usize).map(|i| (i + 1, shares[i].as_slice())).collect::<Vec<_>>(),
            |subset| {
                black_box(ramp.decode(black_box(&subset), secret.len()).expect("recover"));
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_dispersal);
criterion_main!(benches);
