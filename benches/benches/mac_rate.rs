//! WC-MAC tag rate — the universal-hash cost model (29 §2's NH kernel,
//! replaced by the actual GF(2^128) affine family the transport signs with).
//! Honest framing per 29 §3: bandwidth overhead is 1.6–3.2% (16–32 B tags on
//! 1–2 KB payloads); CPU cost is the NH-class multiply-add chain here.
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, PolyMac, Tag};

fn bench_mac(c: &mut Criterion) {
    let mut group = c.benchmark_group("wc-mac");
    let key = AffineKey { a: FieldElem(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef), b: FieldElem(0xfedc_ba98_7654_3210_fedc_ba98_7654_3210) };
    let poly = PolyMac { k: FieldElem(0xa5a5_5a5a_5a5a_a5a5_a5a5_5a5a_5a5a_a5a5) };
    let pad = Tag([0x42u8; 16]);

    for &size in &[64usize, 1500, 8192] {
        let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("affine-sign-{size}B"), |b| {
            b.iter(|| {
                let blocks = message_blocks(black_box(&payload));
                black_box(key.sign_folded(&blocks, pad));
            });
        });
        group.bench_function(format!("poly-sign-{size}B"), |b| {
            let blocks = message_blocks(&payload);
            b.iter(|| {
                black_box(poly.sign(black_box(&blocks), pad));
            });
        });
    }
    // The GF(2^128) multiply itself (the primitive the tag rate decomposes
    // into; table-free by design — see field.rs's constant-time note).
    group.bench_function("gf2128-mul", |b| {
        let a = FieldElem(0xdead_beef_cafe_f00d_1234_5678_9abc_def0);
        let m = FieldElem(0x0f0f_0f0f_f0f0_f0f0_5555_5555_aaaa_aaaa);
        b.iter(|| {
            black_box(a.mul(black_box(m)));
        });
    });
    group.finish();
}

criterion_group!(benches, bench_mac);
criterion_main!(benches);
