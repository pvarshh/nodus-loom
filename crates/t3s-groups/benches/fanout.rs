//! Group fan-out scaling bench, delivery epochs at 100/1000 members.
//!
//! Criterion lives only in the manifest-locked `t3s-benches` crate (the
//! waves never edit manifests), so this file measures with `std::time` and
//! prints a table; `benches/benches/groups.rs` carries the same scenarios
//! under criterion for the CI-trend numbers. Run with:
//!
//! ```text
//! cargo bench -p t3s-groups
//! ```
//!
//! Measured work (possession logic only, material bytes ride the delivery
//! layer):
//! * `epoch-delivery-open`: init + deliver to all members + open (the
//!   delivery event's bookkeeping cost, 16 §3.2's routine).
//! * `epoch-with-removal`: the same, plus one removal and a fresh epoch
//!   (the compose-floor jump and the post-change re-delivery).
//! * `delivery-tree-plan`: the OQ-26 plan (slots, edges, masks) at fanout
//!   4/16/64, the OQ-26 optimization's baseline bookkeeping.
//! * `membership-mac-tag`: per-sender tagpad carve + one tag + one verify
//!   (the DD-13 default's per-message runtime cost).
//! * `attribution-layout`: the n² grid carve (the opt-in row's material
//!   price, 16 §4).
#![allow(dead_code)]

use std::time::Instant;
use t3s_groups::{AttributionPads, DeliveryTree, GroupState, GroupTagpads, MemberId};

fn member(i: u64) -> MemberId {
    MemberId([i as u8, (i >> 8) as u8, 0, 1])
}

fn members(n: u64) -> Vec<MemberId> {
    (0..n).map(member).collect()
}

fn group_with(n: u64) -> GroupState {
    let ms = members(n);
    GroupState::new(ms.iter().copied(), ms.iter().copied(), 16, 16)
}

/// Best-of-k wall time for a closure, in microseconds.
fn best_of_us<F: FnMut()>(k: u32, mut f: F) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..k {
        let t = Instant::now();
        f();
        let us = t.elapsed().as_secs_f64() * 1e6;
        if us < best {
            best = us;
        }
    }
    best
}

fn epoch_delivery_open(n: u64) -> f64 {
    best_of_us(20, || {
        let mut g = group_with(n);
        let e = g.init_epoch().expect("init");
        for mmb in g.members().iter().copied().collect::<Vec<_>>() {
            g.deliver(e, mmb).expect("deliver");
        }
        g.open_epoch(e).expect("open");
    })
}

fn epoch_with_removal(n: u64) -> f64 {
    best_of_us(10, || {
        let mut g = group_with(n);
        let e = g.init_epoch().expect("init");
        let ms: Vec<MemberId> = g.members().iter().copied().collect();
        for mmb in &ms {
            g.deliver(e, *mmb).expect("deliver");
        }
        g.open_epoch(e).expect("open");
        g.remove_member(ms[0]).expect("remove");
        let e2 = g.init_epoch().expect("init");
        for mmb in ms.iter().skip(1) {
            g.deliver(e2, *mmb).expect("deliver");
        }
        g.open_epoch(e2).expect("open");
    })
}

fn tree_plan(n: u64, fanout: usize) -> f64 {
    let ms = members(n);
    best_of_us(50, || {
        let tree = DeliveryTree::plan(&ms, fanout).expect("plan");
        let edges = tree.edges();
        std::hint::black_box(edges.len());
        for (src, to) in &edges {
            let _ = tree.depth_of(*to);
            let _ = tree.mask_index(*to);
            std::hint::black_box(src);
        }
    })
}

fn membership_mac_tag(n: u64) -> f64 {
    let ms = members(n);
    let material: Vec<u8> = (0..(ms.len() * 64)).map(|i| (i * 7 % 251) as u8).collect();
    best_of_us(50, || {
        let mut pads = GroupTagpads::carve(0, &material, &ms).expect("carve");
        let tag = pads
            .tag(ms[0], 0, b"bench payload for the membership mac")
            .expect("tag");
        let mut recv = pads.clone();
        assert!(recv
            .verify(ms[0], 0, b"bench payload for the membership mac", &tag)
            .unwrap());
    })
}

fn attribution_layout(n: u64) -> f64 {
    let ms = members(n);
    let per_block = 48usize;
    let total = (ms.len() as u64 * ms.len() as u64 * per_block as u64) as usize;
    let material: Vec<u8> = (0..total).map(|i| (i * 13 % 251) as u8).collect();
    best_of_us(10, || {
        let mut pads = AttributionPads::carve(0, &material, &ms).expect("carve");
        let tag = pads.tag(ms[0], ms[1], 0, b"attributed").expect("tag");
        let mut recv = pads.clone();
        assert!(recv.verify(ms[0], ms[1], 0, b"attributed", &tag).unwrap());
    })
}

fn report(name: &str, rows: &[(String, f64)]) {
    eprintln!("--- {name}");
    for (label, us) in rows {
        eprintln!("  {label:<44} {us:>12.1} µs");
    }
}

#[test]
fn bench_delivery_tree_topology_10k_100k() {
    // OQ-26 extension (2026-12-28): the plan bookkeeping at the 10^4-10^5
    // member scale, fanout 4-64, where the topology question actually lives.
    let mut trees = Vec::new();
    for n in [10_000u64, 100_000] {
        for f in [4usize, 8, 16, 32, 64] {
            let iters = if n >= 100_000 { 10 } else { 20 };
            let us = best_of_us(iters, || {
                let ms = members(n);
                let tree = DeliveryTree::plan(&ms, f).expect("plan");
                let edges = tree.edges();
                std::hint::black_box(edges.len());
                for (src, to) in &edges {
                    let _ = tree.depth_of(*to);
                    let _ = tree.mask_index(*to);
                    std::hint::black_box(src);
                }
            });
            trees.push((format!("delivery-tree-plan-{n}-fanout-{f}"), us));
        }
    }
    report("delivery trees at scale (OQ-26 topology extension)", &trees);
}

#[test]
fn bench_fanout_100_and_1000() {
    // Interactive-group ceiling check (16 §5): 100 and 1000 members.
    let mut delivery = Vec::new();
    for n in [100u64, 1000] {
        let us = epoch_delivery_open(n);
        let per_member = us / n as f64;
        delivery.push((
            format!("epoch-delivery-open-{n} ({per_member:.0} ns/member)"),
            us,
        ));
    }
    report("group epoch delivery (possession bookkeeping)", &delivery);

    let mut removal = Vec::new();
    for n in [100u64, 1000] {
        let us = epoch_with_removal(n);
        removal.push((format!("epoch-with-removal-{n}"), us));
    }
    report("membership change + fresh epoch", &removal);

    let mut trees = Vec::new();
    for n in [100u64, 1000] {
        for f in [4usize, 16, 64] {
            let us = tree_plan(n, f);
            trees.push((format!("delivery-tree-plan-{n}-fanout-{f}"), us));
        }
    }
    report("delivery trees (OQ-26 plan bookkeeping)", &trees);

    let mut mac = Vec::new();
    for n in [100u64, 1000] {
        let us = membership_mac_tag(n);
        mac.push((format!("membership-mac-tag-{n} (carve+sign+verify)"), us));
    }
    report("membership MAC (DD-13 default row)", &mac);

    let mut attr = Vec::new();
    for n in [100u64, 1000] {
        let us = attribution_layout(n);
        attr.push((format!("attribution-layout-{n} (n² grid)"), us));
    }
    report("per-sender attribution layout (DD-13 opt-in row)", &attr);
}
