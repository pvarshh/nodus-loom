//! Kani bounded proofs — t3s-tape (ByteRange geometry, ledger conservation F-05).
//!
//! Wiring: declared from `crates/t3s-tape/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/tape_proofs.rs"] mod kani_tape_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! Proofs (unwind bounds sized for cumulative per-path trip counts, covering
//! every Vec iteration reachable from them; all bounds stated in the report):
//!
//! 1. `byte_range_geometry_is_total` — the fuzz bug class (RESE-26: u64 wrap
//!    in `base + len`) is absent: for the FULL u64 domain of (base, len),
//!    `end()` never overflows and never wraps below its base, and
//!    `overlaps`/`intersect`/`covers` are panic-free with their documented
//!    results (the intersection, when it exists, is covered by both inputs).
//! 2. `issuer_ledger_conserves_and_never_overflows` — over any sequence of
//!    up to 3 adversarial issuer ops (issue / dispatch / ack / write-off)
//!    with FULL u64 ranges, endpoints, and seqs: conservation_holds() after
//!    EVERY op (F-05 as a proof), counters always match the range sets, the
//!    ledger never poisons, refused ops leave counters untouched, and NO
//!    arithmetic overflow occurs anywhere (Kani's automatic overflow checks
//!    are on) — the formal counterpart of RESE-26's saturation fixes.
//! 3. `holder_ledger_conserves_and_never_overflows` — the holder side over
//!    up to 4 adversarial ops (receive / consume / destroy / resync): same
//!    conservation and overflow-freedom claims, plus the pointer never
//!    rewinds and refused ops move nothing.
#![allow(dead_code)]

use crate::ledger::{ByteRange, DestructionCert, HolderLedger, IssuerLedger, WriteOffReason};
use crate::{EndpointTag, WitnessId};
use t3s_core::mac::Tag;
use t3s_core::pad::StreamId;

/// Proof 1 (brief item 3): `ByteRange::end` saturation on the full domain.
/// No loops — no unwind bound needed.
#[kani::proof]
fn byte_range_geometry_is_total() {
    let b1: u64 = kani::any();
    let l1: u64 = kani::any();
    let b2: u64 = kani::any();
    let l2: u64 = kani::any();
    let r1 = ByteRange::new(b1, l1);
    let r2 = ByteRange::new(b2, l2);
    let e = r1.end();
    assert!(e <= u64::MAX, "end() never overflows u64 (the fuzz-found wrap is proven absent)");
    assert!(e >= b1, "end() never wraps below its base");
    let _ = r1.overlaps(&r2); // panic-free on the full u64 domain
    if let Some(i) = r1.intersect(&r2) {
        assert!(r1.covers(&i) && r2.covers(&i), "the intersection is covered by both inputs");
        assert!(i.base >= b1 && i.base >= b2);
        assert!(i.len <= l1 && i.len <= l2, "the intersection is no larger than either input");
    }
    let _ = r1.covers(&r2);
}

/// Proof 2 (brief item 2): issuer conservation + overflow-freedom under
/// adversarial op sequences. Unwind bound 10 covers the 3-op loop and every
/// Vec iteration reachable from it (issued/acked/outstanding/written_off
/// sets and dispatch_seq each hold at most 3 entries here; replay loops are
/// not on this path).
#[kani::proof]
#[kani::unwind(128)]
fn issuer_ledger_conserves_and_never_overflows() {
    let mut lg = IssuerLedger::new(StreamId([1u8; 16]));
    for _ in 0..3 {
        let before = lg.counters;
        let op: u8 = kani::any();
        kani::assume(op < 4);
        // Hostile-adversarial inputs: the FULL u64 domain for geometry and
        // seq — this is the corrupted-log/attacker regime RESE-26 fuzzed.
        let base: u64 = kani::any();
        let len: u64 = kani::any();
        let r = ByteRange::new(base, len);
        let tag: u8 = kani::any();
        let to = EndpointTag([tag; 8]);
        let seq: u64 = kani::any(); // exercises the saturating seq edges
        let res = match op {
            0 => lg.issue(r).map(|_| ()),
            1 => lg.dispatch(r, to, seq, 0).map(|_| ()),
            2 => lg.ack(r, to, seq).map(|_| ()),
            _ => lg.write_off(r, WriteOffReason::LostInFlight).map(|_| ()),
        };
        assert!(
            lg.counters.conservation_holds(),
            "F-05 issuer identity (issued = acked + outstanding + written_off) after every op"
        );
        assert!(lg.check_conservation().is_ok(), "counters always match the range sets");
        assert!(!lg.is_poisoned(), "conservation never breaks, so the ledger never poisons");
        if res.is_err() {
            assert!(lg.counters == before, "a refused op leaves the counters untouched");
        }
    }
}

fn dummy_cert(range: ByteRange) -> DestructionCert {
    DestructionCert {
        id: 1,
        stream: StreamId([2u8; 16]),
        range,
        witness_a: WitnessId([1u8; 8]),
        witness_b: WitnessId([2u8; 8]),
        prev_link: Tag([0u8; 16]),
        pad: Tag([0u8; 16]),
        tag: Tag([0u8; 16]),
    }
}

/// Proof 2 (holder side): conservation + overflow-freedom + pointer
/// monotonicity under adversarial op sequences. Unwind bound 10 covers the
/// 4-op loop and every Vec iteration reachable from it.
#[kani::proof]
#[kani::unwind(128)]
fn holder_ledger_conserves_and_never_overflows() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    for _ in 0..4 {
        let before = lg.counters;
        let before_ptr = lg.next_offset();
        let op: u8 = kani::any();
        kani::assume(op < 4);
        let base: u64 = kani::any();
        let len: u64 = kani::any();
        let r = ByteRange::new(base, len);
        let tag: u8 = kani::any();
        let from = EndpointTag([tag; 8]);
        let seq: u64 = kani::any(); // exercises the saturating ack-seq edge
        let res = match op {
            0 => lg.receive(r, from, seq).map(|_| ()),
            1 => lg.consume(r).map(|_| ()),
            2 => lg.destroy(r, &dummy_cert(r)).map(|_| ()),
            _ => {
                lg.resync_forward(base);
                Ok(())
            }
        };
        assert!(
            lg.counters.conservation_holds(),
            "F-05 holder identity (received = consumed + reserved + destroyed) after every op"
        );
        assert!(lg.check_conservation().is_ok(), "counters always match the range sets");
        assert!(!lg.is_poisoned(), "conservation never breaks, so the ledger never poisons");
        assert!(lg.next_offset() >= before_ptr, "the holder pointer never rewinds");
        if res.is_err() {
            assert!(lg.counters == before, "a refused op leaves the counters untouched");
            assert!(lg.next_offset() == before_ptr, "a refused op leaves the pointer untouched");
        }
    }
}
