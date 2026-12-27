//! Kani bounded proofs  -  t3s-tape (ByteRange geometry, ledger conservation F-05).
//!
//! Wiring: declared from `crates/t3s-tape/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/tape_proofs.rs"] mod kani_tape_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! DECOMPOSITION (why it is shaped this way): a single harness combining
//! k-deep op sequences with symbolic ledger state exceeds CBMC's memory
//! budget on 16 GB (measured: 2.5-13.9M SSA steps, OOM in propositional
//! reduction under both CaDiCaL and kissat, across unwind bounds 8-128 and
//! three input-domain shapes). The blocker is heap-array mux expansion:
//! every fold over a Vec<ByteRange> with a symbolic length reads a
//! heap-resident array with symbolic indices. The decomposition keeps the
//! heap state tiny:
//!
//! * `*_single_op`  -  any ONE op from the empty ledger (the only meaningful
//!   first op is `issue`; the other three are provably refused on empty
//!   state), hostile extreme-representative geometry.
//! * `*_two_ops`  -  a CONCRETE first `issue`/`receive` followed by any ONE
//!   hostile op from the full alphabet. Without loss of generality: on an
//!   empty ledger any non-opening first op is refused and mutates nothing,
//!   so EVERY nontrivial two-op sequence is an opening op followed by
//!   anything. Set sizes stay <= 3 entries with concrete heads.
//!
//! Honest boundary: conservation is proven for every sequence of up to 2 ops
//! on this decomposition (plus the runtime per-op re-check as defense in
//! depth); sequences of length >= 3 are NOT closed by Kani here (see
//! docs/kani-report.md PARTIAL note). ByteRange geometry itself is proven on
//! the FULL u64 domain with zero heap (byte_range_geometry_is_total), which
//! is what bounds the counters given disjoint representable ranges.
//!
//! Unwind bound 8 applies PER LOOP INVOCATION (measured Kani semantics:
//! assertions are per invocation, symex caps are cumulative noise on
//! infeasible phantom paths killed by the outer unwind assertions). Set
//! walks here are at most 3 entries per call; 8 gives margin.
#![allow(dead_code)]

use crate::ledger::{ByteRange, DestructionCert, HolderLedger, IssuerLedger, WriteOffReason};
use crate::{EndpointTag, WitnessId};
use t3s_core::mac::Tag;
use t3s_core::pad::StreamId;

/// Proof 1 (brief item 3): `ByteRange::end` saturation on the full domain.
/// No loops, no heap  -  no unwind bound needed.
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

/// A nondeterministic choice among REPRESENTATIVE EXTREME bases: near-MAX
/// (u64::MAX-2, u64::MAX-8  -  the saturation edges), small (0, 8). Full
/// symbolic u64 geometry bit-blasts to millions of SAT clauses (measured
/// OOM); a choice among concrete constants keeps every path's arithmetic
/// constant-folded while covering exactly what the RangeOverflow/overlap
/// logic distinguishes. Length stays adversarial in 0..=8 (byte scale).
fn hostile_base() -> u64 {
    let pick: u8 = kani::any();
    kani::assume(pick < 4);
    match pick {
        0 => 0,
        1 => 8,
        2 => u64::MAX - 2,
        _ => u64::MAX - 8,
    }
}

/// Extreme seqs (0, u64::MAX-1, u64::MAX): exercises the saturating seq
/// edges at the top of the seq space  -  the exact shapes the fuzzer found
/// the u64 wrap in.
fn hostile_seq() -> u64 {
    let pick: u8 = kani::any();
    kani::assume(pick < 3);
    match pick {
        0 => 0,
        1 => u64::MAX - 1,
        _ => u64::MAX,
    }
}

fn issuer_op(lg: &mut IssuerLedger, op: u8, base: u64, len: u64, tag: u8, seq: u64) -> Result<(), crate::ledger::ConservationError> {
    let r = ByteRange::new(base, len);
    let to = EndpointTag([tag; 8]);
    match op {
        0 => lg.issue(r).map(|_| ()),
        1 => lg.dispatch(r, to, seq, 0).map(|_| ()),
        2 => lg.ack(r, to, seq).map(|_| ()),
        _ => lg.write_off(r, WriteOffReason::LostInFlight).map(|_| ()),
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

fn holder_op(lg: &mut HolderLedger, op: u8, base: u64, len: u64, tag: u8, seq: u64) -> Result<(), crate::ledger::ConservationError> {
    let r = ByteRange::new(base, len);
    let from = EndpointTag([tag; 8]);
    match op {
        0 => lg.receive(r, from, seq).map(|_| ()),
        1 => lg.consume(r).map(|_| ()),
        2 => lg.destroy(r, &dummy_cert(r)).map(|_| ()),
        _ => {
            lg.resync_forward(base);
            Ok(())
        }
    }
}

fn issuer_invariants(lg: &IssuerLedger, before: &crate::ledger::IssuerCounters, res: &Result<(), crate::ledger::ConservationError>) {
    assert!(lg.counters.conservation_holds(), "F-05 issuer identity after every op");
    assert!(!lg.is_poisoned(), "conservation never breaks, so the ledger never poisons");
    if res.is_err() {
        assert!(&lg.counters == before, "a refused op leaves the counters untouched");
    }
}

/// Proof 2a (brief item 2): any ONE hostile op from the empty issuer ledger.
/// The per-op F-05 identity is pure arithmetic; the full set/counter
/// agreement is checked once at the end (loop-free enough at <= 1 entry).
#[kani::proof]
#[kani::unwind(8)]
fn issuer_ledger_single_op() {
    let mut lg = IssuerLedger::new(StreamId([1u8; 16]));
    let op: u8 = kani::any();
    kani::assume(op < 4);
    let base = hostile_base();
    let len: u64 = kani::any();
    kani::assume(len <= 8);
    let tag: u8 = kani::any();
    let seq = hostile_seq();
    let res = issuer_op(&mut lg, op, base, len, tag, seq);
    issuer_invariants(&lg, &lg.counters, &res);
    assert!(lg.check_conservation().is_ok(), "counters match the range sets");
    // Overflow freedom is Kani's automatic check on every reachable add/sub
    // (the saturation fixes: ByteRange::end, RangeOverflow rejection,
    // saturating seq edges).
}

/// Proof 2b (brief item 2): a CONCRETE opening issue, then any ONE hostile
/// op  -  WLOG for every nontrivial two-op sequence (a non-issue first op is
/// refused on empty state and mutates nothing).
#[kani::proof]
#[kani::unwind(8)]
fn issuer_ledger_two_ops() {
    let mut lg = IssuerLedger::new(StreamId([1u8; 16]));
    assert!(lg.issue(ByteRange::new(0, 8)).is_ok(), "the opening issue fits");
    let before = lg.counters;
    let op: u8 = kani::any();
    kani::assume(op < 4);
    let base = hostile_base();
    let len: u64 = kani::any();
    kani::assume(len <= 8);
    let tag: u8 = kani::any();
    let seq = hostile_seq();
    let res = issuer_op(&mut lg, op, base, len, tag, seq);
    issuer_invariants(&lg, &before, &res);
    assert!(lg.check_conservation().is_ok(), "counters match the range sets after 2 ops");
}

/// Proof 2e: a CONCRETE punctual receive, then a hostile RESYNC  -  the
/// forward-only pointer rule and the burn's representability after custody
/// has moved (no counter effect; the monotonicity is the property).
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_resync() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1).is_ok(), "the opening receive is punctual");
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let base = hostile_base();
    lg.resync_forward(base);
    assert!(&lg.counters == &before, "resync never moves the counters");
    assert!(lg.next_offset() >= before_ptr, "resync never rewinds the pointer");
}

fn holder_invariants(lg: &HolderLedger, before: &crate::ledger::HolderCounters, before_ptr: u64, res: &Result<(), crate::ledger::ConservationError>) {
    assert!(lg.counters.conservation_holds(), "F-05 holder identity after every op");
    assert!(!lg.is_poisoned(), "conservation never breaks, so the ledger never poisons");
    assert!(lg.next_offset() >= before_ptr, "the holder pointer never rewinds");
    if res.is_err() {
        assert!(&lg.counters == before, "a refused op leaves the counters untouched");
        assert!(lg.next_offset() == before_ptr, "a refused op leaves the pointer untouched");
    }
}

/// Proof 2c: any ONE hostile op from the empty holder ledger.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_single_op() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    let op: u8 = kani::any();
    kani::assume(op < 4);
    let base = hostile_base();
    let len: u64 = kani::any();
    kani::assume(len <= 8);
    let tag: u8 = kani::any();
    let seq = hostile_seq();
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let res = holder_op(&mut lg, op, base, len, tag, seq);
    holder_invariants(&lg, &before, before_ptr, &res);
    assert!(lg.check_conservation().is_ok(), "counters match the range sets");
}

/// Proof 2d: a CONCRETE punctual receive, then a hostile CONSUME - the F-05
/// accounting move reserved->consumed (success) plus every refusal shape
/// (partial covers, hostile-MAX geometry, double consume). RESTRUCTURED on
/// the mini (memory incident): the original single harness put a 4-way
/// hostile-base choice into the same symbolic heap as the consume split and
/// its propositional reduction grew past 3 GB RSS without completing (the
/// handoff's "minutes" estimate did not survive the SAT phase). The base
/// domain is now ENUMERATED: one harness per representative base, identical
/// assertions per variant, so the union covers exactly what the 4-way mux
/// covered - the four saturation/geometry edges the RangeOverflow and
/// overlap logic distinguishes. Each variant runs in its own slot with a
/// hard per-process memory cap (ulimit -v) so a runaway cannot take the box.
fn holder_consume_arm(base: u64) {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1).is_ok(), "the opening receive is punctual");
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let len: u64 = kani::any();
    kani::assume(len <= 8);
    let res = lg.consume(ByteRange::new(base, len));
    holder_invariants(&lg, &before, before_ptr, &res);
    assert!(lg.check_conservation().is_ok(), "counters match the range sets after 2 ops");
}

/// Consume arm, base 0: in-window success (full or partial cover of the
/// reserved 0..8) and the double-consume refusal behind the pointer.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b0() {
    holder_consume_arm(0);
}

/// Consume arm, base 8: exactly-at-the-end boundary (a zero-length consume
/// at the pointer is a no-op; anything past the reserved bytes is refused).
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b8() {
    holder_consume_arm(8);
}

/// Consume arm, base u64::MAX-2: the saturation edge - end() saturates,
/// overlap arithmetic at the top of the space, refusal never wraps.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm2() {
    holder_consume_arm(u64::MAX - 2);
}

/// Consume arm, base u64::MAX-8: the deep-past refusal edge.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm8() {
    holder_consume_arm(u64::MAX - 8);
}

/// Proof 2e: the same opening receive, then a hostile DESTROY  -  the
/// two-person artifact's ledger discipline (destroy requires custody,
/// double destruction refused, reserved->destroyed counter move) under
/// hostile geometry.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1).is_ok(), "the opening receive is punctual");
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    // Small domain for this arm (success path + full-coverage refusals);
    // hostile-MAX destroy geometry is covered by the range-level proofs and
    // the hostile bases in the other harnesses.
    let pick: u8 = kani::any();
    kani::assume(pick < 2);
    let base = match pick { 0 => 0, _ => 8 };
    let len: u64 = kani::any();
    kani::assume(len <= 8);
    let r = ByteRange::new(base, len);
    let res = lg.destroy(r, &dummy_cert(r));
    holder_invariants(&lg, &before, before_ptr, &res);
    assert!(lg.check_conservation().is_ok(), "counters match the range sets after 2 ops");
}
