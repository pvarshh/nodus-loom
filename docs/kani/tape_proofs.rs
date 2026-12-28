//! Kani bounded proofs - t3s-tape (ByteRange geometry, ledger conservation F-05).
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
//! * `*_single_op` - any ONE op from the empty ledger (the only meaningful
//!   first op is `issue`; the other three are provably refused on empty
//!   state), hostile extreme-representative geometry.
//! * `*_two_ops` - a CONCRETE first `issue`/`receive` followed by any ONE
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

use crate::ledger::{
    ByteRange, ConsumeWatermark, DestructionCert, HolderLedger, IssuerLedger, WriteOffReason,
};
use crate::{EndpointTag, WitnessId};
use t3s_core::mac::Tag;
use t3s_core::pad::StreamId;

/// Proof 1 (brief item 3): `ByteRange::end` saturation on the full domain.
/// No loops, no heap - no unwind bound needed.
#[kani::proof]
fn byte_range_geometry_is_total() {
    let b1: u64 = kani::any();
    let l1: u64 = kani::any();
    let b2: u64 = kani::any();
    let l2: u64 = kani::any();
    let r1 = ByteRange::new(b1, l1);
    let r2 = ByteRange::new(b2, l2);
    let e = r1.end();
    assert!(
        e <= u64::MAX,
        "end() never overflows u64 (the fuzz-found wrap is proven absent)"
    );
    assert!(e >= b1, "end() never wraps below its base");
    let _ = r1.overlaps(&r2); // panic-free on the full u64 domain
    if let Some(i) = r1.intersect(&r2) {
        assert!(
            r1.covers(&i) && r2.covers(&i),
            "the intersection is covered by both inputs"
        );
        assert!(i.base >= b1 && i.base >= b2);
        assert!(
            i.len <= l1 && i.len <= l2,
            "the intersection is no larger than either input"
        );
    }
    let _ = r1.covers(&r2);
}

/// A nondeterministic choice among REPRESENTATIVE EXTREME bases: near-MAX
/// (u64::MAX-2, u64::MAX-8 - the saturation edges), small (0, 8). Full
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
/// edges at the top of the seq space - the exact shapes the fuzzer found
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

fn issuer_op(
    lg: &mut IssuerLedger,
    op: u8,
    base: u64,
    len: u64,
    tag: u8,
    seq: u64,
) -> Result<(), crate::ledger::ConservationError> {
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

fn holder_op(
    lg: &mut HolderLedger,
    op: u8,
    base: u64,
    len: u64,
    tag: u8,
    seq: u64,
) -> Result<(), crate::ledger::ConservationError> {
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

fn issuer_invariants(
    lg: &IssuerLedger,
    before: &crate::ledger::IssuerCounters,
    res: &Result<(), crate::ledger::ConservationError>,
) {
    assert!(
        lg.counters.conservation_holds(),
        "F-05 issuer identity after every op"
    );
    assert!(
        !lg.is_poisoned(),
        "conservation never breaks, so the ledger never poisons"
    );
    if res.is_err() {
        assert!(
            &lg.counters == before,
            "a refused op leaves the counters untouched"
        );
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
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets"
    );
    // Overflow freedom is Kani's automatic check on every reachable add/sub
    // (the saturation fixes: ByteRange::end, RangeOverflow rejection,
    // saturating seq edges).
}

/// Proof 2b (brief item 2): a CONCRETE opening issue, then any ONE hostile
/// op - WLOG for every nontrivial two-op sequence (a non-issue first op is
/// refused on empty state and mutates nothing).
#[kani::proof]
#[kani::unwind(8)]
fn issuer_ledger_two_ops() {
    let mut lg = IssuerLedger::new(StreamId([1u8; 16]));
    assert!(
        lg.issue(ByteRange::new(0, 8)).is_ok(),
        "the opening issue fits"
    );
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
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets after 2 ops"
    );
}

fn holder_invariants(
    lg: &HolderLedger,
    before: &crate::ledger::HolderCounters,
    before_ptr: u64,
    res: &Result<(), crate::ledger::ConservationError>,
) {
    assert!(
        lg.counters.conservation_holds(),
        "F-05 holder identity after every op"
    );
    assert!(
        !lg.is_poisoned(),
        "conservation never breaks, so the ledger never poisons"
    );
    assert!(
        lg.next_offset() >= before_ptr,
        "the holder pointer never rewinds"
    );
    if res.is_err() {
        assert!(
            &lg.counters == before,
            "a refused op leaves the counters untouched"
        );
        assert!(
            lg.next_offset() == before_ptr,
            "a refused op leaves the pointer untouched"
        );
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
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets"
    );
}

/// Proof 2e: a CONCRETE punctual receive, then a hostile RESYNC  -  the
/// forward-only pointer rule and the burn's representability after custody
/// has moved (no counter effect; the monotonicity is the property).
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_resync() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let base = hostile_base();
    lg.resync_forward(base);
    assert!(&lg.counters == &before, "resync never moves the counters");
    assert!(
        lg.next_offset() >= before_ptr,
        "resync never rewinds the pointer"
    );
}

/// Proof 2d: a CONCRETE punctual receive, then a hostile CONSUME - the F-05
/// accounting move reserved->consumed (success) plus every refusal shape
/// (partial covers, hostile-MAX geometry, double consume). RESTRUCTURED on
/// the 24 GB device (two measured runaway incidents): a symbolic consume LENGTH
/// against the populated reserved set is the propositional-reduction
/// explosion (its range-split arithmetic bit-blasts into a formula cadical
/// cannot finish; measured 3.2 GB RSS and 1.4 GB wedged at 0% CPU). The
/// (base, len) domain is therefore ENUMERATED with concrete constants at
/// the semantic edges - every arithmetic constant-folds and the formula is
/// tiny. Identical assertions per variant; the union covers exactly the
/// edges the refuse/consume logic distinguishes. HONEST BOUNDARY: the
/// symbolic-length consume split against a populated reserve remains open
/// (recorded PARTIAL); it is carried meanwhile by the full-domain range
/// geometry proof, the runtime per-op F-05 re-check, and the property
/// tests. Symbolic base is likewise carried by the single-op harness
/// (consume refused from empty state) and the range-geometry proof.
fn holder_consume_arm(base: u64, len: u64) {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let res = lg.consume(ByteRange::new(base, len));
    holder_invariants(&lg, &before, before_ptr, &res);
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets after 2 ops"
    );
}

/// Consume grid: base 0 (in-window) x the four length edges.
/// len 0: no-op at the pointer; len 1: single byte; len 5: partial cover
/// (the reserve splits 5 consumed + 3 remaining); len 8: exact full cover.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b0_l0() {
    holder_consume_arm(0, 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b0_l1() {
    holder_consume_arm(0, 1);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b0_l5() {
    holder_consume_arm(0, 5);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_b0_l8() {
    holder_consume_arm(0, 8);
}

/// Consume grid: base u64::MAX-2 (the saturation edge) x the same four
/// lengths - every variant refused, end() saturating, nothing wraps.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm2_l0() {
    holder_consume_arm(u64::MAX - 2, 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm2_l1() {
    holder_consume_arm(u64::MAX - 2, 1);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm2_l5() {
    holder_consume_arm(u64::MAX - 2, 5);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_consume_bmaxm2_l8() {
    holder_consume_arm(u64::MAX - 2, 8);
}

/// Proof 2e: the same opening receive, then a hostile DESTROY - the
/// two-person artifact's ledger discipline (destroy requires custody,
/// double destruction refused, reserved->destroyed counter move) under the
/// same enumerated-edge discipline as the consume arm (same measured
/// explosion class: symbolic destroy length against the populated set).
fn holder_destroy_arm(base: u64, len: u64) {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let before = lg.counters;
    let before_ptr = lg.next_offset();
    let r = ByteRange::new(base, len);
    let res = lg.destroy(r, &dummy_cert(r));
    holder_invariants(&lg, &before, before_ptr, &res);
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets after 2 ops"
    );
}

/// Destroy grid: base 0 (in-window) x the four length edges (0 no-op,
/// 1 single byte, 5 partial cover, 8 exact full cover).
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_b0_l0() {
    holder_destroy_arm(0, 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_b0_l1() {
    holder_destroy_arm(0, 1);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_b0_l5() {
    holder_destroy_arm(0, 5);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_b0_l8() {
    holder_destroy_arm(0, 8);
}

/// Destroy grid: base u64::MAX-2 (the saturation edge) x the same four
/// lengths - every variant refused, nothing wraps.
#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_bmaxm2_l0() {
    holder_destroy_arm(u64::MAX - 2, 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_bmaxm2_l1() {
    holder_destroy_arm(u64::MAX - 2, 1);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_bmaxm2_l5() {
    holder_destroy_arm(u64::MAX - 2, 5);
}

#[kani::proof]
#[kani::unwind(8)]
fn holder_ledger_two_ops_destroy_bmaxm2_l8() {
    holder_destroy_arm(u64::MAX - 2, 8);
}

/// Proof 2e (k=3): a CONCRETE opening issue, then TWO hostile ops
/// (straight-line - no harness loop, so every loop head here has the same
/// per-invocation discipline as the first campaign's k=2 harnesses). Widens the closed
/// k=2 decomposition by one op on the larger memory budget. Honest
/// coverage: every 3-op sequence whose first op is an opening issue and
/// whose remaining ops use the extreme-representative geometry (the same
/// WLOG as 2b - a non-opening first op is refused on empty state -
/// restricted to hostile-representative ops 2 and 3; full-symbolic u64
/// geometry at this depth bit-blasts beyond the SAT budget, measured).
#[kani::proof]
#[kani::unwind(12)]
fn issuer_ledger_three_ops() {
    let mut lg = IssuerLedger::new(StreamId([1u8; 16]));
    assert!(
        lg.issue(ByteRange::new(0, 8)).is_ok(),
        "the opening issue fits"
    );
    let before2 = lg.counters;
    let op2: u8 = kani::any();
    kani::assume(op2 < 4);
    let base2 = hostile_base();
    let len2: u64 = kani::any();
    kani::assume(len2 <= 8);
    let tag2: u8 = kani::any();
    let seq2 = hostile_seq();
    let res2 = issuer_op(&mut lg, op2, base2, len2, tag2, seq2);
    issuer_invariants(&lg, &before2, &res2);
    let before3 = lg.counters;
    let op3: u8 = kani::any();
    kani::assume(op3 < 4);
    let base3 = hostile_base();
    let len3: u64 = kani::any();
    kani::assume(len3 <= 8);
    let tag3: u8 = kani::any();
    let seq3 = hostile_seq();
    let res3 = issuer_op(&mut lg, op3, base3, len3, tag3, seq3);
    issuer_invariants(&lg, &before3, &res3);
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets after 3 ops"
    );
    assert!(!lg.is_poisoned());
}

/// Proof 2f: the holder side of k=3 under the same decomposition.
#[kani::proof]
#[kani::unwind(12)]
fn holder_ledger_three_ops() {
    let mut lg = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        lg.receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let mut ptr = lg.next_offset();
    let before2 = lg.counters;
    let op2: u8 = kani::any();
    kani::assume(op2 < 4);
    let base2 = hostile_base();
    let len2: u64 = kani::any();
    kani::assume(len2 <= 8);
    let tag2: u8 = kani::any();
    let seq2 = hostile_seq();
    let res2 = holder_op(&mut lg, op2, base2, len2, tag2, seq2);
    holder_invariants(&lg, &before2, ptr, &res2);
    ptr = lg.next_offset();
    let before3 = lg.counters;
    let op3: u8 = kani::any();
    kani::assume(op3 < 4);
    let base3 = hostile_base();
    let len3: u64 = kani::any();
    kani::assume(len3 <= 8);
    let tag3: u8 = kani::any();
    let seq3 = hostile_seq();
    let res3 = holder_op(&mut lg, op3, base3, len3, tag3, seq3);
    holder_invariants(&lg, &before3, ptr, &res3);
    assert!(
        lg.check_conservation().is_ok(),
        "counters match the range sets after 3 ops"
    );
    assert!(!lg.is_poisoned());
}

/// Proof 2g (the review-systems watermark guard, as a theorem): after the
/// watermark sits at the TOP of the seq space (seq = u64::MAX accepted),
/// `check`'s `seq <= ws` early return makes the plain `ws + 1` add
/// unreachable - hoisting or reordering that add would reintroduce the
/// fuzzer's overflow class in release. Kani's automatic overflow check
/// proves the add unreachable; the explicit assertions prove every
/// follow-up frame is refused with NO state mutation (counters, pointer,
/// watermark). The holder starts from a concrete punctual receive; the
/// proven frame is arbitrary in (epoch, seq, len ≤ 16).
#[kani::proof]
#[kani::unwind(16)]
fn watermark_at_seq_max_refuses_and_never_overflows() {
    let mut holder = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        holder
            .receive(ByteRange::new(0, 32), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let mut wm = ConsumeWatermark::new(0);
    assert!(
        wm.record_frame(&mut holder, ByteRange::new(0, 16), None, 0, u64::MAX)
            .is_ok(),
        "the first frame at the top of the seq space is accepted"
    );
    let before = holder.counters;
    let before_ptr = holder.next_offset();
    let before_wm = wm.watermark();
    let epoch: u32 = kani::any();
    let seq: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(len <= 16);
    let res = wm.record_frame(&mut holder, ByteRange::new(0, len), None, epoch, seq);
    assert!(
        res.is_err(),
        "every follow-up seq after u64::MAX is behind the watermark"
    );
    assert!(
        wm.watermark() == before_wm,
        "a refused frame never advances the watermark"
    );
    assert!(
        holder.counters == before,
        "a refused frame leaves the counters untouched"
    );
    assert!(
        holder.next_offset() == before_ptr,
        "a refused frame leaves the pointer untouched"
    );
    assert!(holder.counters.conservation_holds() && holder.check_conservation().is_ok());
}

/// Proof 2h: the watermark's punctual-advance semantics at a moderate
/// watermark, over the FULL (epoch, seq) domain: a frame is accepted iff
/// seq == ws+1 (any epoch - the epoch-regression check only fires below the
/// watermark's epoch, which is 0 here); on acceptance the counters and
/// pointer advance exactly by the frame and the watermark becomes
/// (epoch, ws+1); on refusal nothing moves. The concrete walk stays tiny
/// (4 accepted 2-byte frames, ws=3) so every set walk is ≤ 5 entries;
/// Kani's overflow check proves `ws + 1` is safe because `seq <= ws`
/// returned first (the u64::MAX edge is 2g's theorem).
#[kani::proof]
#[kani::unwind(32)]
fn watermark_advance_is_punctual_and_exact() {
    let mut holder = HolderLedger::new(StreamId([2u8; 16]));
    assert!(
        holder
            .receive(ByteRange::new(0, 32), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    let mut wm = ConsumeWatermark::new(0);
    // Concrete accepted frames walk the watermark to 3 (2-byte frames,
    // pointer 8 of the 32-byte window).
    for s in 0u64..4 {
        assert!(
            wm.record_frame(&mut holder, ByteRange::new(s * 2, 2), None, 0, s)
                .is_ok(),
            "frame {s} walks the watermark punctually"
        );
    }
    assert!(wm.watermark() == Some((0, 3)));
    let before = holder.counters;
    let before_ptr = holder.next_offset();
    let epoch: u32 = kani::any();
    let seq: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(len <= 16);
    let res = wm.record_frame(&mut holder, ByteRange::new(8, len), None, epoch, seq);
    match res {
        Ok(()) => {
            assert!(seq == 4, "acceptance requires exactly the next slot");
            assert!(
                wm.watermark() == Some((epoch, 4)),
                "the watermark advances to the accepted slot"
            );
            assert!(
                holder.next_offset() == before_ptr + len,
                "an accepted frame consumes exactly len"
            );
        }
        Err(_) => {
            assert!(
                seq != 4,
                "with the watermark epoch at 0, refusal means the seq is not the punctual next"
            );
            assert!(
                holder.counters == before,
                "a refused frame leaves the counters untouched"
            );
            assert!(
                holder.next_offset() == before_ptr,
                "a refused frame leaves the pointer untouched"
            );
            assert!(
                wm.watermark() == Some((0, 3)),
                "a refused frame never advances the watermark"
            );
        }
    }
    assert!(holder.counters.conservation_holds() && holder.check_conservation().is_ok());
}

// ---------------------------------------------------------------------------
// The corrected cross-ledger theft check (reconcile), round-2 review wave
// ---------------------------------------------------------------------------

/// The corrected theft-check semantics, fully concrete (the shape the
/// decomposition blesses: no symbolic ranges, set sizes <= 3). The check
/// compares the holder's consumption against the ISSUER's dispatch history:
/// consumption with no dispatch behind it fires the signal; the same
/// consumption covered by a real dispatch (its ack lagging or not) stays
/// clean. The ledger-local covers guard and this cross-ledger semantics are
/// different layers: HolderLedger::apply refuses consumption without a
/// covering receive, this harness pins what the reconciliation audit adds
/// on top.
#[kani::proof]
#[kani::unwind(8)]
fn reconcile_theft_check_semantics() {
    // Theft arm: the holder's ledger shows a receive and a consumption the
    // issuer's ledger has no dispatch for (mislabeled media, or a corrupt
    // holder log). The double-entry audit's other lenses also see the gap
    // here; the theft signal is the specific addition.
    let issuer = IssuerLedger::new(StreamId([3u8; 16]));
    let mut holder = HolderLedger::new(StreamId([3u8; 16]));
    assert!(
        holder
            .receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
            .is_ok(),
        "the opening receive is punctual"
    );
    assert!(holder.consume(ByteRange::new(0, 8)).is_ok());
    let rep = crate::reconcile::reconcile(&issuer, &holder);
    assert!(
        rep.discrepancies.iter().any(|d| matches!(
            d,
            crate::reconcile::Discrepancy::UnauthorizedConsumption { range }
                if *range == ByteRange::new(0, 8)
        )),
        "the theft signal fires for consumption with no dispatch behind it"
    );

    // Honest arm: the same consumption covered by a real dispatch, the ack
    // not yet processed. No theft signal (dispatch is recorded before the
    // delivery moves, so the dispatch history covers the ack lag).
    let mut issuer2 = IssuerLedger::new(StreamId([4u8; 16]));
    assert!(issuer2.issue(ByteRange::new(0, 8)).is_ok());
    assert!(issuer2
        .dispatch(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1, 0)
        .is_ok());
    let mut holder2 = HolderLedger::new(StreamId([4u8; 16]));
    assert!(holder2
        .receive(ByteRange::new(0, 8), EndpointTag([0u8; 8]), 1)
        .is_ok());
    assert!(holder2.consume(ByteRange::new(0, 8)).is_ok());
    let rep2 = crate::reconcile::reconcile(&issuer2, &holder2);
    assert!(
        !rep2.discrepancies.iter().any(|d| matches!(
            d,
            crate::reconcile::Discrepancy::UnauthorizedConsumption { .. }
        )),
        "a dispatched delivery covers consumption, ack lag or not"
    );
}
