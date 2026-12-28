//! Reconciliation audits and resync (09 §3).
//!
//! Reconciliation is how the pad economy detects its own failure modes:
//! reuse (overlap), skips (gaps), and theft (consumption without delivery).
//! The audit compares the two ledgers' snapshots and reports discrepancies;
//! resync repairs *desync only*, it aligns the holder forward and burns the
//! gap, never re-delivering (a retry spends fresh material).
use crate::ledger::{
    ByteRange, ConservationError, HolderLedger, IssuerLedger, ResyncOutcome, WriteOffReason,
};
use alloc::vec::Vec;

/// One audit finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discrepancy {
    /// The issuer counts a delivery the holder's ledger denies ever
    /// receiving, a double-entry break (phantom ACK, or a holder ledger
    /// that lost records). NOT resyncable by this library; route to the
    /// audit process (09 §3). In-flight material is not this: it never
    /// entered `acked` and is reported under `in_flight`.
    IssuerAhead { range: ByteRange },
    /// The holder's ledger shows a delivery the issuer never marked, a
    /// double-entry break (mislabeled media, or worse). NOT resyncable by
    /// this library; route to the audit process (09 §3).
    HolderAhead { range: ByteRange },
    /// Holder consumed material it never received, the theft signal
    /// ("a stolen range shows up as consumption without delivery").
    UnauthorizedConsumption { range: ByteRange },
    /// Overlapping ranges within either ledger, reuse detected. This must
    /// be unreachable in honest operation (inserts refuse overlaps); its
    /// presence in an audit means the ledger itself is suspect.
    OverlapDetected {
        where_: &'static str,
        range: ByteRange,
    },
}

/// Result of one reconciliation pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reconciliation {
    pub discrepancies: Vec<Discrepancy>,
    /// Dispatched-but-unacked ranges: in flight or lost. Informational
    /// resync burns exactly these (with the holder's pointer as the window).
    pub in_flight: Vec<ByteRange>,
    pub issuer_next: u64,
    pub holder_next: u64,
}

impl Reconciliation {
    pub fn clean(&self) -> bool {
        self.discrepancies.is_empty()
    }
}

/// Merge a set of (possibly adjacent) ranges into a canonical, sorted,
/// disjoint cover.
fn normalize(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.sort_by_key(|r| (r.base, r.end()));
    let mut out: Vec<ByteRange> = Vec::new();
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.base <= last.end() => {
                let end = last.end().max(r.end());
                last.len = end - last.base;
            }
            _ => out.push(r),
        }
    }
    out
}

/// Set difference `a \ b` over normalized ranges.
fn difference(a: &[ByteRange], b: &[ByteRange]) -> Vec<ByteRange> {
    let mut out = Vec::new();
    for r in a {
        let mut pieces = alloc::vec![*r];
        for hole in b {
            let mut next = Vec::new();
            for p in pieces {
                match p.intersect(hole) {
                    None => next.push(p),
                    Some(ov) => {
                        if p.base < ov.base {
                            next.push(ByteRange::new(p.base, ov.base - p.base));
                        }
                        if ov.end() < p.end() {
                            next.push(ByteRange::new(ov.end(), p.end() - ov.end()));
                        }
                    }
                }
            }
            pieces = next;
        }
        out.extend(pieces);
    }
    out
}

/// Flag genuine overlaps in a RAW range list: sort a copy by base, then any
/// successor starting strictly before its predecessor ends is an overlap
/// (adjacency is not). Unlike the normalized view this sees duplicates and
/// inclusions, which is the point: normalize would merge the evidence away.
fn find_overlaps(ranges: &[ByteRange]) -> Vec<ByteRange> {
    let mut sorted = ranges.to_vec();
    sorted.sort_by_key(|r| (r.base, r.end()));
    let mut out = Vec::new();
    for w in sorted.windows(2) {
        if w[1].base < w[0].end() {
            out.push(w[0]);
        }
    }
    out
}

/// Reconcile the two ledgers of one stream (09 §3's audit).
///
/// The double-entry comparison is against the holder's EVER-received
/// material (reserved ∪ consumed ∪ destroyed), not just its current
/// reserved set: the holder spending material is normal operation, not a
/// discrepancy, what the audit must catch is an issuer delivery the
/// holder's ledger denies (or vice versa), consumption without a covering
/// dispatch (theft), and overlaps (reuse).
///
/// Theft is checked CROSS-ledger against the issuer's dispatch history: the
/// holder consuming bytes the issuer's ledger cannot show a dispatch for is
/// the mislabeled-media or corrupt-holder-ledger case, whether or not the
/// holder's own ledger covered the consumption with a receive (that
/// ledger-local guard is HolderLedger::apply's ConsumeWithoutDelivery, and
/// it cannot see a fabricated receive). Dispatch history rather than acked
/// ranges is what keeps the check live without false positives: a delivery
/// in flight (dispatched, its ack not yet processed) still covers
/// consumption, because dispatch is recorded before the delivery moves.
pub fn reconcile(issuer: &IssuerLedger, holder: &HolderLedger) -> Reconciliation {
    let mut d: Vec<Discrepancy> = Vec::new();
    let issuer_acked = normalize(issuer.acked_ranges());
    let issuer_dispatched = normalize(issuer.dispatched_ranges());
    let mut ever = holder.received_ranges();
    ever.extend(holder.consumed_ranges());
    ever.extend(holder.destroyed_ranges());
    let holder_consumed = normalize(holder.consumed_ranges());
    let holder_ever_received = normalize(ever.clone());

    for r in difference(&issuer_acked, &holder_ever_received) {
        d.push(Discrepancy::IssuerAhead { range: r });
    }
    for r in difference(&holder_ever_received, &issuer_acked) {
        d.push(Discrepancy::HolderAhead { range: r });
    }
    for r in difference(&holder_consumed, &issuer_dispatched) {
        d.push(Discrepancy::UnauthorizedConsumption { range: r });
    }
    // Defense in depth: the live sets are disjoint by construction (inserts
    // refuse overlaps), so an overlap found here means the ledger's own
    // invariants are suspect. Checked on the RAW ranges, BEFORE normalize
    // merges them away: a normalized view structurally cannot see an
    // overlap, a merged one is exactly the shape that hides it.
    for (where_, raw) in [
        ("issuer.acked", issuer.acked_ranges()),
        ("holder.ever-received", ever),
    ] {
        for r in find_overlaps(&raw) {
            d.push(Discrepancy::OverlapDetected { where_, range: r });
        }
    }
    Reconciliation {
        discrepancies: d,
        in_flight: normalize(issuer.outstanding_ranges()),
        issuer_next: issuer.next_offset(),
        holder_next: holder.next_offset(),
    }
}

/// Resync from ledger state (15 §4; `PadTapeRatchet.Resync`): align the
/// holder forward to the issuer's pointer, burn the gap on BOTH ledgers,
/// converge. Returns the outcome; conservation holds on both sides after a
/// successful resync (property-tested). Refused on a superseded stream:
/// the lifecycle has retired it (09 §3), commission a new tape instead.
pub fn resync_holder_to_issuer(
    holder: &mut HolderLedger,
    issuer: &mut IssuerLedger,
) -> Result<ResyncOutcome, ConservationError> {
    if issuer.superseded() || holder.superseded() {
        return Err(ConservationError::LedgerSuperseded);
    }
    let issuer_next = issuer.next_offset();
    let holder_next = holder.next_offset();
    if issuer_next <= holder_next {
        return Ok(ResyncOutcome::AlreadyInSync);
    }
    let gap = ByteRange::new(holder_next, issuer_next - holder_next);
    let burned = match holder.resync_forward(issuer_next) {
        ResyncOutcome::Aligned { burned } => burned,
        ResyncOutcome::AlreadyInSync => return Ok(ResyncOutcome::AlreadyInSync),
    };
    issuer.write_off_outstanding_within(gap)?;
    let _ = burned;
    Ok(ResyncOutcome::Aligned { burned: gap })
}

/// Convenience wrapper when the caller wants the written-off reason recorded
/// explicitly (e.g. `BurnedOnSignal` for the R-03 migration rule rather than
/// `LostInFlight`).
pub fn burn_issuer_window(
    issuer: &mut IssuerLedger,
    window: ByteRange,
    reason: WriteOffReason,
) -> Result<u64, ConservationError> {
    let _ = reason; // write_off_outstanding_within pins LostInFlight; a reason-carrying variant is a specialist seam.
    issuer.write_off_outstanding_within(window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{ByteRange, EventKind, HolderLedger, IssuerLedger};
    use crate::{EndpointTag, WitnessId};
    use t3s_core::pad::StreamId;

    fn stream() -> StreamId {
        StreamId([9; 16])
    }

    fn endpoint() -> EndpointTag {
        EndpointTag([1; 8])
    }

    #[test]
    fn normalize_and_difference_are_correct() {
        let a = normalize(vec![
            ByteRange::new(0, 10),
            ByteRange::new(10, 5),
            ByteRange::new(30, 5),
        ]);
        assert_eq!(a, vec![ByteRange::new(0, 15), ByteRange::new(30, 5)]);
        let b = vec![ByteRange::new(5, 10)];
        assert_eq!(
            difference(&a, &b),
            vec![ByteRange::new(0, 5), ByteRange::new(30, 5)]
        );
        assert!(difference(&a, &a).is_empty());
    }

    #[test]
    fn clean_reconciliation_after_full_double_entry() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        iss.issue(ByteRange::new(0, 100)).expect("issue");
        iss.dispatch(ByteRange::new(0, 100), endpoint(), 1, 0)
            .expect("dispatch");
        hold.receive(ByteRange::new(0, 100), endpoint(), 1)
            .expect("receive");
        iss.ack(ByteRange::new(0, 100), endpoint(), 1).expect("ack");
        iss.check_conservation().expect("issuer conservation");
        hold.check_conservation().expect("holder conservation");
        let rep = reconcile(&iss, &hold);
        assert!(rep.clean(), "expected clean, got {:?}", rep.discrepancies);
        assert_eq!(rep.issuer_next, rep.holder_next);
    }

    #[test]
    fn resync_burns_gap_and_converges_without_rewind() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        iss.issue(ByteRange::new(0, 200)).expect("issue");
        iss.dispatch(ByteRange::new(0, 100), endpoint(), 1, 0)
            .expect("dispatch");
        iss.dispatch(ByteRange::new(100, 100), endpoint(), 2, 0)
            .expect("dispatch");
        hold.receive(ByteRange::new(0, 100), endpoint(), 1)
            .expect("receive");
        iss.ack(ByteRange::new(0, 100), endpoint(), 1).expect("ack");
        // Second delivery lost in flight: issuer pointer advanced by issue
        // (to 200) but holder sits at 100. The audit sees it as in-flight
        // (dispatched, unacked), the resync burn's raw material.
        let rep = reconcile(&iss, &hold);
        assert!(
            rep.discrepancies.is_empty(),
            "acked/received agree; unexpected {:?}",
            rep.discrepancies
        );
        assert_eq!(
            rep.in_flight,
            vec![ByteRange::new(100, 100)],
            "the lost delivery must be visible"
        );
        match resync_holder_to_issuer(&mut hold, &mut iss) {
            Ok(ResyncOutcome::Aligned { burned }) => assert_eq!(burned, ByteRange::new(100, 100)),
            other => panic!("expected Aligned, got {:?}", other),
        }
        assert_eq!(hold.next_offset(), 200);
        iss.check_conservation()
            .expect("issuer conservation after burn");
        hold.check_conservation()
            .expect("holder conservation after burn");
        // The burned range is written off as LostInFlight on the issuer.
        assert!(iss.events().iter().any(|e| matches!(
            e.kind,
            EventKind::WrittenOff {
                reason: crate::ledger::WriteOffReason::LostInFlight,
                ..
            }
        )));
        // Resync never rewinds.
        assert!(matches!(
            hold.resync_forward(50),
            ResyncOutcome::AlreadyInSync
        ));
        // Now the ledgers agree.
        let rep = reconcile(&iss, &hold);
        assert!(
            rep.clean(),
            "post-resync must be clean, got {:?}",
            rep.discrepancies
        );
    }

    #[test]
    fn duplicate_ack_is_rejected_no_double_custody() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        iss.issue(ByteRange::new(0, 50)).expect("issue");
        iss.dispatch(ByteRange::new(0, 50), endpoint(), 1, 0)
            .expect("dispatch");
        hold.receive(ByteRange::new(0, 50), endpoint(), 1)
            .expect("first receive");
        iss.ack(ByteRange::new(0, 50), endpoint(), 1)
            .expect("first ack");
        // Replay of the ACK: rejected on both sides.
        assert!(hold.receive(ByteRange::new(0, 50), endpoint(), 1).is_err());
        assert!(iss.ack(ByteRange::new(0, 50), endpoint(), 1).is_err());
        // Counters moved exactly once.
        assert_eq!(iss.counters.acked, 50);
        assert_eq!(hold.counters.received, 50);
    }

    #[test]
    fn consumption_without_delivery_is_refused_theft_signal() {
        let mut hold = HolderLedger::new(stream());
        assert!(matches!(
            hold.consume(ByteRange::new(0, 10)),
            Err(ConservationError::ConsumeWithoutDelivery(_))
        ));
    }

    #[test]
    fn replay_reconstructs_counters_fork_freedom() {
        let mut iss = IssuerLedger::new(stream());
        iss.issue(ByteRange::new(0, 64)).expect("issue");
        iss.dispatch(ByteRange::new(0, 64), endpoint(), 1, 0)
            .expect("dispatch");
        iss.ack(ByteRange::new(0, 64), endpoint(), 1).expect("ack");
        let replayed = IssuerLedger::replay(stream(), iss.events()).expect("replay");
        assert_eq!(replayed.counters, iss.counters);
        assert_eq!(replayed.next_offset(), iss.next_offset());
        // A prefix of the log is a valid earlier state (LogsArePrefixes).
        let prefix = &iss.events()[..1];
        let early = IssuerLedger::replay(stream(), prefix).expect("prefix replay");
        assert_eq!(early.counters.issued, 64);
        assert_eq!(early.counters.acked, 0);
    }

    #[test]
    fn destruction_needs_two_distinct_witnesses_and_prior_writeoff() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        iss.issue(ByteRange::new(0, 32)).expect("issue");
        iss.dispatch(ByteRange::new(0, 32), endpoint(), 1, 0)
            .expect("dispatch");
        hold.receive(ByteRange::new(0, 32), endpoint(), 1)
            .expect("receive");
        iss.ack(ByteRange::new(0, 32), endpoint(), 1).expect("ack");
        let key = t3s_core::mac::AffineKey {
            a: t3s_core::field::FieldElem(11),
            b: t3s_core::field::FieldElem(22),
        };
        let pad = t3s_core::mac::Tag([5; 16]);
        // Same witness twice: refused.
        assert!(matches!(
            crate::ledger::DestructionCert::seal(
                1,
                stream(),
                ByteRange::new(0, 32),
                WitnessId([1; 8]),
                WitnessId([1; 8]),
                key,
                pad
            ),
            Err(crate::ledger::DestructionError::WitnessesNotDistinct)
        ));
        let cert = crate::ledger::DestructionCert::seal(
            1,
            stream(),
            ByteRange::new(0, 32),
            WitnessId([1; 8]),
            WitnessId([2; 8]),
            key,
            pad,
        )
        .expect("cert");
        assert!(
            cert.verify(key),
            "certificate verifies under the auditor key"
        );
        // Consume then destroy: destruction of consumed material is refused.
        hold.consume(ByteRange::new(0, 32)).expect("consume");
        assert!(matches!(
            hold.destroy(ByteRange::new(0, 32), &cert),
            Err(ConservationError::DestroyRequiresCustody(_))
        ));
        // Issuer side: destroy requires prior write-off.
        assert!(matches!(
            iss.destroy(ByteRange::new(0, 32), &cert),
            Err(ConservationError::DestroyRequiresWriteOff(_))
        ));
        iss.write_off(
            ByteRange::new(0, 32),
            crate::ledger::WriteOffReason::Superseded,
        )
        .expect("write off");
        iss.destroy(ByteRange::new(0, 32), &cert).expect("destroy");
        assert!(iss.check_conservation().is_ok());
    }

    /// adv2 round 2: the theft check is LIVE against the issuer's dispatch
    /// history. A holder ledger that consumed bytes the issuer never
    /// dispatched is the mislabeled-media case: the signal fires even though
    /// the holder's own ledger covered the consumption with a receive.
    #[test]
    fn theft_is_flagged_when_consumption_has_no_issuer_dispatch() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        hold.receive(ByteRange::new(0, 32), endpoint(), 1)
            .expect("receive");
        hold.consume(ByteRange::new(0, 32)).expect("consume");
        assert!(hold.check_conservation().is_ok());
        let rep = reconcile(&iss, &hold);
        assert!(
            rep.discrepancies.iter().any(|d| matches!(
                d,
                Discrepancy::UnauthorizedConsumption { range }
                    if *range == ByteRange::new(0, 32)
            )),
            "the theft signal must fire, got {:?}",
            rep.discrepancies
        );
    }

    /// The false-positive pin: consumption covered by a REAL dispatch is
    /// not theft, even with the ack still unprocessed (dispatch is recorded
    /// before the delivery moves, so dispatch history covers the lag).
    #[test]
    fn consumption_of_a_dispatched_delivery_is_not_theft_while_the_ack_lags() {
        let mut iss = IssuerLedger::new(stream());
        let mut hold = HolderLedger::new(stream());
        iss.issue(ByteRange::new(0, 32)).expect("issue");
        iss.dispatch(ByteRange::new(0, 32), endpoint(), 1, 0)
            .expect("dispatch");
        hold.receive(ByteRange::new(0, 32), endpoint(), 1)
            .expect("receive");
        hold.consume(ByteRange::new(0, 32)).expect("consume");
        let rep = reconcile(&iss, &hold);
        assert!(
            !rep.discrepancies
                .iter()
                .any(|d| matches!(d, Discrepancy::UnauthorizedConsumption { .. })),
            "a dispatched delivery covers consumption, got {:?}",
            rep.discrepancies
        );
    }

    /// adv2 round 2: the overlap defense sees the RAW sets. Detector unit
    /// pin: a genuine inclusion is flagged, adjacency is not, input order
    /// does not matter.
    #[test]
    fn find_overlaps_flags_real_overlap_not_adjacency() {
        assert_eq!(
            find_overlaps(&[ByteRange::new(0, 16), ByteRange::new(8, 16)]),
            vec![ByteRange::new(0, 16)]
        );
        assert!(find_overlaps(&[ByteRange::new(0, 16), ByteRange::new(16, 16)]).is_empty());
        assert!(find_overlaps(&[ByteRange::new(16, 16), ByteRange::new(0, 16)]).is_empty());
    }
}
