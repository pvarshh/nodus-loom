//! Ledger types: append-only event logs plus derived conservation counters.
use crate::{EndpointTag, WitnessId};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use t3s_core::pad::StreamId;

/// A byte range of one pad stream. Ranges are the ledger's unit of account
/// (09 §3: "stream_id, bit ranges, timestamps, purpose, destination").
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct ByteRange {
    pub base: u64,
    pub len: u64,
}

impl ByteRange {
    pub fn new(base: u64, len: u64) -> ByteRange {
        ByteRange { base, len }
    }

    pub fn end(&self) -> u64 {
        self.base + self.len
    }

    pub fn overlaps(&self, other: &ByteRange) -> bool {
        self.base < other.end() && other.base < self.end()
    }

    /// The intersection, if any.
    pub fn intersect(&self, other: &ByteRange) -> Option<ByteRange> {
        let base = self.base.max(other.base);
        let end = self.end().min(other.end());
        (base < end).then(|| ByteRange::new(base, end - base))
    }

    /// `self ⊇ other`.
    pub fn covers(&self, other: &ByteRange) -> bool {
        self.base <= other.base && other.end() <= self.end()
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}..{})", self.base, self.end())
    }
}

/// Why a range was written off (lost, never consumed). `BurnedOnSignal`
/// encodes R-03's migration rule: on the T2-for-symmetric trigger or an
/// accepted announcement, un-consumed material delivered through unmasked
/// computational tunnels is assume-lost and is burned, not downgraded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteOffReason {
    LostInFlight,
    Superseded,
    BurnedOnSignal,
}

/// Identifier of a destruction certificate (payload in [`DestructionCert`]).
pub type DestructionCertId = u64;

/// One append-only ledger event. The log is the ledger of record; the
/// counters ([`IssuerCounters`]/[`HolderCounters`]) are derived caches that
/// replaying the log must reproduce exactly (fork-freedom test).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The issuer minted this range into existence (from certified media or
    /// a physics source). Accounting starts at certification (31: "ledger
    /// from birth").
    Issued { range: ByteRange },
    /// The issuer shipped the range to an endpoint. Custody does NOT move
    /// here (the `CustodyOnSend` diagnostic's exact lesson, CustodyLedger 6.D1).
    Dispatched { range: ByteRange, to: EndpointTag, seq: u64, epoch: u32 },
    /// The holder ACKed the delivery: custody moves NOW, on both ledgers
    /// (double entry). At most once per (range, seq) — NoDoubleCustody.
    DeliveryAcked { range: ByteRange, from: EndpointTag, seq: u64 },
    /// The holder consumed the range (it is gone; erase-after-consume).
    Consumed { range: ByteRange },
    /// The issuer or holder burned the range without consumption.
    WrittenOff { range: ByteRange, reason: WriteOffReason },
    /// The range was certified destroyed under two-person control.
    Destroyed { range: ByteRange, cert: DestructionCertId },
    /// A resync aligned this ledger forward to `aligned_to`, burning `burned`.
    Resynced { aligned_to: u64, burned: ByteRange },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEvent {
    pub kind: EventKind,
    /// Ledger-local sequence number (monotone, append-only).
    pub seq: u64,
}

/// Issuer-side derived counters. The conservation identity (F-05):
/// `issued == acked + outstanding + lost` where `lost = written_off`
/// (destroyed-without-ack ranges are written off first — destruction
/// requires either consumption or a write-off).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IssuerCounters {
    pub issued: u64,
    pub acked: u64,
    pub outstanding: u64,
    pub written_off: u64,
    pub destroyed: u64,
}

impl IssuerCounters {
    /// F-05's conservation identity, issuer form.
    pub fn conservation_holds(&self) -> bool {
        self.issued == self.acked + self.outstanding + self.written_off
    }
}

/// Holder-side derived counters. Conservation (F-05, holder form):
/// `received == consumed + reserved + destroyed_unconsumed`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HolderCounters {
    pub received: u64,
    pub consumed: u64,
    pub reserved: u64,
    pub destroyed: u64,
}

impl HolderCounters {
    pub fn conservation_holds(&self) -> bool {
        self.received == self.consumed + self.reserved + self.destroyed
    }
}

/// A destruction certificate (09 §3): burned ranges are certified destroyed,
/// the certificate is IT-authenticated (WC-MAC under the audit pad), and
/// two-person control is recorded as two distinct witnesses. The certificate
/// carries BOTH the one-time audit pad slice and the tag: the verifier holds
/// the same delivered pad stream, so possession of the pad is the audit
/// authority. Build only via [`DestructionCert::seal`], which enforces the
/// witness discipline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestructionCert {
    pub id: DestructionCertId,
    pub stream: StreamId,
    pub range: ByteRange,
    pub witness_a: WitnessId,
    pub witness_b: WitnessId,
    /// The one-time audit pad slice consumed for this certificate (the
    /// auditor's copy of the same delivered pad stream verifies with it).
    pub pad: t3s_core::mac::Tag,
    /// The WC tag over the canonical certificate bytes under `pad`.
    pub tag: t3s_core::mac::Tag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructionError {
    /// Two-person control violated: the same witness signed twice.
    WitnessesNotDistinct,
    /// The range being destroyed still has unburned, unaccounted custody —
    /// consume it or write it off first; destruction never paper-overs
    /// missing accounting.
    RangeStillActive,
}

impl DestructionCert {
    /// Canonical MAC input: stream id, range bounds, both witnesses.
    pub fn message_blocks(&self) -> Vec<t3s_core::field::FieldElem> {
        let mut bytes = Vec::with_capacity(16 + 16 + 16);
        bytes.extend_from_slice(&self.stream.0);
        bytes.extend_from_slice(&self.range.base.to_be_bytes());
        bytes.extend_from_slice(&self.range.len.to_be_bytes());
        bytes.extend_from_slice(&self.witness_a.0);
        bytes.extend_from_slice(&self.witness_b.0);
        t3s_core::mac::message_blocks(&bytes)
    }

    /// The only constructor: two-person control is enforced at creation.
    pub fn seal(
        id: DestructionCertId,
        stream: StreamId,
        range: ByteRange,
        witness_a: WitnessId,
        witness_b: WitnessId,
        audit_key: t3s_core::mac::AffineKey,
        audit_pad: t3s_core::mac::Tag,
    ) -> Result<DestructionCert, DestructionError> {
        if witness_a == witness_b {
            return Err(DestructionError::WitnessesNotDistinct);
        }
        let cert = DestructionCert {
            id,
            stream,
            range,
            witness_a,
            witness_b,
            pad: audit_pad,
            tag: audit_pad,
        };
        let tag = audit_key.sign_folded(&cert.message_blocks(), audit_pad);
        Ok(DestructionCert { tag, ..cert })
    }

    /// Verify against the auditor's key using the certificate's own recorded
    /// pad (the verifier holds the matching delivered pad stream).
    pub fn verify(&self, audit_key: t3s_core::mac::AffineKey) -> bool {
        let expected = audit_key.sign_folded(&self.message_blocks(), self.pad);
        t3s_core::mac::ct_eq(&expected.0, &self.tag.0)
    }
}

/// A set of non-overlapping byte ranges with proper subtraction (ledger
/// arithmetic must split ranges, not approximate with exact-match removal).
#[derive(Clone, Debug, Default)]
struct RangeSet(Vec<ByteRange>);

impl RangeSet {
    fn new() -> RangeSet {
        RangeSet(Vec::new())
    }

    /// Insert unless overlapping an existing range. Returns false on overlap —
    /// the structural NO-REUSE check at the ledger level.
    fn insert(&mut self, r: ByteRange) -> bool {
        if self.0.iter().any(|e| e.overlaps(&r)) {
            return false;
        }
        self.0.push(r);
        true
    }

    /// Some stored range fully covers `r`.
    fn covers(&self, r: &ByteRange) -> bool {
        self.0.iter().any(|e| e.covers(r))
    }

    /// Remove `r`, splitting any covering ranges into remainders.
    fn subtract(&mut self, r: ByteRange) {
        let mut out = Vec::new();
        for e in self.0.drain(..) {
            if !e.overlaps(&r) {
                out.push(e);
                continue;
            }
            if e.base < r.base {
                out.push(ByteRange::new(e.base, r.base - e.base));
            }
            if r.end() < e.end() {
                out.push(ByteRange::new(r.end(), e.end() - r.end()));
            }
        }
        self.0 = out;
    }

    fn total(&self) -> u64 {
        self.0.iter().map(|r| r.len).sum()
    }
}

/// Outcome of a holder-side resync (15 §4's halt-and-resync).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResyncOutcome {
    /// The holder pointer jumped forward to the issuer's; `burned` is the
    /// gap that is now assume-lost material (written off on the issuer side
    /// by the caller — `write_off_outstanding_within`).
    Aligned { burned: ByteRange },
    /// Pointers already agree (or the request was behind — a rewind, which
    /// is refused by returning this and touching nothing).
    AlreadyInSync,
}

/// The issuer-side ledger (09 §3's issuer pointer + events).
pub struct IssuerLedger {
    stream: StreamId,
    events: Vec<LedgerEvent>,
    event_seq: u64,
    pub counters: IssuerCounters,
    issued: RangeSet,
    acked: RangeSet,
    outstanding: RangeSet,
    written_off: RangeSet,
    /// Highest dispatched seq per endpoint (LedgerCoversDispatches).
    dispatch_seq: Vec<(EndpointTag, u64)>,
}

impl IssuerLedger {
    pub fn new(stream: StreamId) -> IssuerLedger {
        IssuerLedger {
            stream,
            events: Vec::new(),
            event_seq: 0,
            counters: IssuerCounters::default(),
            issued: RangeSet::new(),
            acked: RangeSet::new(),
            outstanding: RangeSet::new(),
            written_off: RangeSet::new(),
            dispatch_seq: Vec::new(),
        }
    }

    pub fn stream(&self) -> StreamId {
        self.stream
    }

    /// The issuer's next unissued offset (its ledger pointer, 09 §3). The
    /// high-water mark of issued material.
    pub fn next_offset(&self) -> u64 {
        self.issued.0.iter().map(|r| r.end()).max().unwrap_or(0)
    }

    /// Read-only snapshots for reconciliation audits.
    pub fn issued_ranges(&self) -> Vec<ByteRange> {
        self.issued.0.clone()
    }

    pub fn acked_ranges(&self) -> Vec<ByteRange> {
        self.acked.0.clone()
    }

    pub fn written_off_ranges(&self) -> Vec<ByteRange> {
        self.written_off.0.clone()
    }

    /// Dispatched-but-unacked ranges (in flight or lost — the resync burn's
    /// raw material).
    pub fn outstanding_ranges(&self) -> Vec<ByteRange> {
        self.outstanding.0.clone()
    }

    /// Write off every outstanding (dispatched, unacked) range intersecting
    /// `window` — the issuer side of a resync burn. Returns the bytes lost.
    pub fn write_off_outstanding_within(&mut self, window: ByteRange) -> Result<u64, ConservationError> {
        let targets: Vec<ByteRange> = self
            .outstanding
            .0
            .iter()
            .filter_map(|r| r.intersect(&window))
            .collect();
        let mut total = 0;
        for t in targets {
            self.write_off(t, WriteOffReason::LostInFlight)?;
            total += t.len;
        }
        Ok(total)
    }

    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    fn push(&mut self, kind: EventKind) {
        self.event_seq += 1;
        self.events.push(LedgerEvent { kind, seq: self.event_seq });
    }

    /// Mint a range into existence. Overlapping issue = structural reuse —
    /// rejected (NO-REUSE at the ledger level; the audit would catch a
    /// violating implementation, this one refuses).
    pub fn issue(&mut self, range: ByteRange) -> Result<(), ConservationError> {
        if !self.issued.insert(range) {
            return Err(ConservationError::OverlappingIssue(range));
        }
        if !self.outstanding.insert(range) {
            return Err(ConservationError::OverlappingIssue(range));
        }
        self.counters.issued += range.len;
        self.counters.outstanding += range.len;
        self.push(EventKind::Issued { range });
        debug_assert!(self.counters.conservation_holds(), "F-05 issuer conservation");
        Ok(())
    }

    /// Dispatch a delivery (a ledger event on the sender's end only; custody
    /// stays until the ACK — CustodyLedger's design pin). `seq` is the
    /// receiver's expected sequence (its ack count). A retry after a contact
    /// gap re-dispatches the same outstanding range at the same seq; new
    /// material after a write-off rides a fresh range (PadTapeRatchet's
    /// resync rule: a retry spends fresh tape units).
    pub fn dispatch(&mut self, range: ByteRange, to: EndpointTag, seq: u64, epoch: u32) -> Result<(), ConservationError> {
        if !self.outstanding.covers(&range) {
            return Err(ConservationError::RangeNotOutstanding(range));
        }
        let prev = self.dispatch_seq.iter().find(|(t, _)| *t == to).map(|(_, s)| *s);
        if let Some(prev) = prev {
            if seq > prev + 1 {
                return Err(ConservationError::DispatchSeqGap { to, seq, expected_at_most: prev + 1 });
            }
        }
        if let Some(slot) = self.dispatch_seq.iter_mut().find(|(t, _)| *t == to) {
            slot.1 = seq.max(slot.1);
        } else {
            self.dispatch_seq.push((to, seq));
        }
        self.push(EventKind::Dispatched { range, to, seq, epoch });
        Ok(())
    }

    /// The holder's ACK: custody moves (double entry completes). Duplicate
    /// ACKs for an already-acked range are rejected — the transfer completes
    /// exactly once (NoDoubleCustody).
    pub fn ack(&mut self, range: ByteRange, from: EndpointTag, seq: u64) -> Result<(), ConservationError> {
        if !self.outstanding.covers(&range) {
            if self.acked.covers(&range) {
                return Err(ConservationError::DoubleAck(range));
            }
            return Err(ConservationError::UnknownRange(range));
        }
        let _ = (from, seq);
        self.outstanding.subtract(range);
        if !self.acked.insert(range) {
            return Err(ConservationError::OverlappingAck(range));
        }
        self.counters.outstanding -= range.len;
        self.counters.acked += range.len;
        self.push(EventKind::DeliveryAcked { range, from, seq });
        debug_assert!(self.counters.conservation_holds(), "F-05 issuer conservation");
        Ok(())
    }

    /// Write off a range (lost in flight / superseded / burned on signal).
    pub fn write_off(&mut self, range: ByteRange, reason: WriteOffReason) -> Result<(), ConservationError> {
        let was_outstanding = self.outstanding.covers(&range);
        let was_acked = self.acked.covers(&range);
        if !was_outstanding && !was_acked {
            return Err(ConservationError::UnknownRange(range));
        }
        if was_outstanding {
            self.outstanding.subtract(range);
            self.counters.outstanding -= range.len;
        } else {
            self.acked.subtract(range);
            self.counters.acked -= range.len;
        }
        if !self.written_off.insert(range) {
            return Err(ConservationError::OverlappingWriteOff(range));
        }
        self.counters.written_off += range.len;
        self.push(EventKind::WrittenOff { range, reason });
        debug_assert!(self.counters.conservation_holds(), "F-05 issuer conservation");
        Ok(())
    }

    /// Certify destruction of a written-off range (bookkeeping side; the
    /// certificate's two-person discipline was enforced at [`DestructionCert::seal`]).
    pub fn destroy(&mut self, range: ByteRange, cert: &DestructionCert) -> Result<(), ConservationError> {
        if !self.written_off.covers(&range) {
            return Err(ConservationError::DestroyRequiresWriteOff(range));
        }
        self.push(EventKind::Destroyed { range, cert: cert.id });
        self.counters.destroyed += range.len;
        Ok(())
    }

    /// The full conservation check, for audits (F-05).
    pub fn check_conservation(&self) -> Result<(), ConservationError> {
        if !self.counters.conservation_holds() {
            return Err(ConservationError::IssuerConservationBroken(self.counters));
        }
        if self.issued.total() != self.counters.issued
            || self.acked.total() != self.counters.acked
            || self.outstanding.total() != self.counters.outstanding
            || self.written_off.total() != self.counters.written_off
        {
            return Err(ConservationError::CounterLogMismatch);
        }
        Ok(())
    }

    /// Replay an event log into a fresh ledger (fork-freedom: the log is the
    /// ledger of record; two honest replays converge). Certificates are
    /// re-linked by id — their MACs verify against the auditor's key out of
    /// band.
    pub fn replay(stream: StreamId, events: &[LedgerEvent]) -> Result<IssuerLedger, ConservationError> {
        let mut lg = IssuerLedger::new(stream);
        for ev in events {
            match &ev.kind {
                EventKind::Issued { range } => lg.issue(*range)?,
                EventKind::Dispatched { range, to, seq, epoch } => lg.dispatch(*range, *to, *seq, *epoch)?,
                EventKind::DeliveryAcked { range, from, seq } => lg.ack(*range, *from, *seq)?,
                EventKind::WrittenOff { range, reason } => lg.write_off(*range, *reason)?,
                EventKind::Destroyed { range, cert } => {
                    let c = DestructionCert {
                        id: *cert,
                        stream,
                        range: *range,
                        witness_a: WitnessId([0; 8]),
                        witness_b: WitnessId([1; 8]),
                        pad: t3s_core::mac::Tag([0; 16]),
                        tag: t3s_core::mac::Tag([0; 16]),
                    };
                    lg.destroy(*range, &c)?;
                }
                EventKind::Consumed { .. } | EventKind::Resynced { .. } => {
                    return Err(ConservationError::EventNotIssuerSide(ev.seq))
                }
            }
        }
        Ok(lg)
    }
}

/// The holder-side ledger (09 §3's consumer/holder pointer + events).
pub struct HolderLedger {
    stream: StreamId,
    events: Vec<LedgerEvent>,
    event_seq: u64,
    pub counters: HolderCounters,
    received: RangeSet,
    consumed: RangeSet,
    destroyed: RangeSet,
    /// The replay watermark: highest ACKed seq per endpoint.
    acked_seq: Vec<(EndpointTag, u64)>,
    /// The holder's expected-next pointer. Advanced by punctual receives and
    /// by resync (forward only, never rewound — `ResyncRestamps`' safety
    /// form: nothing re-delivered is ever stamped behind this).
    pointer: u64,
}

impl HolderLedger {
    pub fn new(stream: StreamId) -> HolderLedger {
        HolderLedger {
            stream,
            events: Vec::new(),
            event_seq: 0,
            counters: HolderCounters::default(),
            received: RangeSet::new(),
            consumed: RangeSet::new(),
            destroyed: RangeSet::new(),
            acked_seq: Vec::new(),
            pointer: 0,
        }
    }

    pub fn stream(&self) -> StreamId {
        self.stream
    }

    /// The holder's pointer: next byte offset it expects to receive
    /// (monotone; resync only ever moves it forward).
    pub fn next_offset(&self) -> u64 {
        self.pointer
    }

    /// Read-only snapshots for reconciliation audits.
    pub fn received_ranges(&self) -> Vec<ByteRange> {
        self.received.0.clone()
    }

    pub fn consumed_ranges(&self) -> Vec<ByteRange> {
        self.consumed.0.clone()
    }

    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    fn push(&mut self, kind: EventKind) {
        self.event_seq += 1;
        self.events.push(LedgerEvent { kind, seq: self.event_seq });
    }

    /// Accept a delivery: custody moves HERE (this event IS the ACK the
    /// issuer's ledger records). Punctuality (PadTapeRatchet's
    /// `ReceiveDelivery` guard): the range must start exactly at the holder's
    /// pointer — in order, no skip, no repeat. Duplicate (from, seq) ACKs are
    /// rejected (NoDoubleCustody); the seq must advance by exactly one.
    pub fn receive(&mut self, range: ByteRange, from: EndpointTag, seq: u64) -> Result<(), ConservationError> {
        if range.base != self.next_offset() {
            return Err(ConservationError::DeliveryNotPunctual {
                got: range,
                expected_base: self.next_offset(),
            });
        }
        if let Some(slot) = self.acked_seq.iter().find(|(t, _)| *t == from) {
            if seq != slot.1 + 1 {
                return Err(ConservationError::AckSeqMismatch { got: seq, expected: slot.1 + 1 });
            }
        } else if seq != 1 {
            return Err(ConservationError::AckSeqMismatch { got: seq, expected: 1 });
        }
        if !self.received.insert(range) {
            return Err(ConservationError::OverlappingReceive(range));
        }
        self.pointer = range.end();
        if let Some(slot) = self.acked_seq.iter_mut().find(|(t, _)| *t == from) {
            slot.1 = seq;
        } else {
            self.acked_seq.push((from, seq));
        }
        self.counters.received += range.len;
        self.counters.reserved += range.len;
        self.push(EventKind::DeliveryAcked { range, from, seq });
        debug_assert!(self.counters.conservation_holds(), "F-05 holder conservation");
        Ok(())
    }

    /// Resync (15 §4, 09 §3): align the holder FORWARD to `aligned_to` and
    /// burn the gap. Never rewinds: an `aligned_to` at or behind the current
    /// pointer returns [`ResyncOutcome::AlreadyInSync`] and touches nothing.
    /// The gap is *not* counted as received (it never arrived); the issuer
    /// side writes it off via [`IssuerLedger::write_off_outstanding_within`].
    pub fn resync_forward(&mut self, aligned_to: u64) -> ResyncOutcome {
        if aligned_to <= self.pointer {
            return ResyncOutcome::AlreadyInSync;
        }
        let burned = ByteRange::new(self.pointer, aligned_to - self.pointer);
        self.pointer = aligned_to;
        self.push(EventKind::Resynced { aligned_to, burned });
        ResyncOutcome::Aligned { burned }
    }

    /// Consume reserved material (it was carved and is now gone). Consumption
    /// without a covering delivery is the theft signal (09 §3: "a stolen
    /// range shows up as consumption without delivery") and is refused here.
    pub fn consume(&mut self, range: ByteRange) -> Result<(), ConservationError> {
        if !self.received.covers(&range) {
            return Err(ConservationError::ConsumeWithoutDelivery(range));
        }
        self.received.subtract(range);
        if !self.consumed.insert(range) {
            return Err(ConservationError::OverlappingConsume(range));
        }
        self.counters.reserved -= range.len;
        self.counters.consumed += range.len;
        self.push(EventKind::Consumed { range });
        debug_assert!(self.counters.conservation_holds(), "F-05 holder conservation");
        Ok(())
    }

    /// Destroy reserved material under two-person control (unconsumed
    /// material must be destroyed, not silently dropped — the audit trail
    /// closes).
    pub fn destroy(&mut self, range: ByteRange, cert: &DestructionCert) -> Result<(), DestructionError> {
        if cert.witness_a == cert.witness_b {
            return Err(DestructionError::WitnessesNotDistinct);
        }
        if !self.received.covers(&range) {
            return Err(DestructionError::RangeStillActive);
        }
        self.received.subtract(range);
        if !self.destroyed.insert(range) {
            return Err(DestructionError::RangeStillActive);
        }
        self.counters.reserved -= range.len;
        self.counters.destroyed += range.len;
        self.push(EventKind::Destroyed { range, cert: cert.id });
        debug_assert!(self.counters.conservation_holds(), "F-05 holder conservation");
        Ok(())
    }

    pub fn check_conservation(&self) -> Result<(), ConservationError> {
        if !self.counters.conservation_holds() {
            return Err(ConservationError::HolderConservationBroken(self.counters));
        }
        if self.received.total() != self.counters.received
            || self.consumed.total() != self.counters.consumed
            || self.destroyed.total() != self.counters.destroyed
        {
            return Err(ConservationError::CounterLogMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConservationError {
    OverlappingIssue(ByteRange),
    OverlappingAck(ByteRange),
    OverlappingWriteOff(ByteRange),
    OverlappingReceive(ByteRange),
    OverlappingConsume(ByteRange),
    UnknownRange(ByteRange),
    RangeNotOutstanding(ByteRange),
    DoubleAck(ByteRange),
    DoubleCustody(ByteRange),
    DispatchSeqGap { to: EndpointTag, seq: u64, expected_at_most: u64 },
    AckSeqMismatch { got: u64, expected: u64 },
    DeliveryNotPunctual { got: ByteRange, expected_base: u64 },
    ConsumeWithoutDelivery(ByteRange),
    DestroyRequiresWriteOff(ByteRange),
    IssuerConservationBroken(IssuerCounters),
    HolderConservationBroken(HolderCounters),
    CounterLogMismatch,
    EventNotIssuerSide(u64),
}

impl fmt::Display for ConservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConservationError::OverlappingIssue(r) => write!(f, "overlapping issue at {}", r),
            ConservationError::OverlappingAck(r) => write!(f, "overlapping ack at {}", r),
            ConservationError::OverlappingWriteOff(r) => write!(f, "overlapping write-off at {}", r),
            ConservationError::OverlappingReceive(r) => write!(f, "overlapping receive at {}", r),
            ConservationError::OverlappingConsume(r) => write!(f, "overlapping consume at {}", r),
            ConservationError::UnknownRange(r) => write!(f, "range {} was never issued", r),
            ConservationError::RangeNotOutstanding(r) => write!(f, "range {} not outstanding", r),
            ConservationError::DoubleAck(r) => write!(f, "double ack for {}", r),
            ConservationError::DoubleCustody(r) => write!(f, "double custody for {}", r),
            ConservationError::DispatchSeqGap { seq, expected_at_most, .. } => {
                write!(f, "dispatch seq {} beyond expected {}", seq, expected_at_most)
            }
            ConservationError::AckSeqMismatch { got, expected } => {
                write!(f, "ack sequence mismatch: got {}, expected {}", got, expected)
            }
            ConservationError::DeliveryNotPunctual { got, expected_base } => {
                write!(f, "delivery {} not punctual (expected base {})", got, expected_base)
            }
            ConservationError::ConsumeWithoutDelivery(r) => {
                write!(f, "consumption without delivery at {} — theft signal", r)
            }
            ConservationError::DestroyRequiresWriteOff(r) => {
                write!(f, "destroy requires prior write-off at {}", r)
            }
            ConservationError::IssuerConservationBroken(c) => write!(f, "issuer conservation broken: {:?}", c),
            ConservationError::HolderConservationBroken(c) => write!(f, "holder conservation broken: {:?}", c),
            ConservationError::CounterLogMismatch => write!(f, "counters disagree with range sets"),
            ConservationError::EventNotIssuerSide(seq) => write!(f, "event {} not issuer-side", seq),
        }
    }
}

impl core::error::Error for ConservationError {}

/// Convenience: a one-line description for logs. (Kept tiny; the Display
/// impl is the real formatting.)
pub fn describe(err: &ConservationError) -> String {
    err.to_string()
}
