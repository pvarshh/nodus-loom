//! Ledger types: append-only event logs plus derived conservation counters.
//!
//! Conservation (F-05) is a RUNTIME invariant here, not an audit-time hope:
//! every mutating operation re-verifies the identity against the range sets
//! before returning, and a broken check POISONS the ledger, further
//! mutations are refused (`is_poisoned`) instead of compounding a corrupt
//! state. Every operation validates everything before mutating anything: a
//! refused event leaves no partial application behind.
use crate::{EndpointTag, WitnessId};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use t3s_core::mac::{AffineKey, Tag};
use t3s_core::pad::{erase_bytes, PadStream, StreamId};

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

    /// The exclusive end. Saturating: a range whose `base + len` overflows
    /// u64 cannot exist in a real pad stream, and the ledger must never
    /// panic on hostile bytes (a corrupted log reaches replay directly)
    /// geometry stays total here, and `ConservationError::RangeOverflow`
    /// rejects such ranges at apply time before any accounting runs.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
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
    Dispatched {
        range: ByteRange,
        to: EndpointTag,
        seq: u64,
        epoch: u32,
    },
    /// The holder ACKed the delivery: custody moves NOW, on both ledgers
    /// (double entry). At most once per (range, seq), NoDoubleCustody.
    DeliveryAcked {
        range: ByteRange,
        from: EndpointTag,
        seq: u64,
    },
    /// The holder consumed the range (it is gone; erase-after-consume).
    /// Generic consumption: deliveries, masking, audit pads, material spent
    /// without a frame identity. Still countable, still bounded (09 §1.1).
    Consumed { range: ByteRange },
    /// The holder consumed the range while protecting frame `(epoch, seq)`
    /// the send guard's ledger mirror (`ConsumeWatermark`). Epoch-stamped
    /// consumption is what makes a stolen ledger say EXACTLY which traffic
    /// fell (09 §1.1's volume-bounded, countable compromise).
    ConsumedAt {
        range: ByteRange,
        epoch: u32,
        seq: u64,
    },
    /// The issuer or holder burned the range without consumption.
    WrittenOff {
        range: ByteRange,
        reason: WriteOffReason,
    },
    /// The range was certified destroyed under two-person control.
    Destroyed {
        range: ByteRange,
        cert: DestructionCertId,
    },
    /// A resync aligned this ledger forward to `aligned_to`, burning `burned`.
    Resynced { aligned_to: u64, burned: ByteRange },
    /// The stream was superseded (09 §3: age-out or compromise alert). The
    /// issuer drains outstanding material as `Superseded`; both sides stop
    /// serving it; destruction under certificate remains the close path.
    Superseded { successor: Option<StreamId> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEvent {
    pub kind: EventKind,
    /// Ledger-local sequence number (monotone, append-only).
    pub seq: u64,
}

/// Issuer-side derived counters. The conservation identity (F-05):
/// `issued == acked + outstanding + lost` where `lost = written_off`
/// (destroyed-without-ack ranges are written off first, destruction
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
    /// F-05's conservation identity, issuer form. Checked: the public API
    /// accepts arbitrary counters, and a sum that overflows u64 is itself
    /// evidence the identity cannot hold.
    pub fn conservation_holds(&self) -> bool {
        match self
            .acked
            .checked_add(self.outstanding)
            .and_then(|s| s.checked_add(self.written_off))
        {
            Some(rhs) => self.issued == rhs,
            None => false,
        }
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
    /// F-05's conservation identity, holder form (checked, as issuer-side).
    pub fn conservation_holds(&self) -> bool {
        match self
            .consumed
            .checked_add(self.reserved)
            .and_then(|s| s.checked_add(self.destroyed))
        {
            Some(rhs) => self.received == rhs,
            None => false,
        }
    }
}

/// A destruction certificate (09 §3): burned ranges are certified destroyed,
/// the certificate is IT-authenticated (WC-MAC under the audit pad), and
/// two-person control is recorded as two distinct witnesses. The certificate
/// carries BOTH the one-time audit pad slice and the tag: the verifier holds
/// the same delivered pad stream, so possession of the pad is the audit
/// authority. Build only via [`DestructionCert::seal`] (or a
/// [`CertChain`](crate::ledger::CertChain), which chains each certificate to
/// its predecessor's tag, the audit chain is itself IT-authenticated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestructionCert {
    pub id: DestructionCertId,
    pub stream: StreamId,
    pub range: ByteRange,
    pub witness_a: WitnessId,
    pub witness_b: WitnessId,
    /// The chain link this certificate authenticates: the previous
    /// certificate's tag, or the stream-head genesis anchor for a
    /// standalone certificate. Inside the MAC'd message, so reordering,
    /// splicing, or dropping links breaks verification.
    pub prev_link: Tag,
    /// The one-time audit pad slice consumed for this certificate (the
    /// auditor's copy of the same delivered pad stream verifies with it).
    pub pad: Tag,
    /// The WC tag over the canonical certificate bytes under `pad`.
    pub tag: Tag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructionError {
    /// Two-person control violated: the same witness signed twice.
    WitnessesNotDistinct,
    /// The range being destroyed still has unburned, unaccounted custody
    /// consume it or write it off first; destruction never paper-overs
    /// missing accounting.
    RangeStillActive,
    /// The certificate chain's audit pad ran out (one 16-byte slice per
    /// certificate; the chain refuses to reuse a slice).
    AuditPadExhausted,
    /// A destruction chain refuses to certify an overlapping range: each
    /// burned byte closes exactly once (the ledger's `AlreadyDestroyed`
    /// guard, mirrored at the chain so the chain's own documented
    /// invariant - the certified ranges are pairwise disjoint - holds by
    /// construction and `verify_chain` can never be broken by the public
    /// API). Found by the semantic fuzz gate.
    RangeAlreadyCertified(ByteRange),
}

impl DestructionCert {
    /// Canonical MAC input: predecessor link, stream id, range bounds, both
    /// witnesses (injective by concatenation of fixed-width fields).
    pub fn message_blocks(&self) -> Vec<t3s_core::field::FieldElem> {
        let mut bytes = Vec::with_capacity(16 + 16 + 16 + 16);
        bytes.extend_from_slice(&self.prev_link.0);
        bytes.extend_from_slice(&self.stream.0);
        bytes.extend_from_slice(&self.range.base.to_be_bytes());
        bytes.extend_from_slice(&self.range.len.to_be_bytes());
        bytes.extend_from_slice(&self.witness_a.0);
        bytes.extend_from_slice(&self.witness_b.0);
        t3s_core::mac::message_blocks(&bytes)
    }

    /// The public constructor: two-person control is enforced at creation.
    /// The certificate is anchored to its stream head (a standalone link).
    pub fn seal(
        id: DestructionCertId,
        stream: StreamId,
        range: ByteRange,
        witness_a: WitnessId,
        witness_b: WitnessId,
        audit_key: AffineKey,
        audit_pad: Tag,
    ) -> Result<DestructionCert, DestructionError> {
        if witness_a == witness_b {
            return Err(DestructionError::WitnessesNotDistinct);
        }
        DestructionCert::seal_with_link(
            id,
            stream,
            range,
            witness_a,
            witness_b,
            genesis_anchor(stream),
            audit_key,
            audit_pad,
        )
    }

    /// The chain-aware constructor (`CertChain` only): the MAC covers
    /// `prev_link`, the predecessor's tag, so the certificate list is a
    /// tamper-evident chain of custody.
    pub(crate) fn seal_with_link(
        id: DestructionCertId,
        stream: StreamId,
        range: ByteRange,
        witness_a: WitnessId,
        witness_b: WitnessId,
        prev_link: Tag,
        audit_key: AffineKey,
        audit_pad: Tag,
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
            prev_link,
            pad: audit_pad,
            tag: audit_pad,
        };
        let tag = audit_key.sign_folded(&cert.message_blocks(), audit_pad);
        Ok(DestructionCert { tag, ..cert })
    }

    /// Verify against the auditor's key using the certificate's own recorded
    /// pad (the verifier holds the matching delivered pad stream).
    pub fn verify(&self, audit_key: AffineKey) -> bool {
        let expected = audit_key.sign_folded(&self.message_blocks(), self.pad);
        t3s_core::mac::ct_eq(&expected.0, &self.tag.0)
    }
}

/// The genesis chain anchor: the first 16 bytes of the stream id. A
/// certificate outside a chain authenticates against it; inside a chain
/// each link authenticates its predecessor's tag instead.
fn genesis_anchor(stream: StreamId) -> Tag {
    let mut head = [0u8; 16];
    head.copy_from_slice(&stream.0[0..16]);
    Tag(head)
}

/// A set of non-overlapping byte ranges with proper subtraction (ledger
/// arithmetic must split ranges, not approximate with exact-match removal).
#[derive(Clone, Debug, Default)]
struct RangeSet(Vec<ByteRange>);

impl RangeSet {
    fn new() -> RangeSet {
        RangeSet(Vec::new())
    }

    /// Would inserting `r` overlap an existing range? The pre-check that
    /// keeps every mutating operation atomic.
    fn would_overlap(&self, r: ByteRange) -> bool {
        self.0.iter().any(|e| e.overlaps(&r))
    }

    /// Insert unless overlapping an existing range. Returns false on overlap
    /// the structural NO-REUSE check at the ledger level.
    fn insert(&mut self, r: ByteRange) -> bool {
        if self.would_overlap(r) {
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
    /// by the caller, `write_off_outstanding_within`).
    Aligned { burned: ByteRange },
    /// Pointers already agree (or the request was behind, a rewind, which
    /// is refused by returning this and touching nothing).
    AlreadyInSync,
}

/// What a consumption event records about the pad's purpose. Both stamps are
/// countable compromise (09 §1.1); `Frame` additionally says WHICH traffic
/// fell, the (epoch, seq) of the record this pad protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumptionStamp {
    /// Consumed without a frame identity (deliveries, masking, audit pads).
    Unstamped,
    /// Epoch-stamped: the send guard's slot `(epoch, seq)`.
    Frame { epoch: u32, seq: u64 },
}

/// One consumption event, for compromise accounting: a stolen ledger's
/// enumeration of exactly which pad bytes were spent, on what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumptionRecord {
    pub range: ByteRange,
    pub stamp: ConsumptionStamp,
}

/// The send guard's ledger mirror for ONE pad window (one session
/// direction): a strictly monotone `(epoch, seq)` watermark over
/// epoch-stamped consumption events.
///
/// Every pad window gets its own watermark (sessions carved positionally
/// from one tape run concurrently, each with its own slot numbering); the
/// byte-level no-reuse guarantee stays with the holder ledger's range sets
/// (`consume` refuses any overlapping re-consumption across ALL windows).
/// The watermark's job is replay refusal per series:
///
/// * the first recorded slot sets the watermark;
/// * after that, only the exact next slot (`seq == watermark.seq + 1`) is
///   accepted, a skip is out-of-ledger consumption, the exact shape of the
///   TLC-caught silent-skips hazard (`EpochLabelMatchesPointers`);
/// * a slot at or behind the watermark is replay/reuse, refused;
/// * a fresh slot under a lagging epoch label is refused, the label can
///   never move backward while the sequence advances.
///
/// A refused record applies NOTHING (the watermark advances only after the
/// ledger accepted the event). The caller owns one watermark per send
/// guard; rebuild one from a loaded ledger by replaying
/// [`HolderLedger::consumption_records`] for the window.
#[derive(Clone, Debug)]
pub struct ConsumeWatermark {
    window_base: u64,
    last: Option<(u32, u64)>,
}

impl ConsumeWatermark {
    /// A fresh watermark for the pad window whose bytes start at
    /// `window_base` on the stream (recorded so records can be grouped per
    /// window in audits; enforcement is per-instance).
    pub fn new(window_base: u64) -> ConsumeWatermark {
        ConsumeWatermark {
            window_base,
            last: None,
        }
    }

    pub fn window_base(&self) -> u64 {
        self.window_base
    }

    /// The highest accepted `(epoch, seq)`, if any slot was recorded yet.
    pub fn watermark(&self) -> Option<(u32, u64)> {
        self.last
    }

    /// Record one consumed range for slot `(epoch, seq)`: watermark check,
    /// then the ledger event, then (only on success) the watermark advance.
    pub fn record(
        &mut self,
        holder: &mut HolderLedger,
        range: ByteRange,
        epoch: u32,
        seq: u64,
    ) -> Result<(), ConservationError> {
        self.check(epoch, seq)?;
        holder.consume_at(range, epoch, seq)?;
        self.last = Some((epoch, seq));
        Ok(())
    }

    /// Record one frame's pad consumption atomically: the tag slice and,
    /// when the record rode the OTP allowance, its slice too. Both ranges
    /// are validated against the holder BEFORE either is applied; if the
    /// OTP slice is refused after the tag slice applied, the tag slice
    /// stays consumed, a burned slice is a ledger-visible loss, never a
    /// rewind (the MAC-failure rule, IMPL-NOTES deviation 5).
    pub fn record_frame(
        &mut self,
        holder: &mut HolderLedger,
        tag_range: ByteRange,
        otp_range: Option<ByteRange>,
        epoch: u32,
        seq: u64,
    ) -> Result<(), ConservationError> {
        self.check(epoch, seq)?;
        if let Some(r) = otp_range {
            holder.can_consume(r)?;
        }
        holder.consume_at(tag_range, epoch, seq)?;
        if let Some(r) = otp_range {
            holder.consume_at(r, epoch, seq)?;
        }
        self.last = Some((epoch, seq));
        Ok(())
    }

    /// The watermark discipline, without advancing: only the exact next
    /// slot under a non-decreasing epoch label is ever acceptable.
    fn check(&self, epoch: u32, seq: u64) -> Result<(), ConservationError> {
        if let Some((we, ws)) = self.last {
            if seq <= ws {
                return Err(ConservationError::ConsumptionBehindWatermark {
                    got: (epoch, seq),
                    watermark: (we, ws),
                });
            }
            if seq != ws + 1 {
                return Err(ConservationError::ConsumptionNotPunctual {
                    got: (epoch, seq),
                    expected_seq: ws + 1,
                });
            }
            if epoch < we {
                return Err(ConservationError::ConsumptionBehindWatermark {
                    got: (epoch, seq),
                    watermark: (we, ws),
                });
            }
        }
        Ok(())
    }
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
    destroyed: RangeSet,
    /// Highest dispatched seq per endpoint (LedgerCoversDispatches).
    dispatch_seq: Vec<(EndpointTag, u64)>,
    /// Quarantine flag: a mutation's post-check found conservation broken,
    /// so every further mutation is refused (F-05 as a runtime invariant).
    poisoned: bool,
    /// Set by [`IssuerLedger::supersede`]: the stream is retired.
    superseded: bool,
}

/// Reject any event carrying a range whose end is not representable, the
/// first line of both ledgers' `apply`. A live ledger can never mint one
/// (ranges index real pad streams), so seeing one means hostile log bytes
/// or a hostile caller. Refusing here keeps the accounting exact: with
/// every stored range's end representable and the range sets disjoint, no
/// counter can exceed u64::MAX, so the plain `+`/`-` updates below cannot
/// overflow (the fuzzer-found crash this guards).
fn check_representable(kind: &EventKind) -> Result<(), ConservationError> {
    match kind {
        EventKind::Issued { range }
        | EventKind::Dispatched { range, .. }
        | EventKind::DeliveryAcked { range, .. }
        | EventKind::Consumed { range }
        | EventKind::ConsumedAt { range, .. }
        | EventKind::WrittenOff { range, .. }
        | EventKind::Destroyed { range, .. } => {
            if range.base.checked_add(range.len).is_none() {
                return Err(ConservationError::RangeOverflow(*range));
            }
            Ok(())
        }
        EventKind::Resynced { burned, .. } => {
            if burned.base.checked_add(burned.len).is_none() {
                return Err(ConservationError::RangeOverflow(*burned));
            }
            Ok(())
        }
        EventKind::Superseded { .. } => Ok(()),
    }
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
            destroyed: RangeSet::new(),
            dispatch_seq: Vec::new(),
            poisoned: false,
            superseded: false,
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

    pub fn destroyed_ranges(&self) -> Vec<ByteRange> {
        self.destroyed.0.clone()
    }

    /// Dispatched-but-unacked ranges (in flight or lost, the resync burn's
    /// raw material).
    pub fn outstanding_ranges(&self) -> Vec<ByteRange> {
        self.outstanding.0.clone()
    }

    /// Every range this issuer ever dispatched, derived from the log of
    /// record (a pure projection, no state of its own). This is what makes
    /// the cross-ledger theft check live: the holder may only consume bytes
    /// the issuer's ledger can show a dispatch for, regardless of how far
    /// the ack or write-off bookkeeping has since moved.
    pub fn dispatched_ranges(&self) -> Vec<ByteRange> {
        self.events
            .iter()
            .filter_map(|ev| match &ev.kind {
                EventKind::Dispatched { range, .. } => Some(*range),
                _ => None,
            })
            .collect()
    }

    /// True once a post-mutation conservation check failed: the ledger
    /// quarantined itself and refuses further mutations.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// True once [`IssuerLedger::supersede`] retired the stream.
    pub fn superseded(&self) -> bool {
        self.superseded
    }

    /// Write off every outstanding (dispatched, unacked) range intersecting
    /// `window`, the issuer side of a resync burn. Returns the bytes lost.
    pub fn write_off_outstanding_within(
        &mut self,
        window: ByteRange,
    ) -> Result<u64, ConservationError> {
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
        self.events.push(LedgerEvent {
            kind,
            seq: self.event_seq,
        });
    }

    /// The runtime F-05 check, run after EVERY mutation. A failure poisons
    /// the ledger (further mutations refused) and is reported to the caller.
    fn finish_mutation(&mut self) -> Result<(), ConservationError> {
        if let Err(e) = self.check_conservation() {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// The state transition behind one event: validate EVERYTHING, then
    /// mutate, a rejected event leaves no partial application. Replay and
    /// the public operations share this path, so a replayed log satisfies
    /// exactly the guards the live ledger enforced when it recorded it.
    fn apply(&mut self, kind: &EventKind) -> Result<(), ConservationError> {
        check_representable(kind)?;
        match kind {
            EventKind::Issued { range } => {
                if self.superseded {
                    return Err(ConservationError::LedgerSuperseded);
                }
                if self.issued.would_overlap(*range) || self.outstanding.would_overlap(*range) {
                    return Err(ConservationError::OverlappingIssue(*range));
                }
                self.issued.insert(*range);
                self.outstanding.insert(*range);
                self.counters.issued += range.len;
                self.counters.outstanding += range.len;
                Ok(())
            }
            EventKind::Dispatched {
                range,
                to,
                seq,
                epoch: _,
            } => {
                if self.superseded {
                    return Err(ConservationError::LedgerSuperseded);
                }
                if !self.outstanding.covers(range) {
                    return Err(ConservationError::RangeNotOutstanding(*range));
                }
                let prev = self
                    .dispatch_seq
                    .iter()
                    .find(|(t, _)| t == to)
                    .map(|(_, s)| *s);
                if let Some(prev) = prev {
                    // Saturating at the top of the seq space: past u64::MAX
                    // no seq can skip ahead, so the guard is vacuous there
                    // (and `prev + 1` would panic on hostile log bytes).
                    let expected_at_most = prev.saturating_add(1);
                    if *seq > expected_at_most {
                        return Err(ConservationError::DispatchSeqGap {
                            to: *to,
                            seq: *seq,
                            expected_at_most,
                        });
                    }
                }
                if let Some(slot) = self.dispatch_seq.iter_mut().find(|(t, _)| t == to) {
                    slot.1 = (*seq).max(slot.1);
                } else {
                    self.dispatch_seq.push((*to, *seq));
                }
                Ok(())
            }
            EventKind::DeliveryAcked {
                range,
                from: _,
                seq: _,
            } => {
                if !self.outstanding.covers(range) {
                    if self.acked.covers(range) {
                        return Err(ConservationError::DoubleAck(*range));
                    }
                    return Err(ConservationError::UnknownRange(*range));
                }
                if self.acked.would_overlap(*range) {
                    return Err(ConservationError::OverlappingAck(*range));
                }
                self.outstanding.subtract(*range);
                self.acked.insert(*range);
                self.counters.outstanding -= range.len;
                self.counters.acked += range.len;
                Ok(())
            }
            EventKind::WrittenOff { range, reason: _ } => {
                let was_outstanding = self.outstanding.covers(range);
                let was_acked = self.acked.covers(range);
                if !was_outstanding && !was_acked {
                    return Err(ConservationError::UnknownRange(*range));
                }
                if self.written_off.would_overlap(*range) {
                    return Err(ConservationError::OverlappingWriteOff(*range));
                }
                if was_outstanding {
                    self.outstanding.subtract(*range);
                    self.counters.outstanding -= range.len;
                } else {
                    self.acked.subtract(*range);
                    self.counters.acked -= range.len;
                }
                self.written_off.insert(*range);
                self.counters.written_off += range.len;
                Ok(())
            }
            EventKind::Destroyed { range, cert: _ } => {
                if !self.written_off.covers(range) {
                    return Err(ConservationError::DestroyRequiresWriteOff(*range));
                }
                if self.destroyed.would_overlap(*range) {
                    return Err(ConservationError::AlreadyDestroyed(*range));
                }
                self.destroyed.insert(*range);
                self.counters.destroyed += range.len;
                Ok(())
            }
            EventKind::Superseded { successor: _ } => {
                if self.superseded {
                    return Err(ConservationError::AlreadySuperseded);
                }
                self.superseded = true;
                Ok(())
            }
            // Unreachable: public operations and side-checked replay never
            // produce holder-side events here.
            EventKind::Consumed { .. }
            | EventKind::ConsumedAt { .. }
            | EventKind::Resynced { .. } => {
                unreachable!("holder-side event on the issuer ledger")
            }
        }
    }

    /// Mint a range into existence. Overlapping issue = structural reuse
    /// rejected (NO-REUSE at the ledger level; the audit would catch a
    /// violating implementation, this one refuses).
    pub fn issue(&mut self, range: ByteRange) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::Issued { range })?;
        self.push(EventKind::Issued { range });
        self.finish_mutation()
    }

    /// Dispatch a delivery (a ledger event on the sender's end only; custody
    /// stays until the ACK, CustodyLedger's design pin). `seq` is the
    /// receiver's expected sequence (its ack count). A retry after a contact
    /// gap re-dispatches the same outstanding range at the same seq; new
    /// material after a write-off rides a fresh range (PadTapeRatchet's
    /// resync rule: a retry spends fresh tape units).
    pub fn dispatch(
        &mut self,
        range: ByteRange,
        to: EndpointTag,
        seq: u64,
        epoch: u32,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::Dispatched {
            range,
            to,
            seq,
            epoch,
        })?;
        self.push(EventKind::Dispatched {
            range,
            to,
            seq,
            epoch,
        });
        self.finish_mutation()
    }

    /// The holder's ACK: custody moves (double entry completes). Duplicate
    /// ACKs for an already-acked range are rejected, the transfer completes
    /// exactly once (NoDoubleCustody).
    pub fn ack(
        &mut self,
        range: ByteRange,
        from: EndpointTag,
        seq: u64,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::DeliveryAcked { range, from, seq })?;
        self.push(EventKind::DeliveryAcked { range, from, seq });
        self.finish_mutation()
    }

    /// Write off a range (lost in flight / superseded / burned on signal).
    /// Allowed after supersession: it is the lifecycle's close path.
    pub fn write_off(
        &mut self,
        range: ByteRange,
        reason: WriteOffReason,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::WrittenOff { range, reason })?;
        self.push(EventKind::WrittenOff { range, reason });
        self.finish_mutation()
    }

    /// Certify destruction of a written-off range (bookkeeping side; the
    /// certificate's two-person discipline was enforced at [`DestructionCert::seal`]).
    /// Double destruction is refused, each burned byte closes exactly once.
    pub fn destroy(
        &mut self,
        range: ByteRange,
        cert: &DestructionCert,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::Destroyed {
            range,
            cert: cert.id,
        })?;
        self.push(EventKind::Destroyed {
            range,
            cert: cert.id,
        });
        self.finish_mutation()
    }

    /// Supersede the stream (09 §3: age-out by schedule or compromise
    /// alert). Outstanding (dispatched, unacked) material is assume-lost and
    /// is written off with [`WriteOffReason::Superseded`] right here; new
    /// issue/dispatch is refused from now on; destruction under certificate
    /// remains open as the close path (the caller writes off acked material
    /// as the two-person ceremony completes, then destroys).
    /// Returns the bytes drained from outstanding.
    pub fn supersede(&mut self, successor: Option<StreamId>) -> Result<u64, ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        if self.superseded {
            return Err(ConservationError::AlreadySuperseded);
        }
        let mut drained = 0u64;
        for r in self.outstanding.0.clone() {
            self.write_off(r, WriteOffReason::Superseded)?;
            drained += r.len;
        }
        self.push(EventKind::Superseded { successor });
        self.superseded = true;
        self.finish_mutation()?;
        Ok(drained)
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
            || self.destroyed.total() != self.counters.destroyed
        {
            return Err(ConservationError::CounterLogMismatch);
        }
        Ok(())
    }

    /// Replay an event log into a fresh ledger (fork-freedom: the log is the
    /// ledger of record; two honest replays converge). The replayed ledger
    /// carries the full event history and continues appending after it.
    /// Sequence numbers must be continuous from 1; conservation is verified
    /// at the end, so a corrupt or forked log refuses to load. Certificates
    /// are re-linked by id, their MACs verify against the auditor's key out
    /// of band.
    pub fn replay(
        stream: StreamId,
        events: &[LedgerEvent],
    ) -> Result<IssuerLedger, ConservationError> {
        let mut lg = IssuerLedger::new(stream);
        let mut expected_seq = 0u64;
        for ev in events {
            expected_seq += 1;
            if ev.seq != expected_seq {
                return Err(ConservationError::EventSeqGap {
                    got: ev.seq,
                    expected: expected_seq,
                });
            }
            match &ev.kind {
                EventKind::Issued { .. }
                | EventKind::Dispatched { .. }
                | EventKind::DeliveryAcked { .. }
                | EventKind::WrittenOff { .. }
                | EventKind::Destroyed { .. }
                | EventKind::Superseded { .. } => lg.apply(&ev.kind)?,
                EventKind::Consumed { .. }
                | EventKind::ConsumedAt { .. }
                | EventKind::Resynced { .. } => {
                    return Err(ConservationError::EventNotIssuerSide(ev.seq));
                }
            }
            lg.events.push(ev.clone());
            lg.event_seq = ev.seq;
        }
        lg.finish_mutation()?;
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
    /// by resync (forward only, never rewound, `ResyncRestamps`' safety
    /// form: nothing re-delivered is ever stamped behind this).
    pointer: u64,
    /// Quarantine flag (see [`IssuerLedger::is_poisoned`]).
    poisoned: bool,
    /// Set by [`HolderLedger::supersede`]: the stream is retired.
    superseded: bool,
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
            poisoned: false,
            superseded: false,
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

    pub fn destroyed_ranges(&self) -> Vec<ByteRange> {
        self.destroyed.0.clone()
    }

    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    /// True once a post-mutation conservation check failed: the ledger
    /// quarantined itself and refuses further mutations.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// True once [`HolderLedger::supersede`] retired the stream.
    pub fn superseded(&self) -> bool {
        self.superseded
    }

    /// Every consumption event on the log, in order, the stolen-ledger
    /// enumeration (09 §1.1): exactly which bytes fell, on what. The sum of
    /// the record lengths equals `counters.consumed`, always.
    pub fn consumption_records(&self) -> Vec<ConsumptionRecord> {
        self.events
            .iter()
            .filter_map(|ev| match &ev.kind {
                EventKind::Consumed { range } => Some(ConsumptionRecord {
                    range: *range,
                    stamp: ConsumptionStamp::Unstamped,
                }),
                EventKind::ConsumedAt { range, epoch, seq } => Some(ConsumptionRecord {
                    range: *range,
                    stamp: ConsumptionStamp::Frame {
                        epoch: *epoch,
                        seq: *seq,
                    },
                }),
                _ => None,
            })
            .collect()
    }

    fn push(&mut self, kind: EventKind) {
        self.event_seq += 1;
        self.events.push(LedgerEvent {
            kind,
            seq: self.event_seq,
        });
    }

    /// The runtime F-05 check, run after EVERY mutation. A failure poisons
    /// the ledger and is reported to the caller.
    fn finish_mutation(&mut self) -> Result<(), ConservationError> {
        if let Err(e) = self.check_conservation() {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// The state transition behind one event (see `IssuerLedger::apply`).
    fn apply(&mut self, kind: &EventKind) -> Result<(), ConservationError> {
        check_representable(kind)?;
        match kind {
            EventKind::DeliveryAcked { range, from, seq } => {
                if self.superseded {
                    return Err(ConservationError::LedgerSuperseded);
                }
                if range.base != self.pointer {
                    return Err(ConservationError::DeliveryNotPunctual {
                        got: *range,
                        expected_base: self.pointer,
                    });
                }
                match self.acked_seq.iter().find(|(t, _)| t == from) {
                    // Saturating at the top of the seq space (a hostile log
                    // can carry seq u64::MAX; `slot.1 + 1` would panic).
                    Some(slot) => {
                        let expected = slot.1.saturating_add(1);
                        if *seq != expected {
                            return Err(ConservationError::AckSeqMismatch {
                                got: *seq,
                                expected,
                            });
                        }
                    }
                    None if *seq != 1 => {
                        return Err(ConservationError::AckSeqMismatch {
                            got: *seq,
                            expected: 1,
                        });
                    }
                    _ => {}
                }
                if self.received.would_overlap(*range) {
                    return Err(ConservationError::OverlappingReceive(*range));
                }
                self.received.insert(*range);
                self.pointer = range.end();
                if let Some(slot) = self.acked_seq.iter_mut().find(|(t, _)| t == from) {
                    slot.1 = *seq;
                } else {
                    self.acked_seq.push((*from, *seq));
                }
                self.counters.received += range.len;
                self.counters.reserved += range.len;
                Ok(())
            }
            EventKind::Consumed { range } | EventKind::ConsumedAt { range, .. } => {
                if self.superseded {
                    return Err(ConservationError::LedgerSuperseded);
                }
                if !self.received.covers(range) {
                    return Err(ConservationError::ConsumeWithoutDelivery(*range));
                }
                if self.consumed.would_overlap(*range) {
                    return Err(ConservationError::OverlappingConsume(*range));
                }
                self.received.subtract(*range);
                self.consumed.insert(*range);
                self.counters.reserved -= range.len;
                self.counters.consumed += range.len;
                Ok(())
            }
            EventKind::Destroyed { range, cert: _ } => {
                if !self.received.covers(range) {
                    return Err(ConservationError::DestroyRequiresCustody(*range));
                }
                if self.destroyed.would_overlap(*range) {
                    return Err(ConservationError::AlreadyDestroyed(*range));
                }
                self.received.subtract(*range);
                self.destroyed.insert(*range);
                self.counters.reserved -= range.len;
                self.counters.destroyed += range.len;
                Ok(())
            }
            EventKind::Resynced {
                aligned_to,
                burned: _,
            } => {
                if *aligned_to < self.pointer {
                    return Err(ConservationError::ResyncRewind {
                        aligned_to: *aligned_to,
                        pointer: self.pointer,
                    });
                }
                self.pointer = *aligned_to;
                Ok(())
            }
            EventKind::Superseded { successor: _ } => {
                if self.superseded {
                    return Err(ConservationError::AlreadySuperseded);
                }
                self.superseded = true;
                Ok(())
            }
            // Unreachable: public operations and side-checked replay never
            // produce issuer-side events here.
            EventKind::Issued { .. }
            | EventKind::Dispatched { .. }
            | EventKind::WrittenOff { .. } => {
                unreachable!("issuer-side event on the holder ledger")
            }
        }
    }

    /// Accept a delivery: custody moves HERE (this event IS the ACK the
    /// issuer's ledger records). Punctuality (PadTapeRatchet's
    /// `ReceiveDelivery` guard): the range must start exactly at the holder's
    /// pointer, in order, no skip, no repeat. Duplicate (from, seq) ACKs are
    /// rejected (NoDoubleCustody); the seq must advance by exactly one.
    pub fn receive(
        &mut self,
        range: ByteRange,
        from: EndpointTag,
        seq: u64,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::DeliveryAcked { range, from, seq })?;
        self.push(EventKind::DeliveryAcked { range, from, seq });
        self.finish_mutation()
    }

    /// Resync (15 §4, 09 §3): align the holder FORWARD to `aligned_to` and
    /// burn the gap. Never rewinds: an `aligned_to` at or behind the current
    /// pointer returns [`ResyncOutcome::AlreadyInSync`] and touches nothing.
    /// The gap is *not* counted as received (it never arrived); the issuer
    /// side writes it off via [`IssuerLedger::write_off_outstanding_within`].
    /// A superseded stream refuses resyncs at the wrapper
    /// ([`crate::resync_holder_to_issuer`]): there is nothing left to align to.
    pub fn resync_forward(&mut self, aligned_to: u64) -> ResyncOutcome {
        if aligned_to <= self.pointer {
            return ResyncOutcome::AlreadyInSync;
        }
        let burned = ByteRange::new(self.pointer, aligned_to - self.pointer);
        self.pointer = aligned_to;
        self.push(EventKind::Resynced { aligned_to, burned });
        ResyncOutcome::Aligned { burned }
    }

    /// Dry-run of [`HolderLedger::consume`]: the exact error the
    /// consumption would get, with nothing applied. `ConsumeWatermark::
    /// record_frame` uses it to pre-validate both frame slices.
    pub fn can_consume(&self, range: ByteRange) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        if self.superseded {
            return Err(ConservationError::LedgerSuperseded);
        }
        if !self.received.covers(&range) {
            return Err(ConservationError::ConsumeWithoutDelivery(range));
        }
        if self.consumed.would_overlap(range) {
            return Err(ConservationError::OverlappingConsume(range));
        }
        Ok(())
    }

    /// Consume reserved material (it was carved and is now gone). Consumption
    /// without a covering delivery is the theft signal (09 §3: "a stolen
    /// range shows up as consumption without delivery") and is refused here.
    /// Refused on a superseded stream: compromise-alert material is burned,
    /// not spent (R-03).
    pub fn consume(&mut self, range: ByteRange) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::Consumed { range })?;
        self.push(EventKind::Consumed { range });
        self.finish_mutation()
    }

    /// Epoch-stamped consumption (the send guard's ledger mirror): records
    /// `ConsumedAt { range, epoch, seq }`, the pad bytes that protected
    /// frame `(epoch, seq)`, for the countable-compromise accounting. The
    /// (epoch, seq) watermark discipline lives in [`ConsumeWatermark`] (one
    /// per pad window); the byte-level no-reuse guard lives HERE (any
    /// overlapping re-consumption is refused across all windows).
    pub fn consume_at(
        &mut self,
        range: ByteRange,
        epoch: u32,
        seq: u64,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        self.apply(&EventKind::ConsumedAt { range, epoch, seq })?;
        self.push(EventKind::ConsumedAt { range, epoch, seq });
        self.finish_mutation()
    }

    /// Destroy reserved material under two-person control (unconsumed
    /// material must be destroyed, not silently dropped, the audit trail
    /// closes). Allowed after supersession: this IS the lifecycle's close.
    pub fn destroy(
        &mut self,
        range: ByteRange,
        cert: &DestructionCert,
    ) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        if cert.witness_a == cert.witness_b {
            return Err(ConservationError::WitnessesNotDistinct);
        }
        self.apply(&EventKind::Destroyed {
            range,
            cert: cert.id,
        })?;
        self.push(EventKind::Destroyed {
            range,
            cert: cert.id,
        });
        self.finish_mutation()
    }

    /// Supersede the stream (09 §3): the holder stops serving it, no more
    /// receives, no more consumption (compromise-alert material is burned,
    /// not spent; R-03). Reserved material closes under destruction
    /// certificate (two-person); resyncs are refused at the wrapper.
    pub fn supersede(&mut self, successor: Option<StreamId>) -> Result<(), ConservationError> {
        if self.poisoned {
            return Err(ConservationError::LedgerPoisoned);
        }
        if self.superseded {
            return Err(ConservationError::AlreadySuperseded);
        }
        self.push(EventKind::Superseded { successor });
        self.superseded = true;
        self.finish_mutation()
    }

    pub fn check_conservation(&self) -> Result<(), ConservationError> {
        if !self.counters.conservation_holds() {
            return Err(ConservationError::HolderConservationBroken(self.counters));
        }
        // The live `received` set is the RESERVED material (consumption and
        // destruction subtract from it); the counters are cumulative. Each
        // set must match its own counter exactly.
        if self.received.total() != self.counters.reserved
            || self.consumed.total() != self.counters.consumed
            || self.destroyed.total() != self.counters.destroyed
        {
            return Err(ConservationError::CounterLogMismatch);
        }
        Ok(())
    }

    /// Replay an event log into a fresh ledger (fork-freedom, holder side
    /// see [`IssuerLedger::replay`]; same continuity and load-time
    /// conservation checks). Issuer-side events in the log are a hard error.
    pub fn replay(
        stream: StreamId,
        events: &[LedgerEvent],
    ) -> Result<HolderLedger, ConservationError> {
        let mut lg = HolderLedger::new(stream);
        let mut expected_seq = 0u64;
        for ev in events {
            expected_seq += 1;
            if ev.seq != expected_seq {
                return Err(ConservationError::EventSeqGap {
                    got: ev.seq,
                    expected: expected_seq,
                });
            }
            match &ev.kind {
                EventKind::DeliveryAcked { .. }
                | EventKind::Consumed { .. }
                | EventKind::ConsumedAt { .. }
                | EventKind::Destroyed { .. }
                | EventKind::Resynced { .. }
                | EventKind::Superseded { .. } => lg.apply(&ev.kind)?,
                EventKind::Issued { .. }
                | EventKind::Dispatched { .. }
                | EventKind::WrittenOff { .. } => {
                    return Err(ConservationError::EventNotHolderSide(ev.seq));
                }
            }
            lg.events.push(ev.clone());
            lg.event_seq = ev.seq;
        }
        lg.finish_mutation()?;
        Ok(lg)
    }
}

/// An append-only destruction-certificate chain (09 §3: "the audit chain is
/// itself IT-authenticated"). Each certificate's MAC covers its
/// predecessor's tag, so the sequence is tamper-evident end to end: drop,
/// reorder, splice, or re-seal any link and the walk fails. Each link
/// consumes the next 16-byte slice of the audit pad, one-time, positional,
/// like every other pad consumption in the economy.
pub struct CertChain {
    stream: StreamId,
    audit_key: AffineKey,
    audit_pad: PadStream,
    next_id: DestructionCertId,
    certs: Vec<DestructionCert>,
}

impl CertChain {
    pub fn new(
        stream: StreamId,
        audit_key: AffineKey,
        audit_pad: PadStream,
        first_id: DestructionCertId,
    ) -> CertChain {
        CertChain {
            stream,
            audit_key,
            audit_pad,
            next_id: first_id,
            certs: Vec::new(),
        }
    }

    pub fn stream(&self) -> StreamId {
        self.stream
    }

    pub fn len(&self) -> usize {
        self.certs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    pub fn certs(&self) -> &[DestructionCert] {
        &self.certs
    }

    /// Seal and append one certificate over `range` under two-person
    /// control, linked to the previous certificate's tag.
    pub fn append(
        &mut self,
        range: ByteRange,
        witness_a: WitnessId,
        witness_b: WitnessId,
    ) -> Result<&DestructionCert, DestructionError> {
        // The chain's own invariant, enforced at the entry point: the
        // certified ranges are pairwise disjoint (each burned byte closes
        // exactly once - the ledger's `AlreadyDestroyed` guard, mirrored
        // here). `verify_chain` checks the same property, so an
        // unguarded append could build a chain that can never verify,
        // silently destroying the tamper-evidence of the audit chain.
        if self.certs.iter().any(|c| c.range.overlaps(&range)) {
            return Err(DestructionError::RangeAlreadyCertified(range));
        }
        let mut slice = self
            .audit_pad
            .take(16)
            .ok_or(DestructionError::AuditPadExhausted)?;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&slice.bytes);
        let prev_link = self
            .certs
            .last()
            .map(|c| c.tag)
            .unwrap_or_else(|| genesis_anchor(self.stream));
        let id = self.next_id;
        self.next_id += 1;
        let cert = DestructionCert::seal_with_link(
            id,
            self.stream,
            range,
            witness_a,
            witness_b,
            prev_link,
            self.audit_key,
            Tag(pad),
        )?;
        // Erase this append's working copies of the one-time audit pad
        // slice, the slice was never erased here before the CT audit
        // (finding CT-4): the PadSlice and the stack copy both went to
        // the heap/stack un-zeroed. The certificate's own `pad` field is
        // the shared artifact and travels by design.
        erase_bytes(&mut pad);
        slice.erase();
        self.certs.push(cert);
        Ok(self.certs.last().expect("just pushed"))
    }

    /// Walk the chain: every certificate verifies under the audit key, every
    /// link authenticates its predecessor (genesis = stream head), ids are
    /// strictly increasing, and the certified ranges are pairwise disjoint.
    pub fn verify_chain(&self) -> bool {
        let mut last_id: Option<DestructionCertId> = None;
        for (i, cert) in self.certs.iter().enumerate() {
            if cert.stream != self.stream || !cert.verify(self.audit_key) {
                return false;
            }
            let expected_link = if i == 0 {
                genesis_anchor(self.stream)
            } else {
                self.certs[i - 1].tag
            };
            if cert.prev_link != expected_link {
                return false;
            }
            if let Some(id) = last_id {
                if cert.id <= id {
                    return false;
                }
            }
            last_id = Some(cert.id);
        }
        for i in 0..self.certs.len() {
            for j in (i + 1)..self.certs.len() {
                if self.certs[i].range.overlaps(&self.certs[j].range) {
                    return false;
                }
            }
        }
        true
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
    /// A range whose end is not representable (`base + len` overflows u64):
    /// hostile log bytes or a hostile live call. Refused before any
    /// accounting, disjoint, representable ranges are exactly what bounds
    /// every counter by u64::MAX and keeps the arithmetic below
    /// overflow-free.
    RangeOverflow(ByteRange),
    DoubleAck(ByteRange),
    DoubleCustody(ByteRange),
    DispatchSeqGap {
        to: EndpointTag,
        seq: u64,
        expected_at_most: u64,
    },
    AckSeqMismatch {
        got: u64,
        expected: u64,
    },
    DeliveryNotPunctual {
        got: ByteRange,
        expected_base: u64,
    },
    ConsumeWithoutDelivery(ByteRange),
    DestroyRequiresWriteOff(ByteRange),
    /// Holder-side destruction of material not in received custody
    /// (already consumed, destroyed, or never delivered).
    DestroyRequiresCustody(ByteRange),
    /// The range was already certified destroyed (each burned byte closes
    /// exactly once).
    AlreadyDestroyed(ByteRange),
    /// Two-person control violated at the ledger event: the same witness
    /// signed twice.
    WitnessesNotDistinct,
    IssuerConservationBroken(IssuerCounters),
    HolderConservationBroken(HolderCounters),
    CounterLogMismatch,
    EventNotIssuerSide(u64),
    EventNotHolderSide(u64),
    /// The event log's sequence numbers are not continuous from 1, the log
    /// is truncated, spliced, or forked; refuse to load.
    EventSeqGap {
        got: u64,
        expected: u64,
    },
    /// A resync event would move the holder pointer backward, a rewind,
    /// which the ledger never takes (`ResyncRestamps`).
    ResyncRewind {
        aligned_to: u64,
        pointer: u64,
    },
    /// Runtime quarantine: a post-mutation conservation check failed and
    /// every further mutation is refused until the operator intervenes.
    LedgerPoisoned,
    /// The stream is superseded: no further issue/dispatch (issuer) or
    /// receive/consume (holder) on it (09 §3's lifecycle; R-03's burn rule).
    LedgerSuperseded,
    AlreadySuperseded,
    /// A consumption slot at or behind the series watermark: replay or
    /// reuse, refused with nothing applied.
    ConsumptionBehindWatermark {
        got: (u32, u64),
        watermark: (u32, u64),
    },
    /// A consumption slot that skips the watermark's next sequence
    /// out-of-ledger consumption (the silent-skips hazard's ledger form).
    ConsumptionNotPunctual {
        got: (u32, u64),
        expected_seq: u64,
    },
}

impl fmt::Display for ConservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConservationError::OverlappingIssue(r) => write!(f, "overlapping issue at {}", r),
            ConservationError::OverlappingAck(r) => write!(f, "overlapping ack at {}", r),
            ConservationError::OverlappingWriteOff(r) => {
                write!(f, "overlapping write-off at {}", r)
            }
            ConservationError::OverlappingReceive(r) => write!(f, "overlapping receive at {}", r),
            ConservationError::OverlappingConsume(r) => write!(f, "overlapping consume at {}", r),
            ConservationError::UnknownRange(r) => write!(f, "range {} was never issued", r),
            ConservationError::RangeNotOutstanding(r) => write!(f, "range {} not outstanding", r),
            ConservationError::RangeOverflow(r) => {
                write!(
                    f,
                    "range {} end not representable (base + len overflows u64)",
                    r
                )
            }
            ConservationError::DoubleAck(r) => write!(f, "double ack for {}", r),
            ConservationError::DoubleCustody(r) => write!(f, "double custody for {}", r),
            ConservationError::DispatchSeqGap {
                seq,
                expected_at_most,
                ..
            } => {
                write!(
                    f,
                    "dispatch seq {} beyond expected {}",
                    seq, expected_at_most
                )
            }
            ConservationError::AckSeqMismatch { got, expected } => {
                write!(
                    f,
                    "ack sequence mismatch: got {}, expected {}",
                    got, expected
                )
            }
            ConservationError::DeliveryNotPunctual { got, expected_base } => {
                write!(
                    f,
                    "delivery {} not punctual (expected base {})",
                    got, expected_base
                )
            }
            ConservationError::ConsumeWithoutDelivery(r) => {
                write!(f, "consumption without delivery at {}, theft signal", r)
            }
            ConservationError::DestroyRequiresWriteOff(r) => {
                write!(f, "destroy requires prior write-off at {}", r)
            }
            ConservationError::DestroyRequiresCustody(r) => {
                write!(f, "destroy requires {} in received custody", r)
            }
            ConservationError::AlreadyDestroyed(r) => write!(f, "{} was already destroyed", r),
            ConservationError::WitnessesNotDistinct => {
                write!(f, "destruction refused: the two witnesses are not distinct")
            }
            ConservationError::IssuerConservationBroken(c) => {
                write!(f, "issuer conservation broken: {:?}", c)
            }
            ConservationError::HolderConservationBroken(c) => {
                write!(f, "holder conservation broken: {:?}", c)
            }
            ConservationError::CounterLogMismatch => write!(f, "counters disagree with range sets"),
            ConservationError::EventNotIssuerSide(seq) => {
                write!(f, "event {} not issuer-side", seq)
            }
            ConservationError::EventNotHolderSide(seq) => {
                write!(f, "event {} not holder-side", seq)
            }
            ConservationError::EventSeqGap { got, expected } => {
                write!(
                    f,
                    "event seq {} breaks log continuity (expected {})",
                    got, expected
                )
            }
            ConservationError::ResyncRewind {
                aligned_to,
                pointer,
            } => {
                write!(
                    f,
                    "resync to {} would rewind pointer {}",
                    aligned_to, pointer
                )
            }
            ConservationError::LedgerPoisoned => {
                write!(
                    f,
                    "ledger poisoned: conservation broke; further mutations refused"
                )
            }
            ConservationError::LedgerSuperseded => {
                write!(f, "stream superseded: no further use of it")
            }
            ConservationError::AlreadySuperseded => write!(f, "stream already superseded"),
            ConservationError::ConsumptionBehindWatermark { got, watermark } => {
                write!(
                    f,
                    "consumption {:?} at or behind watermark {:?}, replay",
                    got, watermark
                )
            }
            ConservationError::ConsumptionNotPunctual { got, expected_seq } => {
                write!(
                    f,
                    "consumption {:?} skips the watermark (expected seq {})",
                    got, expected_seq
                )
            }
        }
    }
}

impl core::error::Error for ConservationError {}

/// Convenience: a one-line description for logs. (Kept tiny; the Display
/// impl is the real formatting.)
pub fn describe(err: &ConservationError) -> String {
    err.to_string()
}

#[cfg(test)]
mod review_systems_tests {
    use super::*;
    use crate::EndpointTag;
    use t3s_core::pad::StreamId;

    #[test]
    fn watermark_at_seq_max_never_reaches_the_add() {
        // review-systems: `ConsumeWatermark::check` computes `ws + 1` only
        // AFTER the `seq <= ws` early return, at ws = u64::MAX every
        // follow-up seq is behind the watermark, so the plain add is
        // unreachable and cannot overflow. This test pins the guard ORDER:
        // hoisting or reordering `ws + 1` would reintroduce the fuzzer's
        // overflow class (debug panic / release wrap) on hostile log bytes.
        let mut holder = HolderLedger::new(StreamId([9; 16]));
        holder
            .receive(ByteRange::new(0, 32), EndpointTag([1; 8]), 1)
            .expect("delivery");
        let mut wm = ConsumeWatermark::new(0);
        wm.record_frame(&mut holder, ByteRange::new(0, 16), None, 0, u64::MAX)
            .expect("first frame at the top of the seq space");
        assert!(matches!(
            wm.record_frame(&mut holder, ByteRange::new(16, 16), None, 0, u64::MAX),
            Err(ConservationError::ConsumptionBehindWatermark { .. })
        ));
        assert!(matches!(
            wm.record_frame(&mut holder, ByteRange::new(16, 16), None, 0, 0),
            Err(ConservationError::ConsumptionBehindWatermark { .. })
        ));
    }

    /// adv2 round 2: the dispatch history is a pure projection of the log
    /// of record, the surface the cross-ledger theft check reads. Acked and
    /// written-off dispatches stay in the history (dispatch is recorded
    /// before the delivery moves and is never un-recorded).
    #[test]
    fn dispatched_ranges_derive_from_the_log() {
        let mut lg = IssuerLedger::new(StreamId([9; 16]));
        assert!(lg.dispatched_ranges().is_empty());
        lg.issue(ByteRange::new(0, 100)).expect("issue");
        lg.dispatch(ByteRange::new(0, 32), EndpointTag([1; 8]), 1, 0)
            .expect("dispatch");
        lg.dispatch(ByteRange::new(32, 32), EndpointTag([1; 8]), 2, 0)
            .expect("dispatch");
        assert_eq!(
            lg.dispatched_ranges(),
            vec![ByteRange::new(0, 32), ByteRange::new(32, 32)]
        );
        lg.ack(ByteRange::new(0, 32), EndpointTag([1; 8]), 1)
            .expect("ack");
        lg.write_off(ByteRange::new(32, 32), WriteOffReason::LostInFlight)
            .expect("write off");
        assert_eq!(lg.dispatched_ranges().len(), 2);
    }
}
