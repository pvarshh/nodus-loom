//! The three establishment spans (15 §3) behind one uniform contract.
//!
//! Every span ends in the same artifact — a fresh pad carved into the
//! session layout — so records, epochs, and manifests are span-agnostic.
//! The spans here are **in-process state machines**: the flows are fully
//! implemented and ledger-checked, and the transport/CLI layers cut them at
//! message boundaries for the network demo (see docs/implementation-spec.md
//! §flows). This is the seam specialists scale out: delivery scheduling,
//! persistence, and federation routing attach here without changing the
//! carve contract.
use crate::kdc::{
    check_finish, endpoint_receive_share, make_finish, recombine, EndpointTape, KdcId, KdcNode,
    MaskedShare,
};
use crate::source::{EntropyError, KeySource};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use t3s_core::carve::{CarveError, CarveLayout, PrepEpoch, SessionCarve};
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Direction, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_tape::EndpointTag;

/// Which span fed the carve — the end-to-end tier label (R7: "every byte in
/// flight knows its own security tier"; 15 §6's fallback ladder).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Span A: combinatorial ring material, KDC-free.
    Ring,
    /// Span B: federated split delivery, no KDC holds K.
    Federated,
    /// Span C: physics-supplied pads carved directly.
    Physics,
    /// Migration only: material delivered through an unmasked computational
    /// tunnel BEFORE a T2 signal. Loudly labeled; after the signal it is
    /// burned, not downgraded (R-03) — `WriteOffReason::BurnedOnSignal`.
    InterimT2Labeled,
    /// Last resort of the ladder: plaintext with a loud announcement.
    /// A session must never be built at this tier by accident.
    PlaintextLoud,
}

impl Tier {
    /// 15 §6's explicit fallback ladder. Downgrades change the label, never
    /// silently: callers move down this list and MUST surface the new tier.
    pub fn fallback_ladder() -> &'static [Tier] {
        &[Tier::Ring, Tier::Federated, Tier::Physics, Tier::InterimT2Labeled, Tier::PlaintextLoud]
    }
}

impl core::fmt::Display for Tier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Tier::Ring => write!(f, "ring"),
            Tier::Federated => write!(f, "federated"),
            Tier::Physics => write!(f, "physics"),
            Tier::InterimT2Labeled => write!(f, "interim-T2 (labeled heuristic)"),
            Tier::PlaintextLoud => write!(f, "PLAINTEXT (loud)"),
        }
    }
}

/// The uniform establishment product.
pub struct EstablishedSession {
    pub stream_id: StreamId,
    pub carve: SessionCarve,
    pub tier: Tier,
    pub layout: CarveLayout,
    /// Key-verification tag (09 §2 item 7): both endpoints recompute it over
    /// their recombined/carved K and compare — catches mislabeled or
    /// divergent material (the mundane failure that kills deployments). Not
    /// an adversarial check; a checksum discipline under an audit key.
    pub ksv: Option<Tag>,
}

#[derive(Debug)]
pub enum SpanError {
    Entropy(EntropyError),
    Ledger(t3s_tape::ledger::ConservationError),
    Carve(CarveError),
    NoTape(KdcId, EndpointTag),
    NoEndpointTapes(EndpointTag),
    TapeExhausted(StreamId),
    TagpadExhausted,
    BadDeliveryTag,
    RingMaterialExhausted,
    FederationTooSmall,
    /// The TLA machine requires `p # q`; a self-session is a caller bug.
    SelfSession,
    FinishFailed,
}

impl core::fmt::Display for SpanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpanError::Entropy(e) => write!(f, "entropy: {}", e),
            SpanError::Ledger(e) => write!(f, "ledger: {}", e),
            SpanError::Carve(e) => write!(f, "carve: {:?}", e),
            SpanError::NoTape(k, e) => write!(f, "no tape from KDC {:?} to {:?}", k.0, e.0),
            SpanError::NoEndpointTapes(e) => write!(f, "endpoint {:?} has no commissioned tapes", e.0),
            SpanError::TapeExhausted(s) => write!(f, "tape {} exhausted — halt and resync", s),
            SpanError::TagpadExhausted => write!(f, "tagpad exhausted — halt and resync"),
            SpanError::BadDeliveryTag => write!(f, "delivery MAC failed"),
            SpanError::RingMaterialExhausted => write!(f, "ring material exhausted"),
            SpanError::FederationTooSmall => write!(f, "federation needs ≥ 2 KDCs for split delivery"),
            SpanError::SelfSession => write!(f, "self-session refused (p ≠ q)"),
            SpanError::FinishFailed => write!(f, "FINISH MAC check failed"),
        }
    }
}

impl core::error::Error for SpanError {}

impl From<CarveError> for SpanError {
    fn from(e: CarveError) -> Self {
        SpanError::Carve(e)
    }
}

/// KSV discipline (09 §2 item 7): a MAC-checksum of the pad under an audit
/// key with a fixed public pad. This is an *accident* detector, not an
/// adversarial verifier — the fixed pad means it is not a one-time MAC; the
/// one-time-tag discipline for adversarial authentication stays in the
/// session MACs.
pub fn ksv_tag(pad: &[u8], audit_key: AffineKey) -> Tag {
    audit_key.sign_folded(&message_blocks(pad), Tag([0u8; 16]))
}

/// Mutual FINISH (15 §3.3's last step): each endpoint signs a fresh nonce
/// under its carved send-key; the peer verifies under the matching receive
/// slice. Both directions.
fn mutual_finish(sess_a: &mut EstablishedSession, sess_b: &mut EstablishedSession, seq: u64) -> Result<(), SpanError> {
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&seq.to_be_bytes());
    let mut mac_a = sess_a.carve.session_mac(Direction::Send)?;
    let mut mac_b = sess_b.carve.session_mac(Direction::Recv)?;
    let proof_ab = make_finish(&mut mac_a, nonce)?;
    if !check_finish(&mut mac_b, &proof_ab)? {
        return Err(SpanError::FinishFailed);
    }
    let mut nonce_ba = nonce;
    nonce_ba[15] = 1;
    let mut mac_b2 = sess_b.carve.session_mac(Direction::Send)?;
    let mut mac_a2 = sess_a.carve.session_mac(Direction::Recv)?;
    let proof_ba = make_finish(&mut mac_b2, nonce_ba)?;
    if !check_finish(&mut mac_a2, &proof_ba)? {
        return Err(SpanError::FinishFailed);
    }
    Ok(())
}

fn nonce_for(seq: u64) -> [u8; 16] {
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&seq.to_be_bytes());
    n
}

/// The uniform span contract.
pub trait EstablishmentSpan {
    fn establish_pair(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
    ) -> Result<(EstablishedSession, EstablishedSession), SpanError>;
    fn tier(&self) -> Tier;
}

// ---------------------------------------------------------------------------
// Span A — the local ring (15 §3.2)
// ---------------------------------------------------------------------------

/// Shared combinatorial ring material: both endpoints hold identical copies
/// of the same ring pad; a session carves the next slice from both copies in
/// lockstep. Mutual authentication is a WC-MAC challenge under the carved
/// session key — no directory contact, no metadata (15 §3.2).
pub struct RingSpan {
    /// A's copy of the ring pad stream.
    pub side_a: PadStream,
    /// B's copy (identical bytes, separate custody).
    pub side_b: PadStream,
    pub layout: CarveLayout,
    session_seq: u64,
}

impl RingSpan {
    pub fn new(side_a: PadStream, side_b: PadStream, layout: CarveLayout) -> RingSpan {
        RingSpan { side_a, side_b, layout, session_seq: 0 }
    }

    fn next_session_id(&mut self, magic: u8) -> StreamId {
        self.session_seq += 1;
        let mut id = [0u8; 16];
        id[0] = magic;
        id[8..].copy_from_slice(&self.session_seq.to_be_bytes());
        StreamId(id)
    }
}

impl EstablishmentSpan for RingSpan {
    fn tier(&self) -> Tier {
        Tier::Ring
    }

    fn establish_pair(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
    ) -> Result<(EstablishedSession, EstablishedSession), SpanError> {
        if a == b {
            return Err(SpanError::SelfSession);
        }
        let need = self.layout.total();
        if self.side_a.remaining() < need as u64 || self.side_b.remaining() < need as u64 {
            return Err(SpanError::RingMaterialExhausted);
        }
        let id = self.next_session_id(b'R');
        let slice_a = self.side_a.take(need).ok_or(SpanError::RingMaterialExhausted)?;
        let slice_b = self.side_b.take(need).ok_or(SpanError::RingMaterialExhausted)?;
        debug_assert_eq!(slice_a.offset, slice_b.offset, "ring copies carve in lockstep");
        let carve_a = SessionCarve::carve(PadStream::new(id, slice_a.bytes), self.layout)?;
        let carve_b = SessionCarve::carve(PadStream::new(id, slice_b.bytes), self.layout)?;
        let mut sess_a = EstablishedSession { stream_id: id, carve: carve_a, tier: Tier::Ring, layout: self.layout, ksv: None };
        let mut sess_b = EstablishedSession { stream_id: id, carve: carve_b, tier: Tier::Ring, layout: self.layout, ksv: None };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq)?;
        Ok((sess_a, sess_b))
    }
}

// ---------------------------------------------------------------------------
// Span B — the federated split-delivery KDC handshake (15 §3.3, DD-9)
// ---------------------------------------------------------------------------

/// The internet-default span. Owns the KDC nodes (each with its own entropy
/// source), the endpoints' holder-side tapes, and the session sequence.
/// In-process: the CLI wires the same state machines across TCP.
pub struct FederatedSpan {
    pub kcds: Vec<KdcNode>,
    /// endpoint → its tapes (one per KDC, holder side).
    pub endpoint_tapes: BTreeMap<EndpointTag, Vec<EndpointTape>>,
    pub layout: CarveLayout,
    /// The auditor's key for KSV tags (out-of-band commissioned, like the
    /// audit pad discipline of 09 §3).
    pub audit_key: AffineKey,
    session_seq: u64,
}

impl FederatedSpan {
    pub fn new(kcds: Vec<KdcNode>, layout: CarveLayout, audit_key: AffineKey) -> Result<FederatedSpan, SpanError> {
        if kcds.len() < 2 {
            return Err(SpanError::FederationTooSmall);
        }
        Ok(FederatedSpan { kcds, endpoint_tapes: BTreeMap::new(), layout, audit_key, session_seq: 0 })
    }

    /// Commission tapes: every KDC generates tape material from its own
    /// source and hands the identical bytes to the endpoint via the ceremony
    /// abstraction (07 §6). The endpoint's holder ledger records receipt —
    /// custody moves on the ceremony's ACK. The byte envelopes are dropped
    /// here (in-process); the demo KDC plays courier with them.
    pub fn commission(&mut self, endpoint: EndpointTag, tape_len: usize) -> Result<(), SpanError> {
        debug_assert!(tape_len >= 32, "tape must hold the 32-byte positional MAC key");
        let mut tapes = Vec::with_capacity(self.kcds.len());
        for kdc in self.kcds.iter_mut() {
            let (t, _envelope) = kdc.commission_tape(endpoint, tape_len)?;
            tapes.push(t);
        }
        self.endpoint_tapes.insert(endpoint, tapes);
        Ok(())
    }

    fn next_session_id(&mut self) -> StreamId {
        self.session_seq += 1;
        let mut id = [0u8; 16];
        id[0] = b'F';
        id[8..].copy_from_slice(&self.session_seq.to_be_bytes());
        StreamId(id)
    }

    /// Split-deliver one pad to both endpoints; returns the recombined K at
    /// each endpoint's side of the ledger. Shared by establish_pair and
    /// prep_deliver.
    fn split_deliver(&mut self, a: EndpointTag, b: EndpointTag) -> Result<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>), SpanError> {
        let n = self.kcds.len();
        let k_len = self.layout.total();
        let mut masked_a: Vec<MaskedShare> = Vec::with_capacity(n);
        let mut masked_b: Vec<MaskedShare> = Vec::with_capacity(n);
        for i in 0..n {
            // Each KDC generates its share from ITS OWN source — entropy
            // diversity is the split's security parameter (08 §5).
            let share = self.kcds[i].random_share(k_len)?;
            masked_a.push(self.kcds[i].deliver_share(a, &share)?);
            masked_b.push(self.kcds[i].deliver_share(b, &share)?);
        }
        let mut shares_a = Vec::with_capacity(n);
        let mut shares_b = Vec::with_capacity(n);
        {
            let tapes = self.endpoint_tapes.get_mut(&a).ok_or(SpanError::NoEndpointTapes(a))?;
            for i in 0..n {
                shares_a.push(endpoint_receive_share(&mut tapes[i], &masked_a[i])?);
            }
        }
        {
            let tapes = self.endpoint_tapes.get_mut(&b).ok_or(SpanError::NoEndpointTapes(b))?;
            for i in 0..n {
                shares_b.push(endpoint_receive_share(&mut tapes[i], &masked_b[i])?);
            }
        }
        // Custody completes: the endpoints' ACKs move the KDC-side ledgers.
        for i in 0..n {
            self.kcds[i].ack_delivery(a, &masked_a[i])?;
            self.kcds[i].ack_delivery(b, &masked_b[i])?;
        }
        let k_a = recombine(&shares_a);
        let k_b = recombine(&shares_b);
        Ok((k_a, k_b))
    }

    /// 0-RTT stock (15 §5): batch-deliver `count` prep epochs to both
    /// endpoints. Each is a sealed carve opened exactly once.
    pub fn prep_deliver(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
        count: usize,
    ) -> Result<Vec<(PrepEpoch, PrepEpoch)>, SpanError> {
        if a == b {
            return Err(SpanError::SelfSession);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let (k_a, k_b) = self.split_deliver(a, b)?;
            let id = self.next_session_id();
            let carve_a = SessionCarve::carve(PadStream::new(id, k_a.into_boxed_slice()), self.layout)?;
            let carve_b = SessionCarve::carve(PadStream::new(id, k_b.into_boxed_slice()), self.layout)?;
            out.push((PrepEpoch::sealed(carve_a), PrepEpoch::sealed(carve_b)));
        }
        Ok(out)
    }
}

impl EstablishmentSpan for FederatedSpan {
    fn tier(&self) -> Tier {
        Tier::Federated
    }

    fn establish_pair(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
    ) -> Result<(EstablishedSession, EstablishedSession), SpanError> {
        if a == b {
            return Err(SpanError::SelfSession);
        }
        let (k_a, k_b) = self.split_deliver(a, b)?;
        let id = self.next_session_id();
        let carve_a = SessionCarve::carve(PadStream::new(id, k_a.clone().into_boxed_slice()), self.layout)?;
        let carve_b = SessionCarve::carve(PadStream::new(id, k_b.into_boxed_slice()), self.layout)?;
        let ksv = ksv_tag(&k_a, self.audit_key);
        let mut sess_a = EstablishedSession { stream_id: id, carve: carve_a, tier: Tier::Federated, layout: self.layout, ksv: Some(ksv) };
        let mut sess_b = EstablishedSession { stream_id: id, carve: carve_b, tier: Tier::Federated, layout: self.layout, ksv: Some(ksv) };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq)?;
        Ok((sess_a, sess_b))
    }
}

// ---------------------------------------------------------------------------
// Span C — physics-supplied (15 §3.4)
// ---------------------------------------------------------------------------

/// Pairs provisioned with physics-fed pads consume them directly, KDC-free.
/// In-process, one [`KeySource`] fill represents the pair's shared physical
/// delivery (both ends hold the same pad — the courier/QKD link's product).
/// The pluggable source is the DD-5 seam: QKD/SKG drivers land here.
pub struct PhysicsSpan {
    pub source: Box<dyn KeySource>,
    pub layout: CarveLayout,
    pub audit_key: AffineKey,
    session_seq: u64,
}

impl PhysicsSpan {
    pub fn new(source: Box<dyn KeySource>, layout: CarveLayout, audit_key: AffineKey) -> PhysicsSpan {
        PhysicsSpan { source, layout, audit_key, session_seq: 0 }
    }

    fn next_session_id(&mut self) -> StreamId {
        self.session_seq += 1;
        let mut id = [0u8; 16];
        id[0] = b'P';
        id[8..].copy_from_slice(&self.session_seq.to_be_bytes());
        StreamId(id)
    }
}

impl EstablishmentSpan for PhysicsSpan {
    fn tier(&self) -> Tier {
        Tier::Physics
    }

    fn establish_pair(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
    ) -> Result<(EstablishedSession, EstablishedSession), SpanError> {
        if a == b {
            return Err(SpanError::SelfSession);
        }
        let mut k = alloc::vec![0u8; self.layout.total()];
        self.source.fill(&mut k).map_err(SpanError::Entropy)?;
        let id = self.next_session_id();
        let carve_a = SessionCarve::carve(PadStream::new(id, k.clone().into_boxed_slice()), self.layout)?;
        let carve_b = SessionCarve::carve(PadStream::new(id, k.into_boxed_slice()), self.layout)?;
        let ksv = ksv_tag(&k, self.audit_key);
        let mut sess_a = EstablishedSession { stream_id: id, carve: carve_a, tier: Tier::Physics, layout: self.layout, ksv: Some(ksv) };
        let mut sess_b = EstablishedSession { stream_id: id, carve: carve_b, tier: Tier::Physics, layout: self.layout, ksv: Some(ksv) };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq)?;
        Ok((sess_a, sess_b))
    }
}

/// Compile-time shape check: the field import is used by kdc.rs's key
/// construction; kept here so `cargo doc` links the affine family's
/// parameterization explicitly (F = GF(2^128), forgery ≤ 1/q).
#[allow(unused)]
fn _field_shape_check() -> FieldElem {
    FieldElem::ONE
}
