//! The three establishment spans (15 §3) behind one uniform contract.
//!
//! Every span ends in the same artifact, a fresh pad carved into the
//! session layout, so records, epochs, and manifests are span-agnostic.
//! The spans here are **in-process state machines**: the flows are fully
//! implemented and ledger-checked, and the transport/CLI layers cut them at
//! message boundaries for the network demo (see docs/implementation-spec.md
//! §flows). The message-level cuts live in [`crate::wire`]; the in-process
//! flows drive exactly those encodings (the FINISH proofs ride the strict
//! wire form; the federated flow signs and verifies a real T3S-REQ under
//! T_A). This is the seam specialists scale out: delivery scheduling,
//! persistence, and federation routing attach here without changing the
//! carve contract.
//!
//! Every session and prep slot carries an [`EpochLabel`], the epoch policy
//! the delivered material opens under. The transport send guard's label must
//! match its pointer by construction (PadTapeRatchet 1.9), so establishment
//! supplies the label; transport never guesses it.
use crate::kdc::{
    check_finish, endpoint_receive_share, make_finish, recombine, EndpointTape, FinishIdentity,
    FinishProof, KdcId, KdcNode, MaskedShare,
};
use crate::source::{EntropyError, KeySource};
use crate::split::{threshold_recombine, SplitError, SplitStyle};
use crate::wire::{finish_decode, finish_encode, ReqCaps, ReqMessage};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use t3s_core::carve::{CarveError, CarveLayout, PrepEpoch, SessionCarve};
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Direction, Tag};
use t3s_core::pad::{erase_bytes, PadStream, StreamId};
use t3s_tape::EndpointTag;

/// The default epoch policy delivered with every session: 16 messages per
/// direction per epoch. At the default layout each direction's tagpad holds
/// 1024/16 = 64 messages, 4 full epochs before re-delivery.
pub const DEFAULT_MSGS_PER_EPOCH: u32 = 16;

/// Which span fed the carve, the end-to-end tier label (R7: "every byte in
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
    /// burned, not downgraded (R-03), `WriteOffReason::BurnedOnSignal`.
    InterimT2Labeled,
    /// Last resort of the ladder: plaintext with a loud announcement.
    /// A session must never be built at this tier by accident.
    PlaintextLoud,
}

impl Tier {
    /// 15 §6's explicit fallback ladder. Downgrades change the label, never
    /// silently: callers move down this list and MUST surface the new tier.
    pub fn fallback_ladder() -> &'static [Tier] {
        &[
            Tier::Ring,
            Tier::Federated,
            Tier::Physics,
            Tier::InterimT2Labeled,
            Tier::PlaintextLoud,
        ]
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

/// The epoch label delivered material rides with: which stream it opens, at
/// which epoch index, under which per-epoch message window. The transport
/// guard is built from this, the label cannot be guessed or drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochLabel {
    pub stream_id: StreamId,
    pub epoch0: u32,
    pub msgs_per_epoch: u32,
}

/// The uniform establishment product.
pub struct EstablishedSession {
    pub stream_id: StreamId,
    pub carve: SessionCarve,
    pub tier: Tier,
    pub layout: CarveLayout,
    /// The epoch policy this session's material opens under, rides with the
    /// delivered material (the transport send guard's input).
    pub label: EpochLabel,
    /// Key-verification tag (09 §2 item 7): both endpoints recompute it over
    /// their recombined/carved K and compare, catches mislabeled or
    /// divergent material (the mundane failure that kills deployments). Not
    /// an adversarial check; a checksum discipline under an audit key.
    pub ksv: Option<Tag>,
}

#[derive(Debug)]
pub enum SpanError {
    Entropy(EntropyError),
    Ledger(t3s_tape::ledger::ConservationError),
    Carve(CarveError),
    Msg(crate::wire::MsgError),
    NoTape(KdcId, EndpointTag),
    NoEndpointTapes(EndpointTag),
    NoBridgeTape(KdcId, KdcId),
    TapeExhausted(StreamId),
    TagpadExhausted,
    BadDeliveryTag,
    /// A delivery whose recorded base is not the holder's pointer, replay
    /// or reorder, rejected before any pad is consumed (I4's punctual
    /// receive, mirrored from the transport's RecvGuard).
    NonPunctualDelivery {
        got: u64,
        expected: u64,
    },
    RingMaterialExhausted,
    FederationTooSmall,
    /// The TLA machine requires `p # q`; a self-session is a caller bug.
    SelfSession,
    FinishFailed,
    /// The requested prep depth exceeds the window bound (15 §5: stored prep
    /// is m × |K|, bounded by design).
    PrepWindowTooDeep {
        requested: usize,
        max: usize,
    },
    /// The delivery federation shrank below the threshold's floor (08 §5.1:
    /// the qualified set needs ≥ t members).
    SplitUnderThreshold {
        active: usize,
        threshold: usize,
    },
}

impl core::fmt::Display for SpanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpanError::Entropy(e) => write!(f, "entropy: {}", e),
            SpanError::Ledger(e) => write!(f, "ledger: {}", e),
            SpanError::Carve(e) => write!(f, "carve: {:?}", e),
            SpanError::Msg(e) => write!(f, "message: {}", e),
            SpanError::NoTape(k, e) => write!(f, "no tape from KDC {:?} to {:?}", k.0, e.0),
            SpanError::NoEndpointTapes(e) => {
                write!(f, "endpoint {:?} has no commissioned tapes", e.0)
            }
            SpanError::NoBridgeTape(a, b) => {
                write!(f, "no bridge tape from KDC {:?} to {:?}", a.0, b.0)
            }
            SpanError::TapeExhausted(s) => write!(f, "tape {} exhausted, halt and resync", s),
            SpanError::TagpadExhausted => write!(f, "tagpad exhausted, halt and resync"),
            SpanError::BadDeliveryTag => write!(f, "delivery MAC failed"),
            SpanError::NonPunctualDelivery { got, expected } => {
                write!(
                    f,
                    "non-punctual delivery: base {}, expected {}",
                    got, expected
                )
            }
            SpanError::RingMaterialExhausted => write!(f, "ring material exhausted"),
            SpanError::FederationTooSmall => {
                write!(f, "federation needs ≥ 2 KDCs for split delivery")
            }
            SpanError::SelfSession => write!(f, "self-session refused (p ≠ q)"),
            SpanError::FinishFailed => write!(f, "FINISH MAC check failed"),
            SpanError::PrepWindowTooDeep { requested, max } => {
                write!(
                    f,
                    "prep window too deep: {} requested, max {}",
                    requested, max
                )
            }
            SpanError::SplitUnderThreshold { active, threshold } => {
                write!(
                    f,
                    "split under threshold: {} active KDCs, t = {}",
                    active, threshold
                )
            }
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
/// adversarial verifier, the fixed pad means it is not a one-time MAC; the
/// one-time-tag discipline for adversarial authentication stays in the
/// session MACs.
///
/// **DEMO-ONLY, never a production confirmation path (symbolic-audit F-1):** a KSV
/// binds the pad bytes, not the peer's participation, it carries no
/// session identity or direction, so an on-path adversary can reflect the
/// initiator's own KSV and make the initiator commit without the responder
/// having verified anything (`docs/symbolic/t3s-federated-diag-ksvonly.pv`
/// confirms the violation). The authenticated establishment is the FINISH
/// exchange; the KSV comparison is the demo's printed sanity check.
pub fn ksv_tag(pad: &[u8], audit_key: AffineKey) -> Tag {
    audit_key.sign_folded(&t3s_core::mac::message_blocks(pad), Tag([0u8; 16]))
}

/// Mutual FINISH (15 §3.3's last step): each endpoint signs a fresh nonce
/// under its carved send-key; the peer verifies under the matching receive
/// slice. Both directions. The proofs ride the strict wire form
/// ([`crate::wire::finish_encode`]/[`finish_decode`]), the in-process flow
/// exercises exactly the bytes the transport layer will cut.
fn mutual_finish(
    sess_a: &mut EstablishedSession,
    sess_b: &mut EstablishedSession,
    seq: u64,
    a: EndpointTag,
    b: EndpointTag,
) -> Result<(), SpanError> {
    let label = sess_a.label;
    debug_assert_eq!(
        label, sess_b.label,
        "both endpoints ride the same epoch label"
    );
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&seq.to_be_bytes());
    // Identity contexts (15 §3.3's binding + the model's hardened form): the
    // AB proof binds (Send, a, b); the BA proof binds (Recv, b, a).
    let id_ab = FinishIdentity {
        requester: a,
        peer: b,
        direction: Direction::Send,
    };
    let id_ba = FinishIdentity {
        requester: b,
        peer: a,
        direction: Direction::Recv,
    };
    // Direction discipline (transport's `Side` docs, 09 §2): tagpad_send
    // protects initiator→responder, tagpad_recv responder→initiator. The
    // verifier holds the IDENTICAL slice bytes and verifies under the
    // SIGNER's direction key, the skeleton verified under the opposite
    // slice's key, which could never pass (found by this wave's tests; the
    // spine's tests never drove establish_pair).
    //
    // Each `session_mac` moves the direction's ENTIRE remaining tagpad out
    // of the carve into the SessionMac it returns (the carve keeps an empty
    // placeholder), and dropping that MAC erases everything left
    // (`PadStream::drop`). Every proof MAC is therefore restored into its
    // carve the moment its last use ends, without the restore the sessions
    // this function returns hold EMPTY tagpads and `Session::from_carve`
    // fails with TagpadExhausted (review-crypto F3; regression-tested in
    // t3s-cli's `establishment_to_session` test). On the error paths the
    // MACs drop and erase, correct, because a failed establishment
    // discards both sessions. (Merge resolution: the spec-conformance sweep's
    // identity contexts combined with the crypto review's restore discipline.)
    let mut mac_a = sess_a.carve.session_mac(Direction::Send)?;
    let mut mac_b = sess_b.carve.session_mac(Direction::Send)?;
    let proof_ab = make_finish(&mut mac_a, nonce, &label, &id_ab)?;
    sess_a.carve.tagpad_send = mac_a.into_tagpad();
    let wire_ab = finish_encode(&proof_ab, &label, &id_ab);
    let fm = finish_decode(&wire_ab)?;
    if fm.requester != a || fm.peer != b || fm.label != label || fm.nonce != nonce {
        return Err(SpanError::FinishFailed);
    }
    let ok_ab = check_finish(
        &mut mac_b,
        &FinishProof {
            nonce: fm.nonce,
            tag: fm.tag,
        },
        &label,
        &id_ab,
    )?;
    sess_b.carve.tagpad_send = mac_b.into_tagpad();
    if !ok_ab {
        return Err(SpanError::FinishFailed);
    }
    let mut nonce_ba = nonce;
    nonce_ba[15] = 1;
    let mut mac_b2 = sess_b.carve.session_mac(Direction::Recv)?;
    let mut mac_a2 = sess_a.carve.session_mac(Direction::Recv)?;
    let proof_ba = make_finish(&mut mac_b2, nonce_ba, &label, &id_ba)?;
    sess_b.carve.tagpad_recv = mac_b2.into_tagpad();
    let wire_ba = finish_encode(&proof_ba, &label, &id_ba);
    let fm_ba = finish_decode(&wire_ba)?;
    if fm_ba.requester != b || fm_ba.peer != a || fm_ba.label != label || fm_ba.nonce != nonce_ba {
        return Err(SpanError::FinishFailed);
    }
    let ok_ba = check_finish(
        &mut mac_a2,
        &FinishProof {
            nonce: fm_ba.nonce,
            tag: fm_ba.tag,
        },
        &label,
        &id_ba,
    )?;
    sess_a.carve.tagpad_recv = mac_a2.into_tagpad();
    if !ok_ba {
        return Err(SpanError::FinishFailed);
    }
    Ok(())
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
// Span A, the local ring (15 §3.2)
// ---------------------------------------------------------------------------

/// Shared combinatorial ring material: both endpoints hold identical copies
/// of the same ring pad; a session carves the next slice from both copies in
/// lockstep. Mutual authentication is a WC-MAC challenge under the carved
/// session key, no directory contact, no metadata (15 §3.2). Possession IS
/// the authentication (07 §3); freshness is the monotone ring pointer both
/// copies consume in lockstep; the directory's role (the possession graph)
/// is the out-of-band fact that the two copies are identical.
pub struct RingSpan {
    /// A's copy of the ring pad stream.
    pub side_a: PadStream,
    /// B's copy (identical bytes, separate custody).
    pub side_b: PadStream,
    pub layout: CarveLayout,
    /// The epoch policy stamped on every session this span opens.
    pub msgs_per_epoch: u32,
    session_seq: u64,
}

impl RingSpan {
    pub fn new(side_a: PadStream, side_b: PadStream, layout: CarveLayout) -> RingSpan {
        RingSpan {
            side_a,
            side_b,
            layout,
            msgs_per_epoch: DEFAULT_MSGS_PER_EPOCH,
            session_seq: 0,
        }
    }

    /// Set the epoch policy stamped on sessions (16 by default).
    pub fn with_msgs_per_epoch(mut self, msgs_per_epoch: u32) -> RingSpan {
        assert!(msgs_per_epoch >= 1, "an epoch holds at least one message");
        self.msgs_per_epoch = msgs_per_epoch;
        self
    }

    fn next_session_id(&mut self, magic: u8) -> StreamId {
        self.session_seq += 1;
        let mut id = [0u8; 16];
        id[0] = magic;
        id[8..].copy_from_slice(&self.session_seq.to_be_bytes());
        StreamId(id)
    }

    fn label(&self, id: StreamId) -> EpochLabel {
        EpochLabel {
            stream_id: id,
            epoch0: 0,
            msgs_per_epoch: self.msgs_per_epoch,
        }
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
        let label = self.label(id);
        let slice_a = self
            .side_a
            .take(need)
            .ok_or(SpanError::RingMaterialExhausted)?;
        let slice_b = self
            .side_b
            .take(need)
            .ok_or(SpanError::RingMaterialExhausted)?;
        debug_assert_eq!(
            slice_a.offset, slice_b.offset,
            "ring copies carve in lockstep"
        );
        let carve_a = SessionCarve::carve(PadStream::new(id, slice_a.bytes), self.layout)?;
        let carve_b = SessionCarve::carve(PadStream::new(id, slice_b.bytes), self.layout)?;
        let mut sess_a = EstablishedSession {
            stream_id: id,
            carve: carve_a,
            tier: Tier::Ring,
            layout: self.layout,
            label,
            ksv: None,
        };
        let mut sess_b = EstablishedSession {
            stream_id: id,
            carve: carve_b,
            tier: Tier::Ring,
            layout: self.layout,
            label,
            ksv: None,
        };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq, a, b)?;
        Ok((sess_a, sess_b))
    }
}

// ---------------------------------------------------------------------------
// Span B, the federated split-delivery KDC handshake (15 §3.3, DD-9)
// ---------------------------------------------------------------------------

/// The internet-default span. Owns the KDC nodes (each with its own entropy
/// source), the endpoints' holder-side tapes, and the session sequence.
/// In-process: the CLI wires the same state machines across TCP.
pub struct FederatedSpan {
    pub kcds: Vec<KdcNode>,
    /// endpoint → its tapes (one per KDC, holder side), commissioned in
    /// federation order (tape i ↔ kcds[i]).
    pub endpoint_tapes: BTreeMap<EndpointTag, Vec<EndpointTape>>,
    pub layout: CarveLayout,
    /// The auditor's key for KSV tags (out-of-band commissioned, like the
    /// audit pad discipline of 09 §3).
    pub audit_key: AffineKey,
    /// The split-delivery share construction (DD-9 / DD-24). v0 default:
    /// [`SplitStyle::XorAll`], the recorded literal flow (IMPL-NOTES
    /// deviation 6) and the tape-cheapest path the demo and benches size
    /// for. The production design default per DD-24 is
    /// [`SplitStyle::Threshold`]; opt in via [`FederatedSpan::with_split_style`]
    /// (it costs n·|K| per node-endpoint per session, resize tape budgets
    /// before flipping the fleet default).
    pub split_style: SplitStyle,
    /// The epoch policy stamped on every session and prep slot.
    pub msgs_per_epoch: u32,
    session_seq: u64,
}

impl FederatedSpan {
    pub fn new(
        kcds: Vec<KdcNode>,
        layout: CarveLayout,
        audit_key: AffineKey,
    ) -> Result<FederatedSpan, SpanError> {
        if kcds.len() < 2 {
            return Err(SpanError::FederationTooSmall);
        }
        Ok(FederatedSpan {
            kcds,
            endpoint_tapes: BTreeMap::new(),
            layout,
            audit_key,
            split_style: SplitStyle::XorAll,
            msgs_per_epoch: DEFAULT_MSGS_PER_EPOCH,
            session_seq: 0,
        })
    }

    /// Choose the split style (DD-24's seam). Validates the threshold
    /// against the federation size: t ≥ 1 and t ≤ n.
    pub fn with_split_style(mut self, style: SplitStyle) -> Result<FederatedSpan, SpanError> {
        if let SplitStyle::Threshold { t } = style {
            if t == 0 || t > self.kcds.len() {
                return Err(SpanError::SplitUnderThreshold {
                    active: self.kcds.len(),
                    threshold: t,
                });
            }
        }
        self.split_style = style;
        Ok(self)
    }

    /// Set the epoch policy stamped on sessions (16 by default).
    pub fn with_msgs_per_epoch(mut self, msgs_per_epoch: u32) -> FederatedSpan {
        assert!(msgs_per_epoch >= 1, "an epoch holds at least one message");
        self.msgs_per_epoch = msgs_per_epoch;
        self
    }

    /// Commission tapes: every KDC generates tape material from its own
    /// source and hands the identical bytes to the endpoint via the ceremony
    /// abstraction (07 §6). The endpoint's holder ledger records receipt
    /// custody moves on the ceremony's ACK. The in-process commission drops
    /// the returned byte envelopes and erases them (CT audit CT-5): the
    /// holder tapes hold their copies now, and the envelope carries the
    /// MAC key head. A cross-process courier takes the envelope from
    /// `commission_tape` directly and must erase after delivery (the demo
    /// KDC does).
    pub fn commission(&mut self, endpoint: EndpointTag, tape_len: usize) -> Result<(), SpanError> {
        // A short tape is a delivery fault, not a caller-bug panic: the
        // KDC's `commission_tape` is the real guard and refuses anything
        // below the commissionable minimum (key + req region + one
        // delivery stride) with a clean `TapeExhausted` in every build
        // profile. The debug_assert that stood here fired in dev/test
        // (and the fuzz profile) for lengths the release build handles
        // cleanly - found by the RESE-31 semantic fuzz gate.
        let mut tapes = Vec::with_capacity(self.kcds.len());
        for kdc in self.kcds.iter_mut() {
            let (t, mut envelope) = kdc.commission_tape(endpoint, tape_len)?;
            tapes.push(t);
            erase_bytes(&mut envelope);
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

    fn label(&self, id: StreamId) -> EpochLabel {
        EpochLabel {
            stream_id: id,
            epoch0: 0,
            msgs_per_epoch: self.msgs_per_epoch,
        }
    }

    /// Zero every unmasked share buffer in place (the recombine inputs)
    /// they drop right after; without this the delivered key's ingredients
    /// land in freed heap (CT audit CT-5).
    fn erase_share_set(shares: &mut [Vec<u8>]) {
        for s in shares.iter_mut() {
            erase_bytes(s);
        }
    }

    /// 15 §3.3 step 1: build the T3S-REQ the entry flow starts with. The
    /// nonce IS the session stream id, it binds the request to the session
    /// it opens; freshness comes from the positional REQ pad, not the nonce.
    fn build_req(&self, a: EndpointTag, b: EndpointTag, id: StreamId) -> ReqMessage {
        let threshold_cap = match self.split_style {
            SplitStyle::Threshold { .. } => ReqCaps::THRESHOLD,
            SplitStyle::XorAll => 0,
        };
        ReqMessage {
            requester: a,
            peer: b,
            nonce: id.0,
            caps: ReqCaps(ReqCaps::PREP | threshold_cap),
            epoch_count: 0,
        }
    }

    /// Split-deliver one pad to both endpoints; returns the recombined K at
    /// each endpoint's side of the ledger. Shared by establish_pair and
    /// prep_deliver. Dispatches on the span's [`SplitStyle`]:
    ///
    /// * `XorAll`, each KDC generates a full-size uniform share from its
    ///   OWN source; the endpoint recombines K = ⊕ shares.
    /// * `Threshold { t }`, each KDC generates per-byte degree-(t−1)
    ///   polynomials from its OWN source and ships its n evaluations masked;
    ///   the endpoint assembles F(j) = ⊕_i f_i(j) and recovers K = F(0) by
    ///   Lagrange over t of the n columns (DD-24; dealer-free: no KDC sees
    ///   another's polynomial, so no KDC holds K).
    fn split_deliver(
        &mut self,
        a: EndpointTag,
        b: EndpointTag,
    ) -> Result<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>), SpanError> {
        let n = self.kcds.len();
        let k_len = self.layout.total();
        let mut masked_a: Vec<MaskedShare> = Vec::with_capacity(n);
        let mut masked_b: Vec<MaskedShare> = Vec::with_capacity(n);
        for i in 0..n {
            // Each KDC generates its share from ITS OWN source, entropy
            // diversity is the split's security parameter (08 §5).
            let payload = match self.split_style {
                SplitStyle::XorAll => self.kcds[i].random_share(k_len)?,
                SplitStyle::Threshold { t } => self.kcds[i].threshold_evals(k_len, t, n)?,
            };
            masked_a.push(self.kcds[i].deliver_share(a, &payload)?);
            masked_b.push(self.kcds[i].deliver_share(b, &payload)?);
        }
        let mut shares_a = Vec::with_capacity(n);
        let mut shares_b = Vec::with_capacity(n);
        {
            let tapes = self
                .endpoint_tapes
                .get_mut(&a)
                .ok_or(SpanError::NoEndpointTapes(a))?;
            for i in 0..n {
                shares_a.push(endpoint_receive_share(&mut tapes[i], &masked_a[i])?);
            }
        }
        {
            let tapes = self
                .endpoint_tapes
                .get_mut(&b)
                .ok_or(SpanError::NoEndpointTapes(b))?;
            for i in 0..n {
                shares_b.push(endpoint_receive_share(&mut tapes[i], &masked_b[i])?);
            }
        }
        // Custody completes: the endpoints' ACKs move the KDC-side ledgers.
        for i in 0..n {
            self.kcds[i].ack_delivery(a, &masked_a[i])?;
            self.kcds[i].ack_delivery(b, &masked_b[i])?;
        }
        // Recombine, then erase the unmasked share sets before they drop
        // (CT audit CT-5: the shares are the delivered key's ingredients).
        let (k_a, k_b) = match self.split_style {
            SplitStyle::XorAll => {
                let k_a = recombine(&shares_a);
                let k_b = recombine(&shares_b);
                Self::erase_share_set(&mut shares_a);
                Self::erase_share_set(&mut shares_b);
                (k_a, k_b)
            }
            SplitStyle::Threshold { t } => {
                let k_a = threshold_recombine(&shares_a, k_len, t, n);
                let k_b = threshold_recombine(&shares_b, k_len, t, n);
                Self::erase_share_set(&mut shares_a);
                Self::erase_share_set(&mut shares_b);
                let k_a = k_a.map_err(|e: SplitError| match e {
                    SplitError::UnderThreshold { active, threshold } => {
                        SpanError::SplitUnderThreshold { active, threshold }
                    }
                    SplitError::LengthMismatch { .. } => SpanError::BadDeliveryTag,
                    SplitError::BadShape => SpanError::BadDeliveryTag,
                })?;
                let k_b = k_b.map_err(|_| SpanError::BadDeliveryTag)?;
                (k_a, k_b)
            }
        };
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
            let carve_a =
                SessionCarve::carve(PadStream::new(id, k_a.into_boxed_slice()), self.layout)?;
            let carve_b =
                SessionCarve::carve(PadStream::new(id, k_b.into_boxed_slice()), self.layout)?;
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
        let id = self.next_session_id();
        // 15 §3.3 step 1: T3S-REQ {A, B, nonce, caps, epoch_count} signed
        // under T_A (the requester's tape to the entry KDC, kcds[0]) and
        // verified there, the message-level flow the transport layer cuts.
        let req = self.build_req(a, b, id);
        let wire_req = {
            let entry_kdc = self.kcds[0].id;
            let tapes = self
                .endpoint_tapes
                .get_mut(&a)
                .ok_or(SpanError::NoEndpointTapes(a))?;
            let tape = tapes
                .iter_mut()
                .find(|t| t.kdc == entry_kdc)
                .ok_or(SpanError::NoTape(entry_kdc, a))?;
            req.encode(tape)?
        };
        let delivered = ReqMessage::decode_verify(&wire_req, &mut self.kcds[0])?;
        debug_assert_eq!(delivered, req, "the REQ survived its own encode/decode");
        let (k_a, k_b) = self.split_deliver(a, b)?;
        let label = self.label(id);
        let ksv = ksv_tag(&k_a, self.audit_key);
        let carve_a = SessionCarve::carve(PadStream::new(id, k_a.into_boxed_slice()), self.layout)?;
        let carve_b = SessionCarve::carve(PadStream::new(id, k_b.into_boxed_slice()), self.layout)?;
        let mut sess_a = EstablishedSession {
            stream_id: id,
            carve: carve_a,
            tier: Tier::Federated,
            layout: self.layout,
            label,
            ksv: Some(ksv),
        };
        let mut sess_b = EstablishedSession {
            stream_id: id,
            carve: carve_b,
            tier: Tier::Federated,
            layout: self.layout,
            label,
            ksv: Some(ksv),
        };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq, a, b)?;
        Ok((sess_a, sess_b))
    }
}

// ---------------------------------------------------------------------------
// Span C, physics-supplied (15 §3.4)
// ---------------------------------------------------------------------------

/// Pairs provisioned with physics-fed pads consume them directly, KDC-free.
/// In-process, one [`KeySource`] fill represents the pair's shared physical
/// delivery (both ends hold the same pad, the courier/QKD link's product).
/// The pluggable source is the DD-5 seam: QKD/SKG drivers land here (see
/// [`crate::source::QkdSource`] / [`crate::source::SkgSource`], both
/// honestly SIMULATED until the certified drivers land).
pub struct PhysicsSpan {
    pub source: Box<dyn KeySource>,
    pub layout: CarveLayout,
    pub audit_key: AffineKey,
    /// The epoch policy stamped on every session this span opens.
    pub msgs_per_epoch: u32,
    session_seq: u64,
}

impl PhysicsSpan {
    pub fn new(
        source: Box<dyn KeySource>,
        layout: CarveLayout,
        audit_key: AffineKey,
    ) -> PhysicsSpan {
        PhysicsSpan {
            source,
            layout,
            audit_key,
            msgs_per_epoch: DEFAULT_MSGS_PER_EPOCH,
            session_seq: 0,
        }
    }

    /// Set the epoch policy stamped on sessions (16 by default).
    pub fn with_msgs_per_epoch(mut self, msgs_per_epoch: u32) -> PhysicsSpan {
        assert!(msgs_per_epoch >= 1, "an epoch holds at least one message");
        self.msgs_per_epoch = msgs_per_epoch;
        self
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
        let label = EpochLabel {
            stream_id: id,
            epoch0: 0,
            msgs_per_epoch: self.msgs_per_epoch,
        };
        let ksv = ksv_tag(&k, self.audit_key);
        let carve_a = SessionCarve::carve(
            PadStream::new(id, k.clone().into_boxed_slice()),
            self.layout,
        )?;
        let carve_b = SessionCarve::carve(PadStream::new(id, k.into_boxed_slice()), self.layout)?;
        let mut sess_a = EstablishedSession {
            stream_id: id,
            carve: carve_a,
            tier: Tier::Physics,
            layout: self.layout,
            label,
            ksv: Some(ksv),
        };
        let mut sess_b = EstablishedSession {
            stream_id: id,
            carve: carve_b,
            tier: Tier::Physics,
            layout: self.layout,
            label,
            ksv: Some(ksv),
        };
        mutual_finish(&mut sess_a, &mut sess_b, self.session_seq, a, b)?;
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
