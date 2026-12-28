//! The KDC federation, split delivery, no unilateral power (DD-9).
//!
//! A [`KdcNode`] is one federation member. Its tape to an endpoint is a pad
//! stream the KDC *issues* (it holds the issuer ledger); deliveries through
//! that tape are XOR-masked with the next tape bytes and MAC'd with a slice
//! of the same tape, all positionally consumed. The endpoint holds the
//! holder-side copy and ledger.
//!
//! Split generation (15 §3.3, 07 §8, DD-24): for a session key K of |K|
//! bytes, the federation members contribute shares per the span's
//! [`SplitStyle`](crate::split::SplitStyle), threshold polynomials (each
//! member's evaluations, from its OWN entropy source) or the literal v0 XOR
//!, and every delivery leaves the node XOR-masked under the endpoint's
//! tape. Each endpoint recomputes K from the delivered shares. Consequences,
//! all tested:
//!
//! * No KDC holds K: member i knows only its own contribution; K is uniform
//!   given any proper subset of contributions (I12).
//! * Tape consumption is O(m·|K|) per endpoint for the XOR style and
//!   O(m²·|K|) for the threshold style (the DKG construction's price
//!   flagged in the completion report).
//! * The ledger double-entries every delivery: custody on the KDC's issuer
//!   ledger moves only on the endpoint's ACK (`t3s-tape`).
//!
//! # Tape v1 positional layout (direction-split)
//!
//! IMPL-NOTES deviation 3's lesson (one shared undivided stream collides
//! under interleaved bidirectional consumption) applied to establishment
//! tapes: each direction consumes its OWN region, positionally, strictly
//! once. Both sides hold identical byte copies and derive identical regions.
//!
//! ```text
//! [ key: 32 B ]                   the positional affine key (a, b), read by both sides
//! [ req region: REQ_SLOTS × 16 B ] endpoint→KDC pads (T3S-REQ MACs)
//! [ delivery region: rest ]        KDC→endpoint strides: tag 16 B + mask bytes
//! ```
//!
//! The key bytes and the req region are ceremony-carved MAC material (the
//! 32-byte head IS the affine key; the req pads are one-time MAC pads); the
//! delivery ledger tracks the delivery region only, `issue` covers it from
//! region-local zero, and delivery ranges are region-local, so the holder's
//! punctuality guard (range.base == pointer) walks the delivery strides in
//! order. Req-pad consumption is deliberately outside the ledger: it is
//! MAC-pad parity between the two direction partners, re-established by
//! re-commission when exhausted (16 REQ slots per tape in v0).
use crate::source::KeySource;
use crate::split::threshold_evals_from;
use alloc::vec::Vec;
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Direction, Tag};
use t3s_core::pad::{erase_bytes, PadStream, StreamId};
use t3s_tape::{ByteRange, EndpointTag, HolderLedger, IssuerLedger};

/// Federation member identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct KdcId(pub [u8; 8]);

/// The |K| of a delivered session pad (15 §3.1: "say 4-16 KB, sized by
/// tier"); the skeleton default is the 4 KiB carve layout.
pub const SESSION_K_BYTES: usize = 4 * 1024;

/// Tape layout: the positional affine key occupies the tape head.
pub const TAPE_KEY_BYTES: usize = 32;
/// Tape layout: bytes per REQ MAC pad (one WC tag).
pub const TAPE_REQ_TAG_BYTES: usize = 16;
/// Tape layout: REQ MAC slots per tape (16 requests, then re-commission).
pub const TAPE_REQ_SLOTS: usize = 16;
/// Tape layout: the endpoint→KDC req region's total size.
pub const TAPE_REQ_REGION: usize = TAPE_REQ_SLOTS * TAPE_REQ_TAG_BYTES;
/// The minimum commissionable tape: key + req region + one delivery stride.
pub const TAPE_MIN_BYTES: usize = TAPE_KEY_BYTES + TAPE_REQ_REGION + TAPE_REQ_TAG_BYTES;
/// Inter-KDC bridge tape: the canonical-first→second region's size (16
/// BRIDGE MACs per direction; layout mirrors an endpoint tape).
pub const BRIDGE_REGION_BYTES: usize = 16 * TAPE_REQ_TAG_BYTES;

/// A delivery from one KDC to one endpoint: the masked share plus its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedShare {
    pub from: KdcId,
    pub to: EndpointTag,
    pub stream: StreamId,
    /// Delivery-region-local offset of this delivery's tag pad.
    pub base: u64,
    pub masked: Vec<u8>,
    pub tag: Tag,
}

/// Ops/diagnostics view of one tape's consumption state (counters only
/// never key bytes; the audit surface for the DD-9 state assertions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapeAudit {
    pub req_pads_remaining: u64,
    pub delivery_bytes_remaining: u64,
    pub delivery_bytes_erased: u64,
}

/// The KDC-side copy of its tape to one endpoint (issuer side).
pub struct KdcTape {
    pub endpoint: EndpointTag,
    pub stream: StreamId,
    /// KDC→endpoint delivery region (tags + masks), positionally consumed.
    pub delivery_pads: PadStream,
    /// Endpoint→KDC req-region copy: consumed only by `verify_req`, in
    /// lockstep with the endpoint's signatures.
    req_pads: PadStream,
    pub ledger: IssuerLedger,
    /// The MAC key for this tape's direction-separated tags: carved
    /// positionally from the tape head (32 bytes = affine key). The SAME key
    /// bytes live at the head of the endpoint's copy, possession is the
    /// authentication (07).
    tag_key: AffineKey,
    /// Outstanding dispatch sequence per direction (the receiver's ack count).
    next_seq: u64,
    /// The next ACK sequence this tape expects to record (custody events).
    next_ack_seq: u64,
}

impl KdcTape {
    pub fn tag_key(&self) -> AffineKey {
        self.tag_key
    }

    fn req_pads_remaining(&self) -> u64 {
        self.req_pads.remaining()
    }
}

/// The endpoint-side copy of one (endpoint, KDC) tape (holder side).
pub struct EndpointTape {
    pub kdc: KdcId,
    pub stream: StreamId,
    /// KDC→endpoint delivery region (tags + masks): consumed by
    /// `endpoint_receive_share`, positionally, in lockstep with the issuer.
    pub delivery_pads: PadStream,
    /// Endpoint→KDC req region: consumed by `sign_req`, one 16-byte pad per
    /// REQ, strictly in order.
    req_pads: PadStream,
    pub ledger: HolderLedger,
    tag_key: AffineKey,
    /// The holder's receive sequence for this tape (punctual ACK counter).
    next_recv_seq: u64,
}

impl EndpointTape {
    pub fn tag_key(&self) -> AffineKey {
        self.tag_key
    }

    /// Holder-side commission: the ceremony handed us these bytes; build the
    /// holder ledger and the positional MAC key exactly as the issuer did.
    /// (The 32-byte head IS the key, positional, not derived.)
    ///
    /// The delivered tape's storage copy is erased here: the regions above
    /// are COPIES, and the source envelope (which includes the 32-byte MAC
    /// key head) used to land in freed heap un-zeroed, CT audit CT-5.
    pub fn from_delivered(kdc: KdcId, stream_id: StreamId, mut bytes: Box<[u8]>) -> EndpointTape {
        let tag_key = tape_head_key(&bytes);
        let (req_pads, delivery_pads) = split_tape_regions(stream_id, &bytes);
        erase_bytes(&mut bytes);
        EndpointTape {
            kdc,
            stream: stream_id,
            delivery_pads,
            req_pads,
            ledger: HolderLedger::new(stream_id),
            tag_key,
            next_recv_seq: 1,
        }
    }

    /// Endpoint→KDC: sign a control message (e.g. T3S-REQ) under the next
    /// positional REQ pad. The pad is consumed strictly once, in order.
    pub fn sign_req(&mut self, preimage: &[u8]) -> Result<Tag, crate::span::SpanError> {
        let mut pad = self
            .req_pads
            .take(TAPE_REQ_TAG_BYTES)
            .ok_or(crate::span::SpanError::TapeExhausted(self.stream))?;
        let tag = pad_to_tag(&pad.bytes);
        pad.erase();
        Ok(self.tag_key.sign_folded(&message_blocks(preimage), tag))
    }
}

/// The tape's positional affine key: the 32-byte head IS `(a, b)`.
fn tape_head_key(bytes: &[u8]) -> AffineKey {
    let key_bytes: [u8; 32] = bytes[0..TAPE_KEY_BYTES]
        .try_into()
        .expect("tape ≥ 32 bytes (commission contract)");
    AffineKey {
        a: FieldElem::from_be_bytes(key_bytes[0..16].try_into().expect("16")),
        b: FieldElem::from_be_bytes(key_bytes[16..32].try_into().expect("16")),
    }
}

/// Derive the direction regions from the full tape bytes (both sides run
/// this identically over identical copies).
fn split_tape_regions(stream_id: StreamId, bytes: &[u8]) -> (PadStream, PadStream) {
    let req = PadStream::new(
        stream_id,
        Box::from(&bytes[TAPE_KEY_BYTES..TAPE_KEY_BYTES + TAPE_REQ_REGION]),
    );
    let delivery = PadStream::new(
        stream_id,
        Box::from(&bytes[TAPE_KEY_BYTES + TAPE_REQ_REGION..]),
    );
    (req, delivery)
}

fn pad_to_tag(bytes: &[u8]) -> Tag {
    Tag(bytes.as_ref().try_into().expect("16-byte MAC pad"))
}

/// The node's ACTIVE tape toward `endpoint`: the newest commission
/// (re-commission on exhaustion is the designed flow - IMPL-NOTES row
/// 184: 16 REQ slots per tape, then re-commission). An older tape stays
/// in the list with its ledger for the audit trail, but it is retired:
/// the endpoint's side replaced its copy at the same commission
/// (`FederatedSpan::commission` inserts a fresh tape vec), so signing
/// and verifying must pair the newest with the newest or the two sides
/// diverge and every later exchange fails. Found by the
/// semantic fuzz gate (re-commissioned endpoint: the KDC kept using the
/// stale tape's key and pads while the endpoint used the new ones).

/// One federation member.
pub struct KdcNode {
    pub id: KdcId,
    source: Box<dyn KeySource>,
    tapes: Vec<KdcTape>,
    bridges: Vec<BridgeTape>,
}

impl KdcNode {
    /// The node's ACTIVE tape toward `endpoint`: the newest commission
    /// (re-commission on exhaustion is the designed flow - IMPL-NOTES row
    /// 184: 16 REQ slots per tape, then re-commission). An older tape
    /// stays in the list with its ledger for the audit trail, but it is
    /// retired: the endpoint's side replaced its copy at the same
    /// commission (`FederatedSpan::commission` inserts a fresh tape
    /// vec), so signing and verifying must pair newest with newest or
    /// the two sides diverge and every later exchange fails. Found by
    /// the semantic fuzz gate (re-commissioned endpoint: the
    /// KDC kept using the stale tape's key and pads while the endpoint
    /// used the new ones).
    fn active_tape(
        &mut self,
        endpoint: EndpointTag,
    ) -> Result<&mut KdcTape, crate::span::SpanError> {
        let id = self.id;
        self.tapes
            .iter_mut()
            .rev()
            .find(|t| t.endpoint == endpoint)
            .ok_or(crate::span::SpanError::NoTape(id, endpoint))
    }

    pub fn new(id: KdcId, source: Box<dyn KeySource>) -> KdcNode {
        KdcNode {
            id,
            source,
            tapes: Vec::new(),
            bridges: Vec::new(),
        }
    }

    /// Commission a tape to `endpoint`: the KDC generates `len` tape bytes,
    /// issues the delivery region in its issuer ledger, and hands the
    /// identical bytes to the endpoint's holder ledger. The hand-off is the
    /// *ceremony* (07 §6): an institutional act, a courier, an enrollment
    /// ritual, a QKD link, represented by the returned byte envelope (the
    /// caller plays courier; in the demo that is a localhost TCP write,
    /// labeled honestly as such). No cryptography creates this trust; the
    /// ledger records it from birth.
    pub fn commission_tape(
        &mut self,
        endpoint: EndpointTag,
        len: usize,
    ) -> Result<(EndpointTape, alloc::vec::Vec<u8>), crate::span::SpanError> {
        if len < TAPE_MIN_BYTES {
            return Err(crate::span::SpanError::TapeExhausted(StreamId([0; 16])));
        }
        let mut bytes = alloc::vec![0u8; len];
        self.source
            .fill(&mut bytes)
            .map_err(|e| crate::span::SpanError::Entropy(e))?;
        // A commission mints its OWN stream id: the head is this node's id
        // (traceability, and the demo's replay routing reads the head), the
        // tail is fresh entropy from the node's source. Two commissions to
        // the same endpoint are therefore two distinct tapes. The former
        // pair-derived id made every re-commission re-issue the same
        // identity, and that same-stream-id re-issue had three concrete
        // consequences on the endpoint side: the persisted re-delivery check
        // fired on a legitimate re-commission (a fresh envelope under a held
        // id was treated as a conflicting rewrite), a coordinator retry
        // after a failed attempt drove fresh deliveries into the previous
        // attempt's tape positions and killed the endpoints it was
        // recovering, and a recorded delivery from the previous commission
        // was indistinguishable from the current commission's recovery
        // replay. Minting per-commission identities closes the class at the
        // root (the open register item's "fresh id per commission" rule).
        let stream_id = StreamId({
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&self.id.0);
            let mut fresh = [0u8; 8];
            self.source
                .fill(&mut fresh)
                .map_err(|e| crate::span::SpanError::Entropy(e))?;
            id[8..].copy_from_slice(&fresh);
            id
        });
        let tag_key = tape_head_key(&bytes);
        let delivery_len = (len - TAPE_KEY_BYTES - TAPE_REQ_REGION) as u64;
        let range = ByteRange::new(0, delivery_len);
        let mut ledger = IssuerLedger::new(stream_id);
        ledger
            .issue(range)
            .map_err(crate::span::SpanError::Ledger)?;
        let (req_pads, delivery_pads) = split_tape_regions(stream_id, &bytes);
        self.tapes.push(KdcTape {
            endpoint,
            stream: stream_id,
            delivery_pads,
            req_pads,
            ledger,
            tag_key,
            next_seq: 1,
            next_ack_seq: 1,
        });
        let endpoint_tape = EndpointTape {
            kdc: self.id,
            stream: stream_id,
            delivery_pads: PadStream::new(
                stream_id,
                Box::from(&bytes[TAPE_KEY_BYTES + TAPE_REQ_REGION..]),
            ),
            req_pads: PadStream::new(
                stream_id,
                Box::from(&bytes[TAPE_KEY_BYTES..TAPE_KEY_BYTES + TAPE_REQ_REGION]),
            ),
            ledger: HolderLedger::new(stream_id),
            tag_key,
            next_recv_seq: 1,
        };
        Ok((endpoint_tape, bytes))
    }

    /// Endpoint→KDC: verify a control message (e.g. T3S-REQ) under this
    /// node's copy of the endpoint's req region. The positional pad is
    /// consumed whether the verify passes or fails (pad parity is an
    /// invariant, not a hope).
    pub fn verify_req(
        &mut self,
        endpoint: EndpointTag,
        preimage: &[u8],
        tag: &Tag,
    ) -> Result<bool, crate::span::SpanError> {
        let tape = self.active_tape(endpoint)?;
        let mut pad = tape
            .req_pads
            .take(TAPE_REQ_TAG_BYTES)
            .ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
        let expected = pad_to_tag(&pad.bytes);
        pad.erase();
        Ok(tape
            .tag_key
            .verify_folded(&message_blocks(preimage), expected, tag))
    }

    /// Split-generate one share and deliver it masked to `endpoint` over this
    /// node's tape. Consumes tape positionally; ledger events on the issuer
    /// side. The share bytes leave this node only XOR-masked (DD-24's
    /// per-share one-time transport mask).
    pub fn deliver_share(
        &mut self,
        endpoint: EndpointTag,
        share: &[u8],
    ) -> Result<MaskedShare, crate::span::SpanError> {
        let node_id = self.id;
        let tape = self.active_tape(endpoint)?;
        // Positional consume: 16 tag bytes, then |share| mask bytes.
        let mut tag_pad = tape
            .delivery_pads
            .take(TAPE_REQ_TAG_BYTES)
            .ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
        let mut masked = share.to_vec();
        if tape.delivery_pads.xor_into(&mut masked).is_none() {
            // Tape exhausted mid-stride: erase the carved tag pad and the
            // share copy before unwinding, a bare `?` drops both into freed
            // heap un-zeroed (erasure review: same class as the sign/verify
            // CT findings).
            tag_pad.erase();
            erase_bytes(&mut masked);
            return Err(crate::span::SpanError::TapeExhausted(tape.stream));
        }
        // MAC over (stream id, base, length, masked bytes).
        let mut mac_input = Vec::with_capacity(16 + 8 + 8 + masked.len());
        mac_input.extend_from_slice(&tape.stream.0);
        mac_input
            .extend_from_slice(&(tag_pad.offset as u64 + TAPE_REQ_TAG_BYTES as u64).to_be_bytes());
        mac_input.extend_from_slice(&(masked.len() as u64).to_be_bytes());
        mac_input.extend_from_slice(&masked);
        let blocks = message_blocks(&mac_input);
        let tag = tape
            .tag_key
            .sign_folded(&blocks, pad_to_tag(&tag_pad.bytes));
        tag_pad.erase();
        let base = tag_pad.offset + TAPE_REQ_TAG_BYTES as u64;
        let range = ByteRange::new(
            tag_pad.offset,
            TAPE_REQ_TAG_BYTES as u64 + masked.len() as u64,
        );
        let seq = tape.next_seq;
        tape.next_seq += 1;
        tape.ledger
            .dispatch(range, endpoint, seq, 0)
            .map_err(crate::span::SpanError::Ledger)?;
        Ok(MaskedShare {
            from: node_id,
            to: endpoint,
            stream: tape.stream,
            base,
            masked,
            tag,
        })
    }

    /// The issuer-side ACK: custody of the delivery range moves.
    pub fn ack_delivery(
        &mut self,
        endpoint: EndpointTag,
        share: &MaskedShare,
    ) -> Result<(), crate::span::SpanError> {
        let tape = self.active_tape(endpoint)?;
        let range = ByteRange::new(
            share.base - TAPE_REQ_TAG_BYTES as u64,
            TAPE_REQ_TAG_BYTES as u64 + share.masked.len() as u64,
        );
        let seq = tape.next_ack_seq;
        tape.next_ack_seq += 1;
        tape.ledger
            .ack(range, endpoint, seq)
            .map_err(crate::span::SpanError::Ledger)
    }

    /// Generate `len` random bytes from this node's own source. A KDC's
    /// share randomness never leaves the node unmasked.
    pub fn random_share(&mut self, len: usize) -> Result<Vec<u8>, crate::span::SpanError> {
        let mut share = alloc::vec![0u8; len];
        self.source
            .fill(&mut share)
            .map_err(crate::span::SpanError::Entropy)?;
        Ok(share)
    }

    /// This node's threshold contribution (DD-24): per-byte degree-(t−1)
    /// polynomials over GF(2^8) from its OWN source, evaluated at the n
    /// wire-stable points 1..=n. Returns the flat evaluation vector
    /// `f(1) ‖ … ‖ f(n)` (n·|K| bytes) to be masked and shipped; the node's
    /// key contribution `f(0)` never leaves it.
    pub fn threshold_evals(
        &mut self,
        k_len: usize,
        t: usize,
        n: usize,
    ) -> Result<Vec<u8>, crate::span::SpanError> {
        let evals = threshold_evals_from(self.source.as_mut(), k_len, t, n)
            .map_err(crate::span::SpanError::Entropy)?;
        let mut flat = Vec::with_capacity(n * k_len);
        for e in evals {
            flat.extend_from_slice(&e);
        }
        Ok(flat)
    }

    /// Commission an inter-KDC bridge tape to `peer` (DD-9's federation mesh
    /// edge, 08 §5.1): this node generates the bytes, installs its own side,
    /// and returns the envelope for the peer's node, the same ceremony
    /// discipline as [`KdcNode::commission_tape`], KDC to KDC.
    pub fn commission_bridge(
        &mut self,
        peer: KdcId,
        len: usize,
    ) -> Result<alloc::vec::Vec<u8>, crate::span::SpanError> {
        let min_len = TAPE_KEY_BYTES + BRIDGE_REGION_BYTES + TAPE_REQ_TAG_BYTES;
        if len < min_len {
            return Err(crate::span::SpanError::TapeExhausted(StreamId([0; 16])));
        }
        let mut bytes = alloc::vec![0u8; len];
        self.source
            .fill(&mut bytes)
            .map_err(|e| crate::span::SpanError::Entropy(e))?;
        let tape = BridgeTape::from_envelope(self.id, peer, bytes.clone().into_boxed_slice());
        self.bridges.push(tape);
        Ok(bytes)
    }

    /// Install the peer side of a bridge tape from the ceremony envelope.
    pub fn install_bridge(&mut self, tape: BridgeTape) {
        self.bridges.push(tape);
    }

    fn bridge_with(&mut self, peer: KdcId) -> Result<&mut BridgeTape, crate::span::SpanError> {
        // Newest commission is the active bridge (re-commission on
        // exhaustion - IMPL-NOTES row 184): an older bridge stays in the
        // list with its ledger, but the peer's installed copy is the
        // newest one, so the lockstep pairing is newest-to-newest.
        self.bridges
            .iter_mut()
            .rev()
            .find(|b| b.peer == peer)
            .ok_or(crate::span::SpanError::NoBridgeTape(self.id, peer))
    }

    /// Send a BRIDGE-direction control message under T_AB's send pads.
    pub fn sign_bridge(
        &mut self,
        peer: KdcId,
        preimage: &[u8],
    ) -> Result<Tag, crate::span::SpanError> {
        let tape = self.bridge_with(peer)?;
        tape.sign(preimage)
    }

    /// Receive a BRIDGE-direction control message: verify under T_AB's
    /// receive pads (consumed regardless of outcome).
    pub fn verify_bridge(
        &mut self,
        peer: KdcId,
        preimage: &[u8],
        tag: &Tag,
    ) -> Result<bool, crate::span::SpanError> {
        let tape = self.bridge_with(peer)?;
        Ok(tape.verify(preimage, tag))
    }

    /// Honest-state assertion surface for the DD-9 property tests: counters
    /// only, the node's remaining pad bytes and erasure progress toward
    /// `endpoint`. The delivered-key-absence argument lives in the tests
    /// (delivered material + ledger surface), not in any byte readback.
    pub fn tape_audit(&self, endpoint: EndpointTag) -> Option<TapeAudit> {
        let tape = self.tapes.iter().rev().find(|t| t.endpoint == endpoint)?;
        Some(TapeAudit {
            req_pads_remaining: tape.req_pads_remaining(),
            delivery_bytes_remaining: tape.delivery_pads.remaining(),
            delivery_bytes_erased: tape.delivery_pads.erased_so_far(),
        })
    }

    /// Honest-state assertion for the DD-9 property test: the node's tape
    /// state contains no delivered key material in the clear (the test in
    /// `span.rs` recombines K and checks no KDC buffer equals it).
    pub fn tape_ids(&self) -> Vec<StreamId> {
        self.tapes.iter().map(|t| t.stream).collect()
    }
}

/// The institutional channel is deliberately NOT a trait here: the ceremony
/// is an institutional act (07 §6), and `commission_tape` returns the byte
/// envelope the human/courier/physical link carries. Wrapping that in a
/// "Courier" trait would fake a trust property the process boundary does not
/// have, the demo names its courier honestly (a localhost TCP write).

/// An inter-KDC tape (DD-9's mesh edge, 08 §5.1): BRIDGE MACs ride its
/// direction regions. Layout mirrors an endpoint tape, key head, then two
/// direction regions, with the regions assigned by CANONICAL PAIR ORDER
/// (lexicographically smaller KdcId sends from region 1), so both sides
/// derive identical direction assignments from identical bytes:
///
/// ```text
/// [ key: 32 B ][ region 1: BRIDGE_REGION_BYTES ][ region 2: rest ]
/// ```
///
/// region 1 carries messages canonical-first → canonical-second; region 2
/// the reverse. Each side consumes only its own direction's region,
/// positionally, strictly once.
pub struct BridgeTape {
    pub self_id: KdcId,
    pub peer: KdcId,
    pub stream: StreamId,
    key: AffineKey,
    send_pads: PadStream,
    recv_pads: PadStream,
}

impl BridgeTape {
    /// Build one side from the ceremony envelope (the generating KDC's
    /// envelope bytes; the peer installs with its own id as `self_id`).
    pub fn from_envelope(self_id: KdcId, peer: KdcId, mut bytes: Box<[u8]>) -> BridgeTape {
        let stream = bridge_stream_id(self_id, peer);
        let key = tape_head_key(&bytes);
        // Canonical direction split: region 1 belongs to the lexicographically
        // first id.
        let (r1, r2) = (
            &bytes[TAPE_KEY_BYTES..TAPE_KEY_BYTES + BRIDGE_REGION_BYTES],
            &bytes[TAPE_KEY_BYTES + BRIDGE_REGION_BYTES..],
        );
        let (send_bytes, recv_bytes) = if self_id <= peer { (r1, r2) } else { (r2, r1) };
        let tape = BridgeTape {
            self_id,
            peer,
            stream,
            key,
            send_pads: PadStream::new(stream, Box::from(send_bytes)),
            recv_pads: PadStream::new(stream, Box::from(recv_bytes)),
        };
        // The envelope's storage copy (including the 32-byte MAC key head)
        // is erased now that the regions are copied, CT audit CT-5.
        erase_bytes(&mut bytes);
        tape
    }

    pub fn sign(&mut self, preimage: &[u8]) -> Result<Tag, crate::span::SpanError> {
        let mut pad = self
            .send_pads
            .take(TAPE_REQ_TAG_BYTES)
            .ok_or(crate::span::SpanError::TapeExhausted(self.stream))?;
        let tag = pad_to_tag(&pad.bytes);
        pad.erase();
        Ok(self.key.sign_folded(&message_blocks(preimage), tag))
    }

    pub fn verify(&mut self, preimage: &[u8], tag: &Tag) -> bool {
        let Some(mut pad) = self.recv_pads.take(TAPE_REQ_TAG_BYTES) else {
            return false; // pads exhausted: reject without state damage
        };
        let expected = pad_to_tag(&pad.bytes);
        pad.erase();
        self.key
            .verify_folded(&message_blocks(preimage), expected, tag)
    }
}

/// Bridge tape identity: canonical pair order, so both sides agree on the
/// stream id before any bytes ship.
fn bridge_stream_id(a: KdcId, b: KdcId) -> StreamId {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&first.0);
    id[8..].copy_from_slice(&second.0);
    StreamId(id)
}

/// The endpoint side of the split: unmask every share with its tape copy and
/// recombine. Consumes the endpoint's tape positionally, ledger-checked
/// (I4's punctual receive: the range must start exactly at the holder's
/// pointer; the ACK sequence advances by exactly one, no double custody).
pub fn endpoint_receive_share(
    tape: &mut EndpointTape,
    share: &MaskedShare,
) -> Result<Vec<u8>, crate::span::SpanError> {
    debug_assert_eq!(tape.stream, share.stream, "share must ride its own tape");
    // Punctual pre-check (I4): the delivery's tag must start exactly at the
    // holder's pointer. Checked BEFORE anything is consumed, the old code
    // consumed the tag + mask pads first and let the ledger's late base
    // check reject, so one replayed captured delivery burned the next
    // stride's pads and desynced the tape past repair. A rejected frame
    // must move no state (the transport RecvGuard discipline, mirrored).
    let expected_base = tape.delivery_pads.next_offset() + TAPE_REQ_TAG_BYTES as u64;
    if share.base != expected_base {
        return Err(crate::span::SpanError::NonPunctualDelivery {
            got: share.base,
            expected: expected_base,
        });
    }
    let mut tag_pad = tape
        .delivery_pads
        .take(TAPE_REQ_TAG_BYTES)
        .ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
    let mut unmasked = share.masked.clone();
    if tape.delivery_pads.xor_into(&mut unmasked).is_none() {
        // Tape exhausted mid-stride: erase the carved tag pad before
        // unwinding. `unmasked` still holds the (attacker-visible) masked
        // bytes here, the pad slice is the material that must not linger.
        tag_pad.erase();
        return Err(crate::span::SpanError::TapeExhausted(tape.stream));
    }
    // Verify the delivery MAC against the positional tag bytes.
    let mut mac_input = Vec::with_capacity(16 + 8 + 8 + share.masked.len());
    mac_input.extend_from_slice(&share.stream.0);
    mac_input.extend_from_slice(&share.base.to_be_bytes());
    mac_input.extend_from_slice(&(share.masked.len() as u64).to_be_bytes());
    mac_input.extend_from_slice(&share.masked);
    let blocks = message_blocks(&mac_input);
    let pad = pad_to_tag(&tag_pad.bytes);
    tag_pad.erase();
    if !tape.tag_key.verify_folded(&blocks, pad, &share.tag) {
        // A failed delivery tag must not leave the unmasked share (the
        // key bytes the attacker's forged delivery would have planted)
        // in freed heap, erase before rejecting. CT audit CT-5.
        erase_bytes(&mut unmasked);
        return Err(crate::span::SpanError::BadDeliveryTag);
    }
    let range = ByteRange::new(
        tag_pad.offset,
        TAPE_REQ_TAG_BYTES as u64 + share.masked.len() as u64,
    );
    let seq = tape.next_recv_seq;
    // From here `unmasked` is the plaintext share, every early return must
    // erase it: a ledger refusal must not leave delivered key material in
    // freed heap.
    if let Err(e) = tape.ledger.receive(range, EndpointTag(share.from.0), seq) {
        erase_bytes(&mut unmasked);
        return Err(crate::span::SpanError::Ledger(e));
    }
    tape.next_recv_seq += 1;
    if let Err(e) = tape.ledger.consume(range) {
        erase_bytes(&mut unmasked);
        return Err(crate::span::SpanError::Ledger(e));
    }
    Ok(unmasked)
}

/// The recombination: K = ⊕ shares (the XorAll style). Pure XOR, the
/// split's privacy is information-theoretic, not computational. The
/// threshold style recombines in [`crate::split::threshold_recombine`].
pub fn recombine(shares: &[Vec<u8>]) -> Vec<u8> {
    debug_assert!(!shares.is_empty());
    let mut k = shares[0].clone();
    for s in &shares[1..] {
        debug_assert_eq!(k.len(), s.len());
        for (a, b) in k.iter_mut().zip(s.iter()) {
            *a ^= b;
        }
    }
    k
}

/// The FINISH exchange (15 §3.3's last step): each endpoint signs a nonce
/// under its fresh tagpad; each verifies under the matching slice.
pub struct FinishProof {
    pub nonce: [u8; 16],
    pub tag: Tag,
}

/// The identity context a FINISH proof binds: who proves, to whom, and which
/// direction the proof rides. 15 §3.3's normative sentence ("the FINISH tag
/// binds (nonce, epoch label, both endpoint identities)") and the
/// machine-validated hardened form (`docs/symbolic/t3s-federated.pv`:
/// `(dir, A, B, nonce, stream, epoch0, mpe)`) both name this bound set; the
/// label-only binding was F-2's half-fix (spec-conformance sweep D-8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinishIdentity {
    /// The proving endpoint's identity (as the wire form carries it).
    pub requester: EndpointTag,
    /// The peer the proof is addressed to.
    pub peer: EndpointTag,
    /// The SIGNER's direction: `Send` for the requester→peer proof, `Recv`
    /// for the reverse proof, the slice the proof is signed under.
    pub direction: Direction,
}

/// The FINISH MAC input: requester ‖ peer, then nonce, then stream id, then
/// direction ‖ epoch0 ‖ msgs/epoch, four fixed-width 16-byte blocks (the
/// tail pads the one-byte direction and two u32 fields with zeros; fixed
/// widths make the packing injective, no length prefix needed). Binds the
/// full identity/label tuple so a wire-delivered label or identity cannot be
/// rewritten past a valid tag (symbolic-audit F-2 / diag-label's hardened form the
/// primary model validates). The pad slot is bound by possession: the
/// signing slice IS the per-direction positional pad the model's (dir,
/// slot) pair names.
fn finish_blocks(
    nonce: [u8; 16],
    label: &crate::span::EpochLabel,
    id: &FinishIdentity,
) -> [t3s_core::field::FieldElem; 4] {
    let mut head = [0u8; 16];
    head[..8].copy_from_slice(&id.requester.0);
    head[8..].copy_from_slice(&id.peer.0);
    let mut tail = [0u8; 16];
    tail[0] = match id.direction {
        Direction::Send => 0,
        Direction::Recv => 1,
    };
    tail[1..5].copy_from_slice(&label.epoch0.to_be_bytes());
    tail[5..9].copy_from_slice(&label.msgs_per_epoch.to_be_bytes());
    [
        t3s_core::field::FieldElem::from_be_bytes(&head),
        t3s_core::field::FieldElem::from_be_bytes(&nonce),
        t3s_core::field::FieldElem::from_be_bytes(&label.stream_id.0),
        t3s_core::field::FieldElem::from_be_bytes(&tail),
    ]
}

/// Sign the FINISH proof under the identity context: the tag covers the
/// nonce, the epoch label, both endpoint identities, and the direction
/// (see [`finish_blocks`]).
pub fn make_finish(
    mac: &mut t3s_core::mac::SessionMac,
    nonce: [u8; 16],
    label: &crate::span::EpochLabel,
    id: &FinishIdentity,
) -> Result<FinishProof, crate::span::SpanError> {
    let tag = mac
        .sign(&finish_blocks(nonce, label, id))
        .ok_or(crate::span::SpanError::TagpadExhausted)?;
    Ok(FinishProof { nonce, tag })
}

pub fn check_finish(
    mac: &mut t3s_core::mac::SessionMac,
    proof: &FinishProof,
    label: &crate::span::EpochLabel,
    id: &FinishIdentity,
) -> Result<bool, crate::span::SpanError> {
    Ok(mac
        .verify(&finish_blocks(proof.nonce, label, id), &proof.tag)
        .ok_or(crate::span::SpanError::TagpadExhausted)?)
}

#[cfg(test)]
mod finish_tests {
    use super::*;
    use crate::span::EpochLabel;
    use t3s_core::carve::{CarveLayout, SessionCarve};
    use t3s_core::mac::Direction;
    use t3s_core::pad::{PadStream, StreamId};

    fn test_carve() -> SessionCarve {
        let bytes: alloc::vec::Vec<u8> = (0..8192u32)
            .map(|i| (i as u8).wrapping_mul(17).wrapping_add(5))
            .collect();
        SessionCarve::carve(
            PadStream::new(StreamId([9; 16]), bytes.into_boxed_slice()),
            CarveLayout::DEFAULT,
        )
        .expect("carve fits")
    }

    fn label() -> EpochLabel {
        EpochLabel {
            stream_id: StreamId([4; 16]),
            epoch0: 0,
            msgs_per_epoch: 16,
        }
    }

    /// The full hardened bound set: same nonce/label/bytes under a different
    /// identity context must NOT verify (15 §3.3 binds both endpoint
    /// identities; the label-only form was F-2's half-fix).
    #[test]
    fn finish_proof_fails_under_a_different_identity_context() {
        let mut signer = test_carve();
        let mut mac_sign = signer.session_mac(Direction::Send).expect("send mac");
        let id_a = FinishIdentity {
            requester: EndpointTag([1; 8]),
            peer: EndpointTag([2; 8]),
            direction: Direction::Send,
        };
        let proof = make_finish(&mut mac_sign, [7u8; 16], &label(), &id_a).expect("sign");
        // Verifier with the same session bytes but a WRONG identity context.
        let mut verifier = test_carve();
        let mut mac_verify = verifier.session_mac(Direction::Send).expect("send mac");
        let id_wrong_peer = FinishIdentity {
            requester: EndpointTag([1; 8]),
            peer: EndpointTag([3; 8]),
            direction: Direction::Send,
        };
        assert!(!check_finish(&mut mac_verify, &proof, &label(), &id_wrong_peer).expect("verify"));
        let id_wrong_requester = FinishIdentity {
            requester: EndpointTag([9; 8]),
            peer: EndpointTag([2; 8]),
            direction: Direction::Send,
        };
        // Fresh verifier copy: the wrong check above already consumed its slice.
        let mut verifier2 = test_carve();
        let mut mac_verify2 = verifier2.session_mac(Direction::Send).expect("send mac");
        assert!(
            !check_finish(&mut mac_verify2, &proof, &label(), &id_wrong_requester).expect("verify")
        );
        // The correct context verifies.
        let mut verifier3 = test_carve();
        let mut mac_verify3 = verifier3.session_mac(Direction::Send).expect("send mac");
        assert!(check_finish(&mut mac_verify3, &proof, &label(), &id_a).expect("verify"));
    }

    /// Direction confusion: a Send-direction proof must not verify as a
    /// Recv-direction proof (the model's `dirab ≠ dirba`).
    #[test]
    fn finish_proof_fails_under_direction_confusion() {
        let mut signer = test_carve();
        let mut mac_sign = signer.session_mac(Direction::Send).expect("send mac");
        let id_send = FinishIdentity {
            requester: EndpointTag([1; 8]),
            peer: EndpointTag([2; 8]),
            direction: Direction::Send,
        };
        let proof = make_finish(&mut mac_sign, [7u8; 16], &label(), &id_send).expect("sign");
        let mut verifier = test_carve();
        let mut mac_verify = verifier.session_mac(Direction::Recv).expect("recv mac");
        let id_recv = FinishIdentity {
            requester: EndpointTag([1; 8]),
            peer: EndpointTag([2; 8]),
            direction: Direction::Recv,
        };
        assert!(!check_finish(&mut mac_verify, &proof, &label(), &id_recv).expect("verify"));
    }
}

/// Direction helper for readability at call sites.
pub fn opposite(d: t3s_core::mac::Direction) -> t3s_core::mac::Direction {
    match d {
        t3s_core::mac::Direction::Send => t3s_core::mac::Direction::Recv,
        t3s_core::mac::Direction::Recv => t3s_core::mac::Direction::Send,
    }
}

// Kani bounded proofs for the FINISH wiring (harness source in docs/kani/;
// see docs/kani-report.md). Declared inside module `kdc` so the private
// finish_blocks is reachable via super. cfg(kani): compiled only by `cargo kani`.
#[cfg(kani)]
#[path = "../../../docs/kani/establish_proofs.rs"]
mod kani_finish_proofs;
