//! The KDC federation — split delivery, no unilateral power (DD-9).
//!
//! A [`KdcNode`] is one federation member. Its tape to an endpoint is a pad
//! stream the KDC *issues* (it holds the issuer ledger); deliveries through
//! that tape are XOR-masked with the next tape bytes and MAC'd with a slice
//! of the same tape, all positionally consumed (tape v0 layout, below). The
//! endpoint holds the holder-side copy and ledger.
//!
//! Split generation (15 §3.3, 07 §8): for a session key K of |K| bytes, each
//! of the m federation members generates its own random share `s_i` from its
//! OWN entropy source, and ships `s_i ⊕ next(T_{endpoint,i})` to each
//! endpoint. Each endpoint recomputes `K = ⊕_i s_i`. Consequences, all
//! tested:
//!
//! * No KDC holds K: member i knows only `s_i`; K is uniform given any
//!   proper subset of shares.
//! * Tape consumption is O(m·|K|) per endpoint (linear in federation size,
//!   08 §4's session-count pricing).
//! * The ledger double-entries every delivery: custody on the KDC's issuer
//!   ledger moves only on the endpoint's ACK (`t3s-tape`).
//!
//! # Tape v0 positional layout (per delivery, one stream)
//!
//! ```text
//! [ req_tagpad: 16B (the endpoint→KDC direction's MAC pad) ]
//! [ delivery_tagpad: 16B (KDC→endpoint direction's MAC pad) ]
//! [ mask bytes: |K| ]
//! ```
//! Positions are consumed in order, strictly once. This is a skeleton
//! simplification (one stream, fixed stride); the specialist seam is
//! `kdc::TapeLayout` (see docs/IMPL-NOTES.md).
use crate::source::KeySource;
use alloc::boxed::Box;
use alloc::vec::Vec;
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Direction, SessionMac, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_tape::{ByteRange, EndpointTag, HolderLedger, IssuerLedger};

/// Federation member identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct KdcId(pub [u8; 8]);

/// The |K| of a delivered session pad (15 §3.1: "say 4–16 KB, sized by
/// tier"); the skeleton default is the 4 KiB carve layout.
pub const SESSION_K_BYTES: usize = 4 * 1024;

/// A delivery from one KDC to one endpoint: the masked share plus its tag.
#[derive(Clone, Debug)]
pub struct MaskedShare {
    pub from: KdcId,
    pub to: EndpointTag,
    pub stream: StreamId,
    pub base: u64,
    pub masked: Vec<u8>,
    pub tag: Tag,
}

/// The KDC-side copy of its tape to one endpoint (issuer side).
pub struct KdcTape {
    pub endpoint: EndpointTag,
    pub stream: StreamId,
    pub mask_stream: PadStream,
    pub ledger: IssuerLedger,
    /// The MAC key for this tape's direction-separated tags: carved
    /// positionally from the tape head (32 bytes = affine key). The SAME key
    /// bytes live at the head of the endpoint's copy — possession is the
    /// authentication (07).
    tag_key: AffineKey,
    /// Outstanding dispatch sequence per direction (the receiver's ack count).
    next_seq: u64,
}

impl KdcTape {
    pub fn tag_key(&self) -> AffineKey {
        self.tag_key
    }
}

/// The endpoint-side copy of one (endpoint, KDC) tape (holder side).
pub struct EndpointTape {
    pub kdc: KdcId,
    pub stream: StreamId,
    pub mask_stream: PadStream,
    pub ledger: HolderLedger,
    tag_key: AffineKey,
}

impl EndpointTape {
    pub fn tag_key(&self) -> AffineKey {
        self.tag_key
    }

    /// Holder-side commission: the ceremony handed us these bytes; build the
    /// holder ledger and the positional MAC key exactly as the issuer did.
    /// (The 32-byte head IS the key — positional, not derived.)
    pub fn from_delivered(kdc: KdcId, stream_id: StreamId, bytes: Box<[u8]>) -> EndpointTape {
        let key_bytes: [u8; 32] = bytes[0..32].try_into().expect("tape ≥ 32 bytes (commission contract)");
        let tag_key = AffineKey {
            a: FieldElem::from_be_bytes(key_bytes[0..16].try_into().expect("16")),
            b: FieldElem::from_be_bytes(key_bytes[16..32].try_into().expect("16")),
        };
        EndpointTape {
            kdc,
            stream: stream_id,
            mask_stream: PadStream::new(stream_id, bytes),
            ledger: HolderLedger::new(stream_id),
            tag_key,
        }
    }
}

/// One federation member.
pub struct KdcNode {
    pub id: KdcId,
    source: Box<dyn KeySource>,
    tapes: Vec<KdcTape>,
}

impl KdcNode {
    pub fn new(id: KdcId, source: Box<dyn KeySource>) -> KdcNode {
        KdcNode { id, source, tapes: Vec::new() }
    }

    /// Commission a tape to `endpoint`: the KDC generates `len` tape bytes,
    /// issues them in its issuer ledger, and hands the identical bytes to
    /// the endpoint's holder ledger. The hand-off is the *ceremony* (07 §6):
    /// an institutional act — a courier, an enrollment ritual, a QKD link —
    /// represented by the returned byte envelope (the caller plays courier;
    /// in the demo that is a localhost TCP write, labeled honestly as such).
    /// No cryptography creates this trust; the ledger records it from birth.
    pub fn commission_tape(
        &mut self,
        endpoint: EndpointTag,
        len: usize,
    ) -> Result<(EndpointTape, alloc::vec::Vec<u8>), crate::span::SpanError> {
        if len < 32 {
            return Err(crate::span::SpanError::TapeExhausted(StreamId([0; 16])));
        }
        let mut bytes = alloc::vec![0u8; len];
        self.source.fill(&mut bytes).map_err(|e| crate::span::SpanError::Entropy(e))?;
        let stream_id = StreamId({
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&self.id.0);
            id[8..].copy_from_slice(&endpoint.0);
            id
        });
        // The tape's first 32 bytes are the positional MAC key (both sides).
        let key_bytes: [u8; 32] = bytes[0..32].try_into().expect("len ≥ 32 enforced above");
        let tag_key = AffineKey {
            a: FieldElem::from_be_bytes(key_bytes[0..16].try_into().expect("16")),
            b: FieldElem::from_be_bytes(key_bytes[16..32].try_into().expect("16")),
        };
        let range = ByteRange::new(0, len as u64);
        let mut ledger = IssuerLedger::new(stream_id);
        ledger.issue(range).map_err(crate::span::SpanError::Ledger)?;
        let mask_stream = PadStream::new(stream_id, bytes.clone().into_boxed_slice());
        self.tapes.push(KdcTape {
            endpoint,
            stream: stream_id,
            mask_stream,
            ledger,
            tag_key,
            next_seq: 1,
        });
        let endpoint_tape = EndpointTape {
            kdc: self.id,
            stream: stream_id,
            mask_stream: PadStream::new(stream_id, bytes.clone().into_boxed_slice()),
            ledger: HolderLedger::new(stream_id),
            tag_key,
        };
        Ok((endpoint_tape, bytes))
    }

    /// Split-generate one share and deliver it masked to `endpoint` over this
    /// node's tape. Consumes tape positionally; ledger events on the issuer
    /// side. The share bytes leave this node only XOR-masked.
    pub fn deliver_share(
        &mut self,
        endpoint: EndpointTag,
        share: &[u8],
    ) -> Result<MaskedShare, crate::span::SpanError> {
        let tape = self
            .tapes
            .iter_mut()
            .find(|t| t.endpoint == endpoint)
            .ok_or(crate::span::SpanError::NoTape(self.id, endpoint))?;
        // Positional consume: 16 tag bytes, then |share| mask bytes.
        let tag_pad = tape.mask_stream.take(16).ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
        let mut masked = share.to_vec();
        tape.mask_stream
            .xor_into(&mut masked)
            .ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
        // MAC over (stream id, base, length, masked bytes).
        let mut mac_input = Vec::with_capacity(16 + 8 + 8 + masked.len());
        mac_input.extend_from_slice(&tape.stream.0);
        mac_input.extend_from_slice(&(tag_pad.offset as u64 + 16).to_be_bytes());
        mac_input.extend_from_slice(&(masked.len() as u64).to_be_bytes());
        mac_input.extend_from_slice(&masked);
        let blocks = t3s_core::mac::message_blocks(&mac_input);
        let tag = tape.tag_key.sign_folded(&blocks, Tag(tag_pad.bytes.as_ref().try_into().expect("16")));
        let base = tag_pad.offset + 16;
        let range = ByteRange::new(tag_pad.offset, 16 + masked.len() as u64);
        let seq = tape.next_seq;
        tape.next_seq += 1;
        tape.ledger.dispatch(range, endpoint, seq, 0).map_err(crate::span::SpanError::Ledger)?;
        Ok(MaskedShare { from: self.id, to: endpoint, stream: tape.stream, base, masked, tag })
    }

    /// The issuer-side ACK: custody of the delivery range moves.
    pub fn ack_delivery(&mut self, endpoint: EndpointTag, share: &MaskedShare) -> Result<(), crate::span::SpanError> {
        let tape = self
            .tapes
            .iter_mut()
            .find(|t| t.endpoint == endpoint)
            .ok_or(crate::span::SpanError::NoTape(self.id, endpoint))?;
        let range = ByteRange::new(share.base - 16, 16 + share.masked.len() as u64);
        tape.ledger.ack(range, endpoint, 1).map_err(crate::span::SpanError::Ledger)
    }

    /// Generate `len` random bytes from this node's own source. A KDC's
    /// share randomness never leaves the node unmasked.
    pub fn random_share(&mut self, len: usize) -> Result<Vec<u8>, crate::span::SpanError> {
        let mut share = alloc::vec![0u8; len];
        self.source.fill(&mut share).map_err(crate::span::SpanError::Entropy)?;
        Ok(share)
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
/// have — the demo names its courier honestly (a localhost TCP write).

/// The endpoint side of the split: unmask every share with its tape copy and
/// recombine. Consumes the endpoint's tape positionally, ledger-checked.
pub fn endpoint_receive_share(
    tape: &mut EndpointTape,
    share: &MaskedShare,
) -> Result<Vec<u8>, crate::span::SpanError> {
    debug_assert_eq!(tape.stream, share.stream, "share must ride its own tape");
    let tag_pad = tape.mask_stream.take(16).ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
    let mut unmasked = share.masked.clone();
    tape.mask_stream
        .xor_into(&mut unmasked)
        .ok_or(crate::span::SpanError::TapeExhausted(tape.stream))?;
    // Verify the delivery MAC against the positional tag bytes.
    let mut mac_input = Vec::with_capacity(16 + 8 + 8 + share.masked.len());
    mac_input.extend_from_slice(&share.stream.0);
    mac_input.extend_from_slice(&share.base.to_be_bytes());
    mac_input.extend_from_slice(&(share.masked.len() as u64).to_be_bytes());
    mac_input.extend_from_slice(&share.masked);
    let blocks = t3s_core::mac::message_blocks(&mac_input);
    let pad = Tag(tag_pad.bytes.as_ref().try_into().expect("16"));
    if !tape.tag_key.verify_folded(&blocks, pad, &share.tag) {
        return Err(crate::span::SpanError::BadDeliveryTag);
    }
    let range = ByteRange::new(tag_pad.offset, 16 + share.masked.len() as u64);
    tape.ledger.receive(range, EndpointTag(share.from.0), 1).map_err(crate::span::SpanError::Ledger)?;
    tape.ledger.consume(range).map_err(crate::span::SpanError::Ledger)?;
    Ok(unmasked)
}

/// The recombination: K = ⊕ shares. Pure XOR — the split's privacy is
/// information-theoretic, not computational.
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

pub fn make_finish(mac: &mut SessionMac, nonce: [u8; 16]) -> Result<FinishProof, crate::span::SpanError> {
    let block = FieldElem::from_be_bytes(&nonce);
    let tag = mac.sign(&[block]).ok_or(crate::span::SpanError::TagpadExhausted)?;
    Ok(FinishProof { nonce, tag })
}

pub fn check_finish(mac: &mut SessionMac, proof: &FinishProof) -> Result<bool, crate::span::SpanError> {
    let block = FieldElem::from_be_bytes(&proof.nonce);
    Ok(mac.verify(&[block], &proof.tag).ok_or(crate::span::SpanError::TagpadExhausted)?)
}

/// Direction helper for readability at call sites.
pub fn opposite(d: Direction) -> Direction {
    match d {
        Direction::Send => Direction::Recv,
        Direction::Recv => Direction::Send,
    }
}
