//! Message-level encodings for the establishment flow (15 §3.3) — the
//! payload each establishment control frame carries inside wire v0's frame
//! envelope (`FrameType::Req/Bridge/Delivery/Finish` in t3s-transport; the
//! frame and its outer tag are transport's, the message contents and their
//! tape-MAC discipline are this crate's). This is IMPL-NOTES deviation 14's
//! Wire-encoding item: REQ/BRIDGE ride the wire as first-class MAC'd messages.
//!
//! Strict parsing throughout (28 §4's tiny-parser rule): truncation,
//! trailing bytes, oversized lengths, and unknown capability bits are hard
//! errors. Every MAC'd message consumes its tape's positional 16-byte pad —
//! a replayed or reordered message verifies against the WRONG pad and is
//! rejected (REPLAY-IMPOSSIBLE at the message level; I2/I4's mirror).
use crate::kdc::{EndpointTape, FinishProof, KdcId, KdcNode, MaskedShare};
use crate::span::{EpochLabel, SpanError};
use alloc::vec::Vec;
use t3s_core::mac::Tag;
use t3s_core::pad::StreamId;
use t3s_tape::EndpointTag;

const TAG_LEN: usize = 16;
/// The frame envelope bounds its payload at u16 — no establishment message
/// may exceed it (the link's 64 KiB cap is tighter still).
const MAX_MESSAGE_LEN: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgError {
    Truncated { need: usize, got: usize },
    TrailingBytes { got: usize, expected: usize },
    TooLong { got: usize, max: usize },
    UnknownCaps(u8),
    BadTag,
    MacExhausted,
}

impl core::fmt::Display for MsgError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MsgError::Truncated { need, got } => {
                write!(f, "truncated message: need {need}, got {got}")
            }
            MsgError::TrailingBytes { got, expected } => {
                write!(f, "trailing bytes: got {got}, expected {expected}")
            }
            MsgError::TooLong { got, max } => write!(f, "message too long: {got} > {max}"),
            MsgError::UnknownCaps(c) => write!(f, "unknown capability bits: 0x{c:02x}"),
            MsgError::BadTag => write!(f, "message MAC failed"),
            MsgError::MacExhausted => write!(f, "tape MAC pads exhausted — halt and resync"),
        }
    }
}

impl core::error::Error for MsgError {}

impl From<MsgError> for SpanError {
    fn from(e: MsgError) -> Self {
        SpanError::Msg(e)
    }
}

// ---------------------------------------------------------------------------
// T3S-REQ {A, B, nonce, caps, epoch_count} — WC-MAC over tape T_A
// ---------------------------------------------------------------------------

/// Requester capabilities (wire v0 bitfield; unknown bits are parse errors,
/// the forward-compatible extension point's hard-fail rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReqCaps(pub u8);

impl ReqCaps {
    /// The requester will accept pre-positioned prep epochs (15 §5).
    pub const PREP: u8 = 0x01;
    /// The requester is threshold-capable (`SplitStyle::Threshold`, DD-24).
    pub const THRESHOLD: u8 = 0x02;
    pub const KNOWN: u8 = Self::PREP | Self::THRESHOLD;

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

/// 15 §3.3 step 1: `A → KDC_A T3S-REQ {A, B, nonce_A, caps, epoch_count}`,
/// MAC'd under the requester's tape `T_A` (positional 16-byte pad under the
/// tape's affine key). The nonce is the request's identity — it binds the
/// REQ to the session stream it opens; freshness comes from the positional
/// pad, never from the nonce's entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReqMessage {
    pub requester: EndpointTag,
    pub peer: EndpointTag,
    pub nonce: [u8; 16],
    pub caps: ReqCaps,
    /// Prep epochs the requester wants pre-positioned (15 §5; 0 =
    /// establishment only).
    pub epoch_count: u16,
}

const REQ_PREIMAGE_LEN: usize = 8 + 8 + 16 + 1 + 2; // 35
const REQ_WIRE_LEN: usize = REQ_PREIMAGE_LEN + TAG_LEN;

impl ReqMessage {
    /// The exact bytes the tape MAC covers (the wire form minus its tag).
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REQ_PREIMAGE_LEN);
        out.extend_from_slice(&self.requester.0);
        out.extend_from_slice(&self.peer.0);
        out.extend_from_slice(&self.nonce);
        out.push(self.caps.0);
        out.extend_from_slice(&self.epoch_count.to_le_bytes());
        out
    }

    /// Endpoint side: sign under T_A and return the full wire form
    /// (preimage ‖ tag, 51 bytes). Consumes the tape's next REQ pad.
    pub fn encode(&self, tape: &mut EndpointTape) -> Result<Vec<u8>, MsgError> {
        let mut out = self.preimage();
        let tag = tape.sign_req(&out).map_err(|_| MsgError::MacExhausted)?;
        out.extend_from_slice(&tag.0);
        Ok(out)
    }

    /// Strict decode: exact length, known capability bits only.
    pub fn decode(wire: &[u8]) -> Result<(ReqMessage, Tag), MsgError> {
        if wire.len() < REQ_WIRE_LEN {
            return Err(MsgError::Truncated {
                need: REQ_WIRE_LEN,
                got: wire.len(),
            });
        }
        if wire.len() > REQ_WIRE_LEN {
            return Err(MsgError::TrailingBytes {
                got: wire.len(),
                expected: REQ_WIRE_LEN,
            });
        }
        let caps = ReqCaps(wire[32]);
        if caps.0 & !ReqCaps::KNOWN != 0 {
            return Err(MsgError::UnknownCaps(caps.0));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&wire[16..32]);
        let mut tag_bytes = [0u8; 16];
        tag_bytes.copy_from_slice(&wire[REQ_PREIMAGE_LEN..REQ_WIRE_LEN]);
        Ok((
            ReqMessage {
                requester: EndpointTag(wire[0..8].try_into().expect("8")),
                peer: EndpointTag(wire[8..16].try_into().expect("8")),
                nonce,
                caps,
                epoch_count: u16::from_le_bytes(wire[33..35].try_into().expect("2")),
            },
            Tag(tag_bytes),
        ))
    }

    /// KDC side: decode and verify under the requester's tape. The positional
    /// pad is consumed whether the verify passes or fails (pad parity is an
    /// invariant, not a hope — IMPL-NOTES deviation 5's discipline).
    pub fn decode_verify(wire: &[u8], node: &mut KdcNode) -> Result<ReqMessage, MsgError> {
        let (msg, tag) = Self::decode(wire)?;
        let preimage = msg.preimage();
        let ok = node
            .verify_req(msg.requester, &preimage, &tag)
            .map_err(|_| MsgError::MacExhausted)?;
        if !ok {
            return Err(MsgError::BadTag);
        }
        Ok(msg)
    }
}

// ---------------------------------------------------------------------------
// T3S-BRIDGE {A, B, req_id} — WC-MAC over inter-KDC tape T_AB
// ---------------------------------------------------------------------------

/// 15 §3.3 step 2: `KDC_A → KDC_B T3S-BRIDGE {A, B, req_id}`, MAC'd under
/// the inter-KDC tape `T_AB` (DD-9's federation mesh edge, direction-split
/// send pads in [`BridgeTape`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeMessage {
    pub requester: EndpointTag,
    pub peer: EndpointTag,
    /// The REQ this bridge carries forward (the entry KDC's REQ identity).
    pub req_id: [u8; 16],
}

const BRIDGE_PREIMAGE_LEN: usize = 8 + 8 + 16; // 32
const BRIDGE_WIRE_LEN: usize = BRIDGE_PREIMAGE_LEN + TAG_LEN;

impl BridgeMessage {
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BRIDGE_PREIMAGE_LEN);
        out.extend_from_slice(&self.requester.0);
        out.extend_from_slice(&self.peer.0);
        out.extend_from_slice(&self.req_id);
        out
    }

    /// Sending KDC side: sign under T_AB's send pads.
    pub fn encode(&self, from: &mut KdcNode, to: KdcId) -> Result<Vec<u8>, MsgError> {
        let mut out = self.preimage();
        let tag = from
            .sign_bridge(to, &out)
            .map_err(|_| MsgError::MacExhausted)?;
        out.extend_from_slice(&tag.0);
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<(BridgeMessage, Tag), MsgError> {
        if wire.len() < BRIDGE_WIRE_LEN {
            return Err(MsgError::Truncated {
                need: BRIDGE_WIRE_LEN,
                got: wire.len(),
            });
        }
        if wire.len() > BRIDGE_WIRE_LEN {
            return Err(MsgError::TrailingBytes {
                got: wire.len(),
                expected: BRIDGE_WIRE_LEN,
            });
        }
        let mut req_id = [0u8; 16];
        req_id.copy_from_slice(&wire[16..32]);
        let mut tag_bytes = [0u8; 16];
        tag_bytes.copy_from_slice(&wire[BRIDGE_PREIMAGE_LEN..BRIDGE_WIRE_LEN]);
        Ok((
            BridgeMessage {
                requester: EndpointTag(wire[0..8].try_into().expect("8")),
                peer: EndpointTag(wire[8..16].try_into().expect("8")),
                req_id,
            },
            Tag(tag_bytes),
        ))
    }

    /// Receiving KDC side: decode and verify under T_AB's receive pads.
    pub fn decode_verify(
        wire: &[u8],
        to: &mut KdcNode,
        from: KdcId,
    ) -> Result<BridgeMessage, MsgError> {
        let (msg, tag) = Self::decode(wire)?;
        let preimage = msg.preimage();
        let ok = to
            .verify_bridge(from, &preimage, &tag)
            .map_err(|_| MsgError::MacExhausted)?;
        if !ok {
            return Err(MsgError::BadTag);
        }
        Ok(msg)
    }
}

// ---------------------------------------------------------------------------
// DELIVERY — the masked split-delivery share (tape MAC rides inside)
// ---------------------------------------------------------------------------

/// The on-wire form of one masked share (`from ‖ to ‖ stream ‖ base ‖ len ‖
/// masked ‖ tag`). The tag IS the delivery's WC-MAC under the endpoint tape
/// `T_{x,i}` — computed positionally in [`crate::kdc::KdcNode::deliver_share`],
/// verified positionally in [`crate::kdc::endpoint_receive_share`]; this
/// encoding only carries it. Byte order: little-endian scalars (wire v0's
/// convention); the demo's BE demo-protocol encoding is separate (IMPL-NOTES
/// deviation 13).
pub fn delivery_encode(share: &MaskedShare) -> Result<Vec<u8>, MsgError> {
    let fixed = 8 + 8 + 16 + 8 + 4;
    let total = fixed + share.masked.len() + TAG_LEN;
    if total > MAX_MESSAGE_LEN {
        return Err(MsgError::TooLong {
            got: total,
            max: MAX_MESSAGE_LEN,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&share.from.0);
    out.extend_from_slice(&share.to.0);
    out.extend_from_slice(&share.stream.0);
    out.extend_from_slice(&share.base.to_le_bytes());
    out.extend_from_slice(&(share.masked.len() as u32).to_le_bytes());
    out.extend_from_slice(&share.masked);
    out.extend_from_slice(&share.tag.0);
    Ok(out)
}

pub fn delivery_decode(wire: &[u8]) -> Result<MaskedShare, MsgError> {
    const FIXED: usize = 8 + 8 + 16 + 8 + 4; // 44
    if wire.len() < FIXED + TAG_LEN {
        return Err(MsgError::Truncated {
            need: FIXED + TAG_LEN,
            got: wire.len(),
        });
    }
    let masked_len = u32::from_le_bytes(wire[40..44].try_into().expect("4")) as usize;
    let expected = FIXED + masked_len + TAG_LEN;
    if wire.len() < expected {
        return Err(MsgError::Truncated {
            need: expected,
            got: wire.len(),
        });
    }
    if wire.len() > expected {
        return Err(MsgError::TrailingBytes {
            got: wire.len(),
            expected,
        });
    }
    if expected > MAX_MESSAGE_LEN {
        return Err(MsgError::TooLong {
            got: expected,
            max: MAX_MESSAGE_LEN,
        });
    }
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&wire[expected - TAG_LEN..expected]);
    Ok(MaskedShare {
        from: KdcId(wire[0..8].try_into().expect("8")),
        to: EndpointTag(wire[8..16].try_into().expect("8")),
        stream: StreamId(wire[16..32].try_into().expect("16")),
        base: u64::from_le_bytes(wire[32..40].try_into().expect("8")),
        masked: wire[FIXED..FIXED + masked_len].to_vec(),
        tag: Tag(tag_bytes),
    })
}

// ---------------------------------------------------------------------------
// T3S-FINISH — the mutual MAC proof + epoch confirmation
// ---------------------------------------------------------------------------

/// 15 §3.3's last step on the wire: the FINISH MAC proof plus the **epoch
/// confirmation** — the epoch label AND both endpoint identities ride with
/// the delivered material so the transport send guard's label matches its
/// pointer by construction and the proof binds who proved to whom
/// (PadTapeRatchet 1.9 / `EpochLabelMatchesPointers`; the guard lives in
/// t3s-transport, the label is establishment's to supply).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinishMessage {
    pub requester: EndpointTag,
    pub peer: EndpointTag,
    pub nonce: [u8; 16],
    pub tag: Tag,
    pub label: EpochLabel,
}

const FINISH_WIRE_LEN: usize = 8 + 8 + 16 + TAG_LEN + 16 + 4 + 4; // 72

/// Encode a FINISH proof + identity context + epoch label into the strict
/// wire form (requester ‖ peer ‖ nonce ‖ tag ‖ stream ‖ epoch0 ‖
/// msgs_per_epoch).
pub fn finish_encode(
    proof: &FinishProof,
    label: &EpochLabel,
    id: &crate::kdc::FinishIdentity,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FINISH_WIRE_LEN);
    out.extend_from_slice(&id.requester.0);
    out.extend_from_slice(&id.peer.0);
    out.extend_from_slice(&proof.nonce);
    out.extend_from_slice(&proof.tag.0);
    out.extend_from_slice(&label.stream_id.0);
    out.extend_from_slice(&label.epoch0.to_le_bytes());
    out.extend_from_slice(&label.msgs_per_epoch.to_le_bytes());
    out
}

/// Strict decode of the FINISH wire form.
pub fn finish_decode(wire: &[u8]) -> Result<FinishMessage, MsgError> {
    if wire.len() < FINISH_WIRE_LEN {
        return Err(MsgError::Truncated {
            need: FINISH_WIRE_LEN,
            got: wire.len(),
        });
    }
    if wire.len() > FINISH_WIRE_LEN {
        return Err(MsgError::TrailingBytes {
            got: wire.len(),
            expected: FINISH_WIRE_LEN,
        });
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&wire[16..32]);
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&wire[32..48]);
    let mut stream = [0u8; 16];
    stream.copy_from_slice(&wire[48..64]);
    Ok(FinishMessage {
        requester: EndpointTag(wire[0..8].try_into().expect("8")),
        peer: EndpointTag(wire[8..16].try_into().expect("8")),
        nonce,
        tag: Tag(tag_bytes),
        label: EpochLabel {
            stream_id: StreamId(stream),
            epoch0: u32::from_le_bytes(wire[64..68].try_into().expect("4")),
            msgs_per_epoch: u32::from_le_bytes(wire[68..72].try_into().expect("4")),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdc::{BridgeTape, TAPE_KEY_BYTES, TAPE_REQ_SLOTS};
    use crate::source::DeterministicSource;
    use alloc::vec;

    fn ep(name: u8) -> EndpointTag {
        EndpointTag([name; 8])
    }

    fn kdc(id: u8) -> KdcNode {
        KdcNode::new(
            KdcId([id; 8]),
            Box::new(DeterministicSource::seeded(id as u64)),
        )
    }

    fn commissioned_pair(kdc_id: u8, endpoint: EndpointTag) -> (KdcNode, EndpointTape) {
        let mut node = kdc(kdc_id);
        let (tape, _envelope) = node
            .commission_tape(
                endpoint,
                TAPE_KEY_BYTES + crate::kdc::TAPE_REQ_REGION + 4096,
            )
            .expect("commission");
        (node, tape)
    }

    fn sample_req() -> ReqMessage {
        ReqMessage {
            requester: ep(1),
            peer: ep(2),
            nonce: [7; 16],
            caps: ReqCaps(ReqCaps::PREP | ReqCaps::THRESHOLD),
            epoch_count: 8,
        }
    }

    #[test]
    fn req_roundtrips_and_verifies_positionally() {
        let (mut node, mut tape) = commissioned_pair(1, ep(1));
        let msg = sample_req();
        let wire = msg.encode(&mut tape).expect("encode");
        assert_eq!(wire.len(), REQ_WIRE_LEN);
        let (decoded, _) = ReqMessage::decode(&wire).expect("decode");
        assert_eq!(decoded, msg);
        let verified = ReqMessage::decode_verify(&wire, &mut node).expect("verify");
        assert_eq!(verified, msg);
        // Replay: the same wire form verifies against the NEXT pad — reject.
        assert!(matches!(
            ReqMessage::decode_verify(&wire, &mut node),
            Err(MsgError::BadTag)
        ));
        // The replay BURNED a pad on the KDC side (deviation 5's discipline:
        // the verify consumes positionally regardless of outcome), so the
        // next honest message — signed with the pad the replay consumed —
        // no longer verifies. Pad parity is an invariant, not a hope: the
        // DoS tradeoff is bounded (one pad per forged punctual frame) and
        // recovery is re-commission/resync, never a rewind.
        let mut nonce = [7u8; 16];
        nonce[0] = 8;
        let msg2 = ReqMessage { nonce, ..msg };
        let wire2 = msg2.encode(&mut tape).expect("encode 2");
        assert!(matches!(
            ReqMessage::decode_verify(&wire2, &mut node),
            Err(MsgError::BadTag)
        ));
        // Both sides' REQ regions advanced in lockstep through it all.
        let audit = node.tape_audit(ep(1)).expect("audit");
        assert_eq!(audit.req_pads_remaining, ((TAPE_REQ_SLOTS - 3) * 16) as u64);
    }

    #[test]
    fn req_parse_is_strict() {
        let wire = vec![0u8; REQ_WIRE_LEN];
        let mut short = wire.clone();
        short.pop();
        assert!(matches!(
            ReqMessage::decode(&short),
            Err(MsgError::Truncated { .. })
        ));
        let mut long = wire.clone();
        long.push(0);
        assert!(matches!(
            ReqMessage::decode(&long),
            Err(MsgError::TrailingBytes { .. })
        ));
        let mut bad_caps = wire.clone();
        bad_caps[32] = 0x80; // unknown capability bit
        assert!(matches!(
            ReqMessage::decode(&bad_caps),
            Err(MsgError::UnknownCaps(0x80))
        ));
    }

    #[test]
    fn bridge_roundtrips_over_the_mesh_edge() {
        let mut a = kdc(1);
        let mut b = kdc(2);
        let envelope = a
            .commission_bridge(
                KdcId([2; 8]),
                TAPE_KEY_BYTES + 2 * crate::kdc::TAPE_REQ_REGION + 64,
            )
            .expect("commission");
        b.install_bridge(BridgeTape::from_envelope(
            KdcId([2; 8]),
            KdcId([1; 8]),
            envelope.into_boxed_slice(),
        ));
        let msg = BridgeMessage {
            requester: ep(1),
            peer: ep(2),
            req_id: [9; 16],
        };
        let wire = msg.encode(&mut a, KdcId([2; 8])).expect("encode");
        let decoded = BridgeMessage::decode_verify(&wire, &mut b, KdcId([1; 8])).expect("verify");
        assert_eq!(decoded, msg);
        // Replay rejected positionally.
        assert!(matches!(
            BridgeMessage::decode_verify(&wire, &mut b, KdcId([1; 8])),
            Err(MsgError::BadTag)
        ));
    }

    #[test]
    fn delivery_roundtrips_strictly() {
        let share = MaskedShare {
            from: KdcId([3; 8]),
            to: ep(4),
            stream: StreamId([5; 16]),
            base: 0x1234,
            masked: vec![1, 2, 3, 4, 5],
            tag: Tag([6; 16]),
        };
        let wire = delivery_encode(&share).expect("encode");
        assert_eq!(delivery_decode(&wire).expect("decode"), share);
        let mut short = wire.clone();
        short.pop();
        assert!(matches!(
            delivery_decode(&short),
            Err(MsgError::Truncated { .. })
        ));
        let mut long = wire.clone();
        long.push(0);
        assert!(matches!(
            delivery_decode(&long),
            Err(MsgError::TrailingBytes { .. })
        ));
    }

    #[test]
    fn finish_roundtrips_with_identity_context_and_epoch_label() {
        let label = EpochLabel {
            stream_id: StreamId([2; 16]),
            epoch0: 0,
            msgs_per_epoch: 16,
        };
        let id = crate::kdc::FinishIdentity {
            requester: EndpointTag([5; 8]),
            peer: EndpointTag([6; 8]),
            direction: t3s_core::mac::Direction::Send,
        };
        let proof = FinishProof {
            nonce: [1; 16],
            tag: Tag([3; 16]),
        };
        let wire = finish_encode(&proof, &label, &id);
        assert_eq!(wire.len(), FINISH_WIRE_LEN);
        let msg = finish_decode(&wire).expect("decode");
        assert_eq!(msg.requester, id.requester);
        assert_eq!(msg.peer, id.peer);
        assert_eq!(msg.nonce, proof.nonce);
        assert_eq!(msg.tag, proof.tag);
        assert_eq!(msg.label, label);
        assert!(matches!(
            finish_decode(&wire[..FINISH_WIRE_LEN - 1]),
            Err(MsgError::Truncated { .. })
        ));
        assert!(matches!(
            finish_decode(&[&wire[..], &[0][..]].concat()),
            Err(MsgError::TrailingBytes { .. })
        ));
    }
}
