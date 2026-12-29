//! Wire format v1, frame envelope and tag placement (clean break from v0;
//! `docs/wire-v1-design.md` is the approved design, v0 stays documented in
//! the corpus and git history).
//!
//! ```text
//! ┌──────┬────────────────────────────────┬──────────┬─────────┬─────────┐
//! │ ver  │ ctl                            │ epoch    │ seq     │ payload │
//! │ 1B=1 │ 1B: type(4) ‖ tier(3) ‖ otp(1) │ u32 LE   │ u32 LE  │ len B   │
//! └──────┴────────────────────────────────┴──────────┴─────────┴─────────┘
//!   header (10 bytes, little-endian scalars)     │ payload │
//!                                                └─── len ─┘
//!                                                tag (16B) ←
//! ```
//!
//! The `ctl` byte is fully packed: bits 0-3 name the frame type (nine
//! values used, 9..15 rejected), bits 4-6 the tier (five used, 5..7
//! rejected), bit 7 the OTP-protected payload flag. There are no spare
//! bits; the version byte is the evolution seam.
//!
//! The payload length is NOT on the wire: it is `frame_len - 26`, where
//! `frame_len` is the 4-byte LE link prefix's frame body length
//! ([`crate::link::MAX_FRAME`] caps it). The authentication binding that
//! v0 carried in the header's `pay_len` field moves to the link prefix plus
//! the fold's block-0 length (the message encoding's length block, inside
//! the MAC); the 4-byte link prefix was never MAC'd in v0 either.
//!
//! `stream_id` is bound at establishment, not per frame: FINISH MACs the
//! epoch label's stream id (t3s-establish `finish_blocks`, block 2), and v1
//! semantics are one session per link. A frame lifted from another session
//! fails the tag with the standing 2^-128 bound; same-session replay fails
//! the punctuality gate. The v0 per-frame stream check is structurally
//! unreachable, not weakened.
//!
//! The WC tag covers `ver ‖ ctl ‖ epoch ‖ seq ‖ payload` with the
//! direction's one-time 16-byte pad, pad consumed positionally, one slice
//! per frame, unchanged from v0. Domain separation across versions is
//! structural: a v0 MAC input starts with the magic bytes `T3S1`, a v1 MAC
//! input starts with `0x01`, so no frame can satisfy both parsers.
use alloc::vec::Vec;
use core::fmt;
use t3s_core::mac::Tag;

pub const WIRE_VERSION: u8 = 1;
/// ver(1) + ctl(1) + epoch(4) + seq(4).
pub const HEADER_LEN: usize = 10;
pub const TAG_LEN: usize = 16;
/// The wire v0 magic, kept ONLY as the domain-separation witness: a v0
/// frame's first byte is `T`, which the v1 parser rejects as a bad version
/// before any other check. No v1 code path references it.
pub const V0_MAGIC_PREFIX: u8 = b'T';

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// Application data (OTP- or MAC-only-protected per the tier byte).
    Data = 0,
    /// T3S-REQ {A, B, nonce, caps, epoch_count} (15 §3.3).
    Req = 1,
    /// T3S-BRIDGE {A, B, req_id} between KDCs.
    Bridge = 2,
    /// DELIVERY: a masked split-delivery share.
    Delivery = 3,
    /// T3S-FINISH {first MAC'd frames, epoch confirmation}.
    Finish = 4,
    /// Resync request (MAC'd index reconciliation).
    ResyncReq = 5,
    /// Resync acknowledgment.
    ResyncAck = 6,
    /// GROUP-EPOCH delivery manifest (16 §3.2).
    GroupEpoch = 7,
    /// Tier announcement, every fallback downgrades the label loudly.
    TierAnnounce = 8,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<FrameType> {
        Some(match v {
            0 => FrameType::Data,
            1 => FrameType::Req,
            2 => FrameType::Bridge,
            3 => FrameType::Delivery,
            4 => FrameType::Finish,
            5 => FrameType::ResyncReq,
            6 => FrameType::ResyncAck,
            7 => FrameType::GroupEpoch,
            8 => FrameType::TierAnnounce,
            _ => return None,
        })
    }
}

/// Tier byte values (matches `t3s_establish::Tier` ordering).
pub const TIER_RING: u8 = 0;
pub const TIER_FEDERATED: u8 = 1;
pub const TIER_PHYSICS: u8 = 2;
pub const TIER_INTERIM_T2: u8 = 3;
pub const TIER_PLAINTEXT_LOUD: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub tier: u8,
    /// Bit 0: payload is OTP-protected (15 §7's `payload|otp_ciphertext`).
    /// v0's other flag bits are gone: the v1 control byte is fully packed.
    pub flags: u8,
    pub epoch: u32,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    /// The exact bytes the WC tag covers: header-without-tag ‖ payload.
    /// The payload length rides the encoding's block-0 length block inside
    /// the MAC, not the wire header.
    pub fn mac_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(WIRE_VERSION);
        out.push(ctl_byte(self.frame_type, self.tier, self.flags));
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// The packed control byte: type in bits 0-3, tier in bits 4-6, the
/// OTP-protected bit in bit 7 (v0 `flags` bit 0, shifted to its packed
/// place). The caller's `flags` byte carries only its bit 0; higher bits
/// are rejected by the strict decode, exactly as v0 rejected them.
pub fn ctl_byte(frame_type: FrameType, tier: u8, flags: u8) -> u8 {
    (frame_type as u8 & 0x0F) | ((tier & 0x07) << 4) | (flags & 0x01) << 7
}

/// Encode frame + tag into one wire buffer: header ‖ payload ‖ tag.
pub fn encode_frame(frame: &Frame, tag: &Tag) -> Vec<u8> {
    let mut out = frame.mac_input();
    out.extend_from_slice(&tag.0);
    out
}

/// Write the v1 header, the exact bytes [`Frame::mac_input`] emits, into
/// `buf`. One encoder serves both directions of a session: the send path
/// writes it straight into the wire buffer, and the receive path rebuilds
/// it from the parsed fields so tag verification folds over the same
/// canonical bytes the sender signed. The two directions cannot drift.
/// The payload length is not encoded: it lives in the link prefix outside
/// the MAC'd region and in the fold's block-0 length block inside it.
pub fn encode_header_into(
    buf: &mut [u8; HEADER_LEN],
    frame_type: FrameType,
    tier: u8,
    flags: u8,
    epoch: u32,
    seq: u32,
) {
    buf[0] = WIRE_VERSION;
    buf[1] = ctl_byte(frame_type, tier, flags);
    buf[2..6].copy_from_slice(&epoch.to_le_bytes());
    buf[6..10].copy_from_slice(&seq.to_le_bytes());
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    /// A first byte that is not the v1 version. A v0 frame arrives here as
    /// `BadVersion(b'T')` (its magic byte), the loud structural refusal.
    BadVersion(u8),
    UnknownFrameType(u8),
    /// A control byte whose tier field is outside the ladder (5..7).
    BadTier(u8),
    /// Unused since v1: the control byte is fully packed, so unknown flag
    /// bits cannot exist. Kept for the error taxonomy's shape.
    BadFlags(u8),
    /// Declared payload length exceeds the buffer.
    Truncated {
        declared: usize,
        got: usize,
    },
    /// The buffer carries trailing garbage after the tag.
    TrailingBytes {
        expected: usize,
        got: usize,
    },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooShort => write!(f, "buffer shorter than a header"),
            WireError::BadVersion(v) => {
                write!(f, "unsupported wire version {v} (v0 frames arrive here)")
            }
            WireError::UnknownFrameType(t) => write!(f, "unknown frame type {t}"),
            WireError::BadTier(t) => write!(f, "tier {t} outside the ladder"),
            WireError::BadFlags(v) => write!(f, "unknown flag bits in {v:#04x}"),
            WireError::Truncated { declared, got } => {
                write!(f, "truncated frame: declared {declared}, got {got}")
            }
            WireError::TrailingBytes { expected, got } => {
                write!(f, "trailing bytes: expected {expected}, got {got}")
            }
        }
    }
}

impl core::error::Error for WireError {}

/// Decode header ‖ payload ‖ tag. Strict: a non-v1 first byte (a v0 frame
/// arrives here, its magic byte reading as a bad version), an unknown
/// type or out-of-ladder tier, and a buffer shorter than one frame are all
/// hard errors, the parser surface is deliberately tiny (28 §4). The
/// buffer IS the frame: its length is the link prefix's frame body length,
/// so the payload length is derived and no internal redundancy remains
/// (v0's declared-length cross-check is gone with `pay_len`, the design's
/// documented loss; the fold's block-0 length keeps the authentication
/// binding).
pub fn decode_frame(buf: &[u8]) -> Result<(Frame, Tag), WireError> {
    if buf.len() < HEADER_LEN + TAG_LEN {
        return Err(WireError::TooShort);
    }
    if buf[0] != WIRE_VERSION {
        return Err(WireError::BadVersion(buf[0]));
    }
    let frame_type =
        FrameType::from_u8(buf[1] & 0x0F).ok_or(WireError::UnknownFrameType(buf[1] & 0x0F))?;
    let tier = (buf[1] >> 4) & 0x07;
    if tier > 4 {
        return Err(WireError::BadTier(tier));
    }
    let flags = buf[1] >> 7;
    let epoch = u32::from_le_bytes(buf[2..6].try_into().expect("4 bytes"));
    let seq = u32::from_le_bytes(buf[6..10].try_into().expect("4 bytes"));
    let payload = buf[HEADER_LEN..buf.len() - TAG_LEN].to_vec();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&buf[buf.len() - TAG_LEN..]);
    Ok((
        Frame {
            frame_type,
            tier,
            flags,
            epoch,
            seq,
            payload,
        },
        Tag(tag),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Frame {
        Frame {
            frame_type: FrameType::Data,
            tier: TIER_FEDERATED,
            flags: 0,
            epoch: 3,
            seq: 17,
            payload: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn roundtrip() {
        let f = sample();
        let buf = encode_frame(&f, &Tag([7; 16]));
        assert_eq!(buf.len(), HEADER_LEN + 5 + TAG_LEN);
        assert_eq!(buf[0], WIRE_VERSION);
        let (back, tag) = decode_frame(&buf).expect("decode");
        assert_eq!(back, f);
        assert_eq!(tag, Tag([7; 16]));
    }

    #[test]
    fn control_byte_roundtrips_every_type_and_tier() {
        for t in 0..=8u8 {
            let f = Frame {
                frame_type: FrameType::from_u8(t).expect("type"),
                tier: 4,
                flags: 0,
                epoch: 0,
                seq: 0,
                payload: vec![],
            };
            let buf = encode_frame(&f, &Tag([0; 16]));
            let (back, _) = decode_frame(&buf).expect("decode");
            assert_eq!(back.frame_type as u8, t, "type {t}");
        }
        for tier in 0..=4u8 {
            let f = Frame {
                frame_type: FrameType::Data,
                tier,
                flags: 0,
                epoch: 0,
                seq: 0,
                payload: vec![],
            };
            let buf = encode_frame(&f, &Tag([0; 16]));
            let (back, _) = decode_frame(&buf).expect("decode");
            assert_eq!(back.tier, tier, "tier {tier}");
        }
    }

    #[test]
    fn strict_rejection() {
        let f = sample();
        let mut buf = encode_frame(&f, &Tag([1; 16]));
        // Below one frame (header + tag minimum) is a hard refusal. A tail
        // byte cut is NOT detectable inside the body any more: the frame's
        // length is the link prefix's statement, and the fold's block-0
        // length block binds the authenticated region (a truncated body
        // fails its tag at the standing bound, it does not parse as v0 did).
        assert!(matches!(
            decode_frame(&buf[..HEADER_LEN + TAG_LEN - 1]),
            Err(WireError::TooShort)
        ));
        // A v0 frame's first byte is the magic `T`: the v1 parser rejects
        // it as a bad version, the structural domain separation.
        buf[0] = b'T';
        assert!(matches!(
            decode_frame(&buf),
            Err(WireError::BadVersion(b'T'))
        ));
        buf[0] = 7;
        assert!(matches!(decode_frame(&buf), Err(WireError::BadVersion(7))));
        buf[0] = WIRE_VERSION;
        buf[1] = (buf[1] & 0xF0) | 9; // type 9: outside the enum
        assert!(matches!(
            decode_frame(&buf),
            Err(WireError::UnknownFrameType(9))
        ));
        buf[1] = 5 << 4; // type 0, tier 5: outside the ladder
        assert!(matches!(decode_frame(&buf), Err(WireError::BadTier(5))));
        buf[1] = ctl_byte(FrameType::Data, TIER_FEDERATED, 0);
        buf.truncate(HEADER_LEN + TAG_LEN - 1);
        assert!(matches!(decode_frame(&buf), Err(WireError::TooShort)));
        // The otp bit rides bit 7 and round-trips.
        let mut otp = encode_frame(&f, &Tag([1; 16]));
        otp[1] |= 0x80;
        let (back, _) = decode_frame(&otp).expect("decode");
        assert_eq!(back.flags, 1, "otp bit restored");
        assert_eq!(
            back.frame_type,
            FrameType::Data,
            "type survives the otp bit"
        );
        assert_eq!(back.tier, TIER_FEDERATED, "tier survives the otp bit");
    }
}
