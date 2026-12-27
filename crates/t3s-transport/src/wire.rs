//! Wire format v0 — frame envelope and tag placement.
//!
//! ```text
//! ┌────────────┬──────┬──────┬──────┬──────────┬──────────┬───────────────┬─────────┬─────────┐
//! │ magic 4B   │ ver  │ type │ tier │ flags    │ epoch 4B │ seq 4B        │ stream  │ payload │
//! │ "T3S1"     │ 1B=0 │ 1B   │ 1B   │ 1B       │ LE       │ LE            │ id 16B  │ len 2B  │
//! └────────────┴──────┴──────┴──────┴──────────┴──────────┴───────────────┴─────────┴─────────┘
//!   header (34 bytes, little-endian scalars)                                    │ payload │
//!                                                                               └─── len ──┘
//!                                                                               tag (16B) ←
//! ```
//!
//! The WC tag is computed over `header ‖ payload` with the direction's
//! one-time 16-byte pad — hash key from the session carve, pad consumed
//! positionally (07 §3; one suite, made of pads and universal hashes).
//! Frame length on a stream is prefixed externally (4-byte LE length in
//! [`link`]) so the framer never guesses boundaries. Flags: bit 0 marks an
//! OTP-protected payload (15 §7's `payload|otp_ciphertext` choice travels
//! with the record).
use alloc::vec::Vec;
use core::fmt;
use t3s_core::mac::Tag;
use t3s_core::pad::StreamId;

pub const WIRE_VERSION: u8 = 0;
pub const MAGIC: [u8; 4] = *b"T3S1";
/// magic(4) + ver(1) + type(1) + tier(1) + flags(1) + epoch(4) + seq(4)
/// + stream_id(16) + payload_len(2).
pub const HEADER_LEN: usize = 34;
pub const TAG_LEN: usize = 16;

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
    /// Tier announcement — every fallback downgrades the label loudly.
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
    pub flags: u8,
    pub epoch: u32,
    pub seq: u32,
    pub stream_id: StreamId,
    pub payload: Vec<u8>,
}

impl Frame {
    /// The exact bytes the WC tag covers: header-without-tag ‖ payload.
    pub fn mac_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(WIRE_VERSION);
        out.push(self.frame_type as u8);
        out.push(self.tier);
        out.push(self.flags);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.stream_id.0);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// Encode frame + tag into one wire buffer: header ‖ payload ‖ tag.
pub fn encode_frame(frame: &Frame, tag: &Tag) -> Vec<u8> {
    let mut out = frame.mac_input();
    out.extend_from_slice(&tag.0);
    out
}

/// The 34-byte MAC'd header, written into a fixed-size stack buffer (no
/// allocation): exactly the bytes [`Frame::mac_input`] emits before the
/// payload.
pub fn header_bytes(frame: &Frame) -> [u8; HEADER_LEN] {
    header_bytes_for(
        frame.frame_type,
        frame.tier,
        frame.flags,
        frame.epoch,
        frame.seq,
        &frame.stream_id,
        frame.payload.len(),
    )
}

/// The same 34-byte header from primitive fields, so the send path can
/// emit it without constructing a [`Frame`] (and without allocating the
/// payload vector the struct would carry).
pub fn header_bytes_for(
    frame_type: FrameType,
    tier: u8,
    flags: u8,
    epoch: u32,
    seq: u32,
    stream_id: &StreamId,
    payload_len: usize,
) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC);
    h[4] = WIRE_VERSION;
    h[5] = frame_type as u8;
    h[6] = tier;
    h[7] = flags;
    h[8..12].copy_from_slice(&epoch.to_le_bytes());
    h[12..16].copy_from_slice(&seq.to_le_bytes());
    h[16..32].copy_from_slice(&stream_id.0);
    h[32..34].copy_from_slice(&(payload_len as u16).to_le_bytes());
    h
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    BadMagic,
    BadVersion(u8),
    UnknownFrameType(u8),
    /// A flags byte with unknown bits set.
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
            WireError::BadMagic => write!(f, "bad magic (not T3S1)"),
            WireError::BadVersion(v) => write!(f, "unsupported wire version {v}"),
            WireError::UnknownFrameType(t) => write!(f, "unknown frame type {t}"),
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

/// Decode header ‖ payload ‖ tag. Strict: wrong magic, version, unknown
/// type, nonzero reserved byte, truncation, and trailing bytes are all
/// hard errors — the parser surface is deliberately tiny (28 §4).
pub fn decode_frame(buf: &[u8]) -> Result<(Frame, Tag), WireError> {
    if buf.len() < HEADER_LEN + TAG_LEN {
        return Err(WireError::TooShort);
    }
    if buf[0..4] != MAGIC {
        return Err(WireError::BadMagic);
    }
    if buf[4] != WIRE_VERSION {
        return Err(WireError::BadVersion(buf[4]));
    }
    let frame_type = FrameType::from_u8(buf[5]).ok_or(WireError::UnknownFrameType(buf[5]))?;
    let tier = buf[6];
    let flags = buf[7];
    if flags & !0x01 != 0 {
        return Err(WireError::BadFlags(flags));
    }
    let epoch = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes"));
    let seq = u32::from_le_bytes(buf[12..16].try_into().expect("4 bytes"));
    let stream_id = StreamId(buf[16..32].try_into().expect("16 bytes"));
    let declared = u16::from_le_bytes(buf[32..34].try_into().expect("2 bytes")) as usize;
    let total = HEADER_LEN + declared + TAG_LEN;
    if buf.len() < total {
        return Err(WireError::Truncated {
            declared,
            got: buf.len() - HEADER_LEN - TAG_LEN,
        });
    }
    if buf.len() > total {
        return Err(WireError::TrailingBytes {
            expected: total,
            got: buf.len(),
        });
    }
    let payload = buf[HEADER_LEN..HEADER_LEN + declared].to_vec();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&buf[HEADER_LEN + declared..total]);
    Ok((
        Frame {
            frame_type,
            tier,
            flags,
            epoch,
            seq,
            stream_id,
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
            stream_id: StreamId([9; 16]),
            payload: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn roundtrip() {
        let f = sample();
        let buf = encode_frame(&f, &Tag([7; 16]));
        let (back, tag) = decode_frame(&buf).expect("decode");
        assert_eq!(back, f);
        assert_eq!(tag, Tag([7; 16]));
    }

    #[test]
    fn strict_rejection() {
        let f = sample();
        let mut buf = encode_frame(&f, &Tag([1; 16]));
        assert!(matches!(
            decode_frame(&buf[..buf.len() - 1]),
            Err(WireError::Truncated { .. })
        ));
        buf[0] = b'X';
        assert!(matches!(decode_frame(&buf), Err(WireError::BadMagic)));
        buf[0] = b'T';
        buf[4] = 1;
        assert!(matches!(decode_frame(&buf), Err(WireError::BadVersion(1))));
        buf[4] = 0;
        buf[5] = 99;
        assert!(matches!(
            decode_frame(&buf),
            Err(WireError::UnknownFrameType(99))
        ));
        buf[5] = 0;
        buf[7] = 0x02;
        assert!(matches!(decode_frame(&buf), Err(WireError::BadFlags(0x02))));
        buf[7] = 0;
        let truncated = &buf[..buf.len() - 3];
        // Length prefix intact but body cut: truncation error.
        assert!(matches!(
            decode_frame(truncated),
            Err(WireError::Truncated { .. }) | Err(WireError::TooShort)
        ));
        // Trailing garbage after the tag.
        let mut padded = encode_frame(&f, &Tag([1; 16]));
        padded.push(0);
        assert!(matches!(
            decode_frame(&padded),
            Err(WireError::TrailingBytes { .. })
        ));
    }
}
