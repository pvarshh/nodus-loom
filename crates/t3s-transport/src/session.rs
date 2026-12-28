//! The session state machine: guards, record protection, resync.
//!
//! One epoch = `msgs_per_epoch` message slots per direction. The send guard
//! is **epoch-coupled**, the TLC-caught invariant, verbatim: a sender may
//! never consume next-epoch material under a lagging epoch label. The
//! receiver accepts only the exact expected `(epoch, seq)`, replay,
//! duplicates, gaps, and stale epochs are all rejections, and only accepted
//! (punctual) records consume receiver pad, so pad parity across endpoints
//! is an invariant, not a hope.
use alloc::vec::Vec;
use core::fmt;
use t3s_core::carve::SessionCarve;
use t3s_core::encrypt::OtpCryptor;
use t3s_core::mac::{message_blocks, Direction, SessionMac};
use t3s_core::pad::{erase_bytes, PadStream, StreamId};

use crate::wire::{decode_frame, encode_frame, Frame, FrameType, WireError};

/// Tag bytes consumed per message (one 128-bit WC pad).
pub const TAG_BYTES_PER_MESSAGE: usize = 16;

/// Whether a record's payload rides the OTP allowance or MAC-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Payload is XOR-masked at the shared OTP allowance pointer (crown
    /// jewels in-session; 15 §7's `otp_ciphertext`).
    Otp,
    /// MAC-only (integrity everywhere; confidentiality tiered elsewhere).
    MacOnly,
}

impl Protection {
    pub fn flag_bit(self) -> u8 {
        match self {
            Protection::Otp => 0x01,
            Protection::MacOnly => 0x00,
        }
    }

    pub fn from_flags(flags: u8) -> Protection {
        if flags & 0x01 != 0 {
            Protection::Otp
        } else {
            Protection::MacOnly
        }
    }
}

/// What [`Session::recv_frame`] accepted. Application data, or a tier
/// announce that moved (or re-asserted) the session's label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecvOutcome {
    Data(Vec<u8>),
    TierChanged { from: u8, to: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    /// The epoch's message window is full, advance the epoch (which itself
    /// requires both directions full) before sending further. This is the
    /// epoch-coupled guard refusing out-of-ledger consumption.
    EpochWindowFull {
        epoch: u32,
        used: u32,
        msgs_per_epoch: u32,
    },
    /// Epoch advance refused: both directions must be fully consumed (gap
    /// ⟹ halt-and-resync, never silent skip).
    IncompleteEpoch {
        epoch: u32,
        sent: u32,
        recv: u32,
        msgs_per_epoch: u32,
    },
    /// A frame from an epoch that is not the current one (stale = replay of
    /// old material; future = the peer raced ahead, both rejected).
    StaleEpoch { got: u32, expected: u32 },
    /// Not the exact expected sequence, replay, duplicate, or gap
    /// (AcceptPrefix's no-hole form; REPLAY-IMPOSSIBLE).
    NotPunctual { got: u32, expected: u32 },
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::EpochWindowFull {
                epoch,
                used,
                msgs_per_epoch,
            } => {
                write!(
                    f,
                    "epoch {} window full ({}/{})",
                    epoch, used, msgs_per_epoch
                )
            }
            GuardError::IncompleteEpoch {
                epoch,
                sent,
                recv,
                msgs_per_epoch,
            } => {
                write!(
                    f,
                    "epoch {} advance refused: sent {}/{}, recv {}/{}, halt and resync",
                    epoch, sent, msgs_per_epoch, recv, msgs_per_epoch
                )
            }
            GuardError::StaleEpoch { got, expected } => {
                write!(f, "stale epoch {}: expected {}", got, expected)
            }
            GuardError::NotPunctual { got, expected } => {
                write!(f, "not punctual: seq {}, expected {}", got, expected)
            }
        }
    }
}

impl core::error::Error for GuardError {}

/// The send side. Fields are private on purpose: the ONLY ways to move the
/// pointer are `consume_slot` (guarded) and `advance_epoch` (guarded).
#[derive(Debug)]
pub struct SendGuard {
    msgs_per_epoch: u32,
    epoch: u32,
    sent_this_epoch: u32,
    total_sent: u32,
}

impl SendGuard {
    pub fn new(msgs_per_epoch: u32) -> SendGuard {
        SendGuard {
            msgs_per_epoch,
            epoch: 0,
            sent_this_epoch: 0,
            total_sent: 0,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn total_sent(&self) -> u32 {
        self.total_sent
    }

    pub fn sent_this_epoch(&self) -> u32 {
        self.sent_this_epoch
    }

    pub fn msgs_per_epoch(&self) -> u32 {
        self.msgs_per_epoch
    }

    /// Consume the next message slot; returns its `seq`. Refuses at the
    /// epoch boundary, the caller must `advance_epoch` first, and that
    /// requires BOTH directions full. This is the exact shape of the
    /// corrected TLC guard `sendPtr < (epoch+1)·SessUnits`.
    pub fn consume_slot(&mut self) -> Result<u32, GuardError> {
        if self.sent_this_epoch >= self.msgs_per_epoch {
            return Err(GuardError::EpochWindowFull {
                epoch: self.epoch,
                used: self.sent_this_epoch,
                msgs_per_epoch: self.msgs_per_epoch,
            });
        }
        let seq = self.total_sent;
        self.sent_this_epoch += 1;
        self.total_sent += 1;
        Ok(seq)
    }

    /// Advance to the next epoch: legal only when this direction's window is
    /// fully consumed. Per-direction by design (see IMPL-NOTES deviation 15):
    /// the byte-level transport's directions have SEPARATE pads, so each
    /// direction's monotone pointer guards its own slice, the label can
    /// never outrun its own pointer. The model's joint both-directions
    /// advance reflects its single shared session pad; the coordination
    /// equivalent (epoch confirmation frames) is the transport wave's seam.
    pub fn advance_epoch(&mut self) -> Result<u32, GuardError> {
        if self.sent_this_epoch != self.msgs_per_epoch {
            return Err(GuardError::IncompleteEpoch {
                epoch: self.epoch,
                sent: self.sent_this_epoch,
                recv: self.sent_this_epoch,
                msgs_per_epoch: self.msgs_per_epoch,
            });
        }
        self.epoch += 1;
        self.sent_this_epoch = 0;
        Ok(self.epoch)
    }

    /// Runtime form of `EpochLabelMatchesPointers`: the label can never
    /// lag behind fully-consumed material.
    pub fn label_matches_pointers(&self, recv_slots_consumed: u32) -> bool {
        self.sent_this_epoch <= self.msgs_per_epoch
            && recv_slots_consumed <= self.msgs_per_epoch
            && (self.epoch as u64) * self.msgs_per_epoch as u64 <= self.total_sent as u64
    }
}

/// The receive side: accepts ONLY the exact expected `(epoch, seq)`.
#[derive(Debug)]
pub struct RecvGuard {
    msgs_per_epoch: u32,
    epoch: u32,
    accepted_this_epoch: u32,
    total_accepted: u32,
}

impl RecvGuard {
    pub fn new(msgs_per_epoch: u32) -> RecvGuard {
        RecvGuard {
            msgs_per_epoch,
            epoch: 0,
            accepted_this_epoch: 0,
            total_accepted: 0,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn total_accepted(&self) -> u32 {
        self.total_accepted
    }

    pub fn accepted_this_epoch(&self) -> u32 {
        self.accepted_this_epoch
    }

    /// Punctual accept: `frame_epoch == current epoch` and
    /// `seq == total_accepted` (the no-hole prefix walk). Everything else:
    /// replay, duplicate, reorder, stale or future epoch, is rejected
    /// WITHOUT consuming pad (only the punctual record's pad slice burns).
    ///
    /// Reaching the window boundary auto-advances the epoch: the receiver
    /// consumed the epoch exactly (punctual accepts never skip), so the
    /// label moves contiguously without a separate advance action.
    pub fn accept(&mut self, frame_epoch: u32, seq: u32) -> Result<(), GuardError> {
        if frame_epoch != self.epoch {
            return Err(GuardError::StaleEpoch {
                got: frame_epoch,
                expected: self.epoch,
            });
        }
        if seq != self.total_accepted {
            return Err(GuardError::NotPunctual {
                got: seq,
                expected: self.total_accepted,
            });
        }
        if self.accepted_this_epoch >= self.msgs_per_epoch {
            return Err(GuardError::EpochWindowFull {
                epoch: self.epoch,
                used: self.accepted_this_epoch,
                msgs_per_epoch: self.msgs_per_epoch,
            });
        }
        self.accepted_this_epoch += 1;
        self.total_accepted += 1;
        if self.accepted_this_epoch == self.msgs_per_epoch {
            self.epoch += 1;
            self.accepted_this_epoch = 0;
        }
        Ok(())
    }

    /// Resync (forward-only): jump the expected pointer to the peer's count
    /// and recompute the epoch label from it. Never rewinds, a peer count
    /// behind the current one is a no-op.
    pub fn skip_to(&mut self, peer_total: u32, msgs_per_epoch: u32) -> Result<(), GuardError> {
        debug_assert!(
            msgs_per_epoch >= 1,
            "msgs_per_epoch 0 divides by zero below"
        );
        if peer_total <= self.total_accepted {
            return Ok(()); // nothing to align; never rewind
        }
        self.total_accepted = peer_total;
        self.epoch = peer_total / msgs_per_epoch;
        self.accepted_this_epoch = peer_total % msgs_per_epoch;
        Ok(())
    }
}

#[derive(Debug)]
pub enum SessionError {
    Guard(GuardError),
    Wire(WireError),
    WrongStream {
        got: StreamId,
        expected: StreamId,
    },
    TagpadExhausted,
    BadTag {
        epoch: u32,
        seq: u32,
    },
    OtpExhausted,
    /// A session built with `msgs_per_epoch == 0` would refuse every slot
    /// forever and the resync's epoch-label recomputation would divide by
    /// zero. Refused at construction (review-systems R-5).
    BadConfig {
        msgs_per_epoch: u32,
    },
    /// A control frame (resync / tier announce) reached the raw data path.
    /// Route it through [`Session::recv_frame`], which dispatches control
    /// frames to their own handlers, the slot gate must never consume a
    /// message slot for a frame that is not session traffic.
    NotData {
        frame_type: crate::wire::FrameType,
    },
    /// A resync or tier frame failed its WC tag. No state moved: the audit
    /// path verifies BEFORE any alignment, and a tier announce consumes its
    /// slot under the same burn-on-fail rule as data.
    BadAuditTag,
    /// A resync frame's payload did not parse (wrong length or trailing
    /// bytes), or the ledger claim inside is internally impossible (an OTP
    /// offset larger than the claimed send count could ever have sealed).
    /// Strict-parse discipline: the resync payload is a fixed 28-byte
    /// little-endian block, nothing else, and a claim no honest sender can
    /// produce is refused without touching state.
    BadResyncPayload,
    /// A tier announce carried a byte outside the ladder (0..=4).
    TierOutOfRange {
        got: u8,
    },
    /// A tier announce tried to move UP the ladder. Labels move down loudly
    /// (15 §6); moving up is an establishment act, not an in-session one.
    TierNotADowngrade {
        got: u8,
        current: u8,
    },
    /// The payload cannot fit wire v0 (header u16 pay_len + the link's
    /// 64 KiB frame cap). Refused BEFORE any slot or pad is consumed: an
    /// oversized send would burn a message slot, OTP and tag pad on a frame
    /// every peer must reject, desyncing the session into a resync.
    PayloadTooLong {
        got: usize,
        max: usize,
    },
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Guard(e) => write!(f, "guard: {}", e),
            SessionError::Wire(e) => write!(f, "wire: {}", e),
            SessionError::WrongStream { got, expected } => {
                write!(f, "frame for stream {}, expected {}", got, expected)
            }
            SessionError::TagpadExhausted => write!(f, "tagpad exhausted, halt and resync"),
            SessionError::BadTag { epoch, seq } => {
                write!(f, "WC tag failed (epoch {}, seq {})", epoch, seq)
            }
            SessionError::OtpExhausted => write!(f, "OTP allowance exhausted"),
            SessionError::NotData { frame_type } => write!(
                f,
                "control frame {:?} on the data path, route via recv_frame",
                frame_type
            ),
            SessionError::BadConfig { msgs_per_epoch } => {
                write!(
                    f,
                    "bad session config: msgs_per_epoch {} must be at least 1",
                    msgs_per_epoch
                )
            }
            SessionError::BadAuditTag => write!(f, "audit-path WC tag failed (resync/tier)"),
            SessionError::BadResyncPayload => {
                write!(f, "resync payload did not parse (28-byte block expected)")
            }
            SessionError::TierOutOfRange { got } => {
                write!(f, "tier byte {} outside the ladder (0..=4)", got)
            }
            SessionError::TierNotADowngrade { got, current } => {
                write!(f, "tier announce {} is not a downgrade of {}", got, current)
            }
            SessionError::PayloadTooLong { got, max } => write!(
                f,
                "payload {} exceeds the wire v0 record cap {} B",
                got, max
            ),
        }
    }
}

impl core::error::Error for SessionError {}

impl From<GuardError> for SessionError {
    fn from(e: GuardError) -> Self {
        SessionError::Guard(e)
    }
}

impl From<WireError> for SessionError {
    fn from(e: WireError) -> Self {
        SessionError::Wire(e)
    }
}

/// Which endpoint of the pair this session is. The carve's slices are
/// direction-labeled by CONVENTION (slice 1 = initiator→responder, slice 2 =
/// responder→initiator): both endpoints hold identical bytes, and the side
/// decides which slice it signs with and which it verifies with. This is
/// 09 §2's direction-separated ledger discipline made explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Initiator,
    Responder,
}

/// One direction-paired t3s session over a carved session pad.
pub struct Session {
    pub stream_id: StreamId,
    side: Side,
    mac_send: SessionMac,
    mac_recv: SessionMac,
    /// Direction-split OTP allowance: the carve's single `otp_allowance`
    /// slice is divided POSITIONALLY, first half is the initiator→responder
    /// allowance, second half responder→initiator (both endpoints derive the
    /// split identically from identical bytes; no derivation, just a
    /// positional rule). A shared undivided stream would let interleaved
    /// sends collide on the same pad range.
    otp_send: OtpCryptor,
    otp_recv: OtpCryptor,
    send: SendGuard,
    recv: RecvGuard,
    tier_byte: u8,
    /// The carve's audit pad, split POSITIONALLY per side (the same
    /// positional rule as the OTP allowance): one half carries THIS side's
    /// audit emissions (resync requests/acks, destruction certs), the other
    /// half carries the PEER's. The split is what lets both endpoints emit
    /// audit MACs concurrently without colliding on one cursor, each
    /// verifies peer frames from the peer's own half.
    my_audit: PadStream,
    peer_audit: PadStream,
    pub prep: Option<PadStream>,
}

impl Session {
    /// Build from a carved session pad. The positional hash keys come off
    /// the tagpad heads (32 bytes each); the rest of each tagpad is the
    /// one-time pad budget: `msgs_per_epoch · epochs` messages of 16 bytes.
    pub fn from_carve(
        mut carve: SessionCarve,
        msgs_per_epoch: u32,
        tier_byte: u8,
        side: Side,
    ) -> Result<Session, SessionError> {
        if msgs_per_epoch == 0 {
            return Err(SessionError::BadConfig { msgs_per_epoch });
        }
        let stream_id = carve.stream_id;
        // Slice 1 (tagpad_send) protects initiator→responder; slice 2
        // (tagpad_recv) responder→initiator. The side swaps the roles.
        let mac_ab = carve
            .session_mac(Direction::Send)
            .map_err(|_| SessionError::TagpadExhausted)?;
        let mac_ba = carve
            .session_mac(Direction::Recv)
            .map_err(|_| SessionError::TagpadExhausted)?;
        let (mac_send, mac_recv) = match side {
            Side::Initiator => (mac_ab, mac_ba),
            Side::Responder => (mac_ba, mac_ab),
        };
        // Positional direction split of the OTP allowance (see field docs).
        let otp_total = carve.otp_allowance.remaining() as usize;
        let half = otp_total / 2;
        let mut allowance = carve.otp_allowance;
        let first = allowance.take(half).ok_or(SessionError::OtpExhausted)?;
        let otp_ab = OtpCryptor::new(PadStream::new(stream_id, first.bytes));
        let otp_ba = OtpCryptor::new(allowance);
        let (otp_send, otp_recv) = match side {
            Side::Initiator => (otp_ab, otp_ba),
            Side::Responder => (otp_ba, otp_ab),
        };
        // Positional per-side split of the audit pad (see the field docs):
        // the initiator signs from the FIRST half, the responder from the
        // second; each verifies the peer from the peer's own half. Both
        // sides derive the split from identical bytes.
        let audit_total = carve.audit_pad.remaining() as usize;
        let half = audit_total / 2;
        let first = carve
            .audit_pad
            .take(half)
            .ok_or(SessionError::TagpadExhausted)?;
        let first_half = PadStream::new(stream_id, first.bytes);
        let second_half = carve.audit_pad;
        let (my_audit, peer_audit) = match side {
            Side::Initiator => (first_half, second_half),
            Side::Responder => (second_half, first_half),
        };
        Ok(Session {
            stream_id,
            side,
            mac_send,
            mac_recv,
            otp_send,
            otp_recv,
            send: SendGuard::new(msgs_per_epoch),
            recv: RecvGuard::new(msgs_per_epoch),
            tier_byte,
            my_audit,
            peer_audit,
            prep: carve.prep,
        })
    }

    /// This side's audit-pad cursor (the half it signs from).
    pub fn audit_pad(&self) -> &PadStream {
        &self.my_audit
    }

    /// (my audit cursor, the peer's audit cursor), both move only forward;
    /// a driver that keeps transcripts can assert the crosswise lockstep.
    pub fn audit_offsets(&self) -> (u64, u64) {
        (self.my_audit.next_offset(), self.peer_audit.next_offset())
    }

    pub fn side(&self) -> Side {
        self.side
    }

    pub fn tier(&self) -> u8 {
        self.tier_byte
    }

    pub fn send_epoch(&self) -> u32 {
        self.send.epoch()
    }

    pub fn recv_epoch(&self) -> u32 {
        self.recv.epoch()
    }

    pub fn total_sent(&self) -> u32 {
        self.send.total_sent()
    }

    pub fn total_accepted(&self) -> u32 {
        self.recv.total_accepted()
    }

    /// The transport's ledger view (spec §5: the counters ARE the ledger
    /// pointers, `send_total` positions the send tagpad at `send_total·16`
    /// bytes, and the OTP offsets are the allowance pointers). This is the
    /// exact block a resync frame carries, and the exact state a restarted
    /// endpoint re-derives from its persisted tape.
    pub fn ledger_state(&self) -> crate::resync::LedgerState {
        crate::resync::LedgerState {
            send_total: self.total_sent(),
            send_otp_offset: self.otp_send_offset(),
            recv_total: self.total_accepted(),
            recv_otp_offset: self.otp_recv_offset(),
        }
    }

    /// Send one record. Returns the framed wire bytes ready for the link.
    ///
    /// Zero-copy framing: ONE wire buffer is built, header written by the
    /// v0 encoder, payload copied exactly once into its final position,
    /// OTP sealed in place, and the tag folded over the buffer's own two
    /// regions (header ‖ payload) via [`SessionMac::sign_message`]. The
    /// wire bytes are bit-identical to the materialized
    /// `encode_frame(&frame, &tag)` path (pinned by the session roundtrip
    /// tests); no `Frame` and no `mac_input` buffer are materialized.
    pub fn send_record(
        &mut self,
        payload: &[u8],
        protection: Protection,
    ) -> Result<Vec<u8>, SessionError> {
        // Wire v0 record cap: the header's u16 pay_len and the link's 64 KiB
        // frame must both hold the payload. Enforced BEFORE consume_slot:
        // the slot, the OTP pad, and the tag pad are consumed together with
        // the seq, and a frame the peer must reject would strand them.
        let max_payload = crate::link::MAX_FRAME - crate::wire::HEADER_LEN - crate::wire::TAG_LEN;
        if payload.len() > max_payload {
            return Err(SessionError::PayloadTooLong {
                got: payload.len(),
                max: max_payload,
            });
        }
        // The same pre-consumption discipline for the OTP allowance: a
        // payload the allowance cannot mask is refused BEFORE the slot is
        // consumed. Sealing happens after consume_slot, so a failure there
        // would burn the slot on a frame that never existed and hole the
        // sequence: every later record lands non-punctual, a self-inflicted
        // resync at the exact moment the pad ran low.
        if protection == Protection::Otp && self.otp_send.remaining() < payload.len() as u64 {
            return Err(SessionError::OtpExhausted);
        }
        let seq = self.send.consume_slot()?;
        let flags = protection.flag_bit();
        let mut out =
            Vec::with_capacity(crate::wire::HEADER_LEN + payload.len() + crate::wire::TAG_LEN);
        out.resize(crate::wire::HEADER_LEN, 0);
        out.extend_from_slice(payload);
        if protection == Protection::Otp {
            self.otp_send
                .seal(&mut out[crate::wire::HEADER_LEN..])
                .ok_or(SessionError::OtpExhausted)?;
        }
        crate::wire::encode_header_into(
            (&mut out[..crate::wire::HEADER_LEN])
                .try_into()
                .expect("HEADER_LEN slice"),
            FrameType::Data,
            self.tier_byte,
            flags,
            self.send.epoch(),
            seq,
            self.stream_id,
            payload.len(),
        );
        // The tag folds over the buffer's own two regions. Large folds fan
        // across the fold pool (cross-core chunked evaluation, bit-identical
        // by the core's equivalence tests; chunk boundaries are public
        // length metadata); small folds stay serial and allocation-free.
        let total = crate::wire::HEADER_LEN + payload.len();
        let tag = if total.div_ceil(16) >= crate::foldpool::FOLD_FAN_MIN_BLOCKS {
            let a = self.mac_send.key().a;
            let blocks: std::sync::Arc<[t3s_core::field::FieldElem]> =
                t3s_core::mac::message_blocks_of(&[
                    &out[..crate::wire::HEADER_LEN],
                    &out[crate::wire::HEADER_LEN..total],
                ])
                .into();
            let fold = crate::foldpool::fold_pool().fold(a, blocks);
            self.mac_send
                .sign_message_folded(fold)
                .ok_or(SessionError::TagpadExhausted)?
        } else {
            self.mac_send
                .sign_message(&[
                    &out[..crate::wire::HEADER_LEN],
                    &out[crate::wire::HEADER_LEN..total],
                ])
                .ok_or(SessionError::TagpadExhausted)?
        };
        out.extend_from_slice(&tag.0);
        Ok(out)
    }

    /// Receive one wire buffer. Rejects (never half-applies): wrong stream,
    /// non-punctual or stale-epoch frames, MAC failures. On success the
    /// payload is plaintext (OTP opened if the flags say so).
    pub fn recv_record(&mut self, wire_bytes: &[u8]) -> Result<Vec<u8>, SessionError> {
        match self.recv_frame_bytes(wire_bytes)? {
            RecvOutcome::Data(p) => Ok(p),
            RecvOutcome::TierChanged { .. } => Err(SessionError::NotData {
                frame_type: FrameType::TierAnnounce,
            }),
        }
    }

    /// Decode + dispatch, the seam a connection driver routes on. Data and
    /// TierAnnounce are slot-consuming punctual traffic (the strict gate);
    /// resync frames are refused here, they ride the audit pad, because the
    /// strict gate is exactly what a desynced direction cannot pass. Call
    /// [`crate::resync::handle_resync`] for those.
    pub fn recv_frame_bytes(&mut self, wire_bytes: &[u8]) -> Result<RecvOutcome, SessionError> {
        let (frame, tag) = decode_frame(wire_bytes)?;
        self.recv_frame(frame, tag)
    }

    /// The guarded accept path for an already-decoded frame. Rejects (never
    /// half-applies): wrong stream, non-punctual or stale-epoch frames, MAC
    /// failures, tier announces that are not downgrades.
    pub fn recv_frame(
        &mut self,
        mut frame: Frame,
        tag: t3s_core::mac::Tag,
    ) -> Result<RecvOutcome, SessionError> {
        if frame.stream_id != self.stream_id {
            return Err(SessionError::WrongStream {
                got: frame.stream_id,
                expected: self.stream_id,
            });
        }
        match frame.frame_type {
            FrameType::ResyncReq | FrameType::ResyncAck => {
                return Err(SessionError::NotData {
                    frame_type: frame.frame_type,
                });
            }
            FrameType::TierAnnounce => {
                // One payload byte: the announced tier. Consumes a punctual
                // slot exactly like data (uniform gate), then the label is
                // applied, downgrades loudly, upgrades refused.
                self.recv.accept(frame.epoch, frame.seq)?;
                let ok = {
                    let mut hdr = [0u8; crate::wire::HEADER_LEN];
                    crate::wire::encode_header_into(
                        &mut hdr,
                        frame.frame_type,
                        frame.tier,
                        frame.flags,
                        frame.epoch,
                        frame.seq,
                        frame.stream_id,
                        frame.payload.len(),
                    );
                    let total = crate::wire::HEADER_LEN + frame.payload.len();
                    if total.div_ceil(16) >= crate::foldpool::FOLD_FAN_MIN_BLOCKS {
                        let a = self.mac_recv.key().a;
                        let blocks: std::sync::Arc<[t3s_core::field::FieldElem]> =
                            t3s_core::mac::message_blocks_of(&[&hdr, frame.payload.as_slice()])
                                .into();
                        let fold = crate::foldpool::fold_pool().fold(a, blocks);
                        self.mac_recv.verify_message_folded(fold, &tag)
                    } else {
                        self.mac_recv.verify_message(&[&hdr, &frame.payload], &tag)
                    }
                }
                .ok_or(SessionError::TagpadExhausted)?;
                if !ok {
                    return Err(SessionError::BadTag {
                        epoch: frame.epoch,
                        seq: frame.seq,
                    });
                }
                if frame.payload.len() != 1 {
                    return Err(SessionError::BadResyncPayload);
                }
                let new_tier = frame.payload[0];
                if new_tier > crate::wire::TIER_PLAINTEXT_LOUD {
                    return Err(SessionError::TierOutOfRange { got: new_tier });
                }
                if new_tier > self.tier_byte {
                    // Down the ladder = toward the louder label: applied
                    // loudly (the caller surfaces the change).
                    let from = self.tier_byte;
                    self.tier_byte = new_tier;
                    Ok(RecvOutcome::TierChanged { from, to: new_tier })
                } else if new_tier == self.tier_byte {
                    // A repeat of the current label is idempotent (a peer may
                    // re-announce after reconnecting); not a state change.
                    Ok(RecvOutcome::TierChanged {
                        from: self.tier_byte,
                        to: self.tier_byte,
                    })
                } else {
                    // Up the ladder = a quieter tier: refused. Moving up is
                    // an establishment act, never an in-session announce.
                    Err(SessionError::TierNotADowngrade {
                        got: new_tier,
                        current: self.tier_byte,
                    })
                }
            }
            _ => {
                self.recv.accept(frame.epoch, frame.seq)?;
                let ok = {
                    let mut hdr = [0u8; crate::wire::HEADER_LEN];
                    crate::wire::encode_header_into(
                        &mut hdr,
                        frame.frame_type,
                        frame.tier,
                        frame.flags,
                        frame.epoch,
                        frame.seq,
                        frame.stream_id,
                        frame.payload.len(),
                    );
                    let total = crate::wire::HEADER_LEN + frame.payload.len();
                    if total.div_ceil(16) >= crate::foldpool::FOLD_FAN_MIN_BLOCKS {
                        let a = self.mac_recv.key().a;
                        let blocks: std::sync::Arc<[t3s_core::field::FieldElem]> =
                            t3s_core::mac::message_blocks_of(&[&hdr, frame.payload.as_slice()])
                                .into();
                        let fold = crate::foldpool::fold_pool().fold(a, blocks);
                        self.mac_recv.verify_message_folded(fold, &tag)
                    } else {
                        self.mac_recv.verify_message(&[&hdr, &frame.payload], &tag)
                    }
                }
                .ok_or(SessionError::TagpadExhausted)?;
                if !ok {
                    return Err(SessionError::BadTag {
                        epoch: frame.epoch,
                        seq: frame.seq,
                    });
                }
                if Protection::from_flags(frame.flags) == Protection::Otp {
                    self.otp_recv
                        .open(&mut frame.payload)
                        .ok_or(SessionError::OtpExhausted)?;
                }
                Ok(RecvOutcome::Data(frame.payload))
            }
        }
    }

    /// Advance the epoch on the SEND side (this direction's window must be
    /// full). The receive side auto-advances at its boundary (see
    /// `RecvGuard::accept`).
    pub fn advance_epoch(&mut self) -> Result<u32, SessionError> {
        Ok(self.send.advance_epoch()?)
    }

    /// Resync from ledger state (15 §4): the peer's counts ARE its ledger
    /// pointers. Align THIS side forward, burn the gap in both the tagpad
    /// and the OTP allowance, never rewind, never re-deliver. Returns the
    /// burned pad bytes for the ledger write-off.
    ///
    /// Delegates to the wire path's implementation so both entries share one
    /// set of pre-checks: a claim the pads cannot cover is refused whole,
    /// nothing burns, nothing moves.
    pub fn resync_to_peer(
        &mut self,
        peer_sent: u32,
        peer_otp_offset: u64,
    ) -> Result<(u64, u64), SessionError> {
        let report = crate::resync::resync_to_peer_counts(
            self,
            crate::resync::LedgerState {
                send_total: peer_sent,
                send_otp_offset: peer_otp_offset,
                recv_total: 0,
                recv_otp_offset: 0,
            },
        )?;
        Ok((report.burned_tagpad, report.burned_otp))
    }

    /// The audit pad, for ledger-event MACs (destruction certificates,
    /// reconciliation receipts). Signed under the session's affine key with
    /// one-time pads from the audit slice, message pads are untouched.
    pub fn audit_mac(
        &mut self,
        blocks: &[t3s_core::field::FieldElem],
    ) -> Option<t3s_core::mac::Tag> {
        self.audit_sign(blocks)
    }

    /// Send a TierAnnounce (15 §6): the ladder downgrades labels loudly,
    /// never silently. Tier bytes RISE down the ladder (0 ring … 4
    /// plaintext-loud), so a downgrade is `new_tier >= tier_byte`, the
    /// announce moves the label DOWN (louder), and an announce toward a
    /// QUIETER tier is refused: labels move down; moving up is an
    /// establishment act. Consumes a punctual slot on this direction
    /// (MAC-only payload, the announce is integrity, not secrecy).
    pub fn announce_tier(&mut self, new_tier: u8) -> Result<Vec<u8>, SessionError> {
        if new_tier > crate::wire::TIER_PLAINTEXT_LOUD {
            return Err(SessionError::TierOutOfRange { got: new_tier });
        }
        if new_tier < self.tier_byte {
            return Err(SessionError::TierNotADowngrade {
                got: new_tier,
                current: self.tier_byte,
            });
        }
        let seq = self.send.consume_slot()?;
        let frame = Frame {
            frame_type: FrameType::TierAnnounce,
            tier: self.tier_byte,
            flags: 0,
            epoch: self.send.epoch(),
            seq,
            stream_id: self.stream_id,
            payload: vec![new_tier],
        };
        let tag = self
            .mac_send
            .sign(&message_blocks(&frame.mac_input()))
            .ok_or(SessionError::TagpadExhausted)?;
        self.tier_byte = new_tier;
        Ok(encode_frame(&frame, &tag))
    }

    // ---- audit-pad primitives (pub(crate): the resync protocol drives
    // these; both endpoints consume the audit pad in ONE global order, so a
    // mismatch is a loud halt, never a silent drift) ----

    /// The canonical audit key: BOTH endpoints sign and verify audit frames
    /// under the slice-1 tagpad head (the initiator's send key = the
    /// responder's recv key, the same 32 carve bytes).
    pub(crate) fn audit_key(&self) -> t3s_core::mac::AffineKey {
        match self.side {
            Side::Initiator => self.mac_send.key(),
            Side::Responder => self.mac_recv.key(),
        }
    }

    /// Sign with the next slice of THIS side's audit half. Both the
    /// carved slice and the stack copy of the pad bytes are erased after
    /// use (the audit paths initially left the stack copy live, CT
    /// audit finding CT-3).
    pub(crate) fn audit_sign(
        &mut self,
        blocks: &[t3s_core::field::FieldElem],
    ) -> Option<t3s_core::mac::Tag> {
        let mut pad = self.my_audit.take(TAG_BYTES_PER_MESSAGE)?;
        let mut p = [0u8; 16];
        p.copy_from_slice(&pad.bytes);
        pad.erase();
        let tag = self.audit_key().sign_folded(blocks, t3s_core::mac::Tag(p));
        erase_bytes(&mut p);
        Some(tag)
    }

    /// Verify with the next slice of the PEER's audit half. The slice burns
    /// either way (same one-time discipline as data tags); the stack pad
    /// copy is erased exactly as in [`Session::audit_sign`].
    pub(crate) fn audit_verify(
        &mut self,
        blocks: &[t3s_core::field::FieldElem],
        tag: &t3s_core::mac::Tag,
    ) -> Option<bool> {
        let mut pad = self.peer_audit.take(TAG_BYTES_PER_MESSAGE)?;
        let mut p = [0u8; 16];
        p.copy_from_slice(&pad.bytes);
        pad.erase();
        let ok = self
            .audit_key()
            .verify_folded(blocks, t3s_core::mac::Tag(p), tag);
        erase_bytes(&mut p);
        Some(ok)
    }

    // ---- pub(crate) seams for the resync protocol (crate::resync) ----

    pub(crate) fn mac_recv_mut(&mut self) -> &mut SessionMac {
        &mut self.mac_recv
    }

    pub(crate) fn recv_guard_mut(&mut self) -> &mut RecvGuard {
        &mut self.recv
    }

    pub(crate) fn otp_recv_mut(&mut self) -> &mut OtpCryptor {
        &mut self.otp_recv
    }

    pub(crate) fn otp_recv_offset(&self) -> u64 {
        self.otp_recv.next_offset()
    }

    pub(crate) fn otp_recv_remaining(&self) -> u64 {
        self.otp_recv.remaining()
    }

    pub(crate) fn otp_send_offset(&self) -> u64 {
        self.otp_send.next_offset()
    }

    pub(crate) fn msgs_per_epoch(&self) -> u32 {
        self.send.msgs_per_epoch
    }

    pub fn send_slots_left(&self) -> u32 {
        self.send.msgs_per_epoch - self.send.sent_this_epoch
    }
}
