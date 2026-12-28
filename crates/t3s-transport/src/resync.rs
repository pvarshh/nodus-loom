//! The wire-level resync protocol (15 §4, 09 §3; `PadTapeRatchet.Resync`).
//!
//! A desynced direction cannot pass its own punctual gate, that gate is
//! exactly what a lagging receiver fails, so the resync exchange must ride
//! material that is NOT under the slot discipline. That material is the
//! carve's **audit pad** (`session::Session::audit_pad`), whose documented
//! job is ledger-event MACs, "reconciliation receipts" included. Both
//! endpoints hold identical audit-pad bytes and consume them in ONE global
//! order (every audit MAC in the session takes the next 16-byte slice,
//! whoever emits it; the peer verifies with the very same slice). A counter
//! mismatch is a loud halt, never a silent drift, the audit channel has no
//! resync of its own because it IS the resync channel; recovery there is
//! re-establishment.
//!
//! Exchange shape (both frames carry the sender's FULL two-direction ledger
//! state, so one round trip repairs either direction regardless of who
//! speaks first; alignment is idempotent, forward-only, saturating):
//!
//! ```text
//! behind side ── ResyncReq(my LedgerState) ────▶ ahead side
//! behind side ◀── ResyncAck(their LedgerState) ─  (echoes req_id)
//! each side: for every direction where it is BEHIND the peer's counts,
//!            burn the gap forward (tagpad ·16, OTP allowance bytes) and
//!            move the pointer; never rewind, never re-deliver.
//! ```
//!
//! The records lost in the gap stay lost, recovery is retransmission at
//! the application layer over FRESH pad slots (IMPL-NOTES deviation 5: pad
//! parity is an invariant, never a rewind). The burned bytes are reported
//! back for the ledger write-off ([`ResyncReport::burned_tagpad`] /
//! [`ResyncReport::burned_otp`]).
//!
//! Replay/staleness defenses, in order: (1) the WC tag, a replayed frame
//! verifies against an already-consumed audit slice and fails; (2) the
//! echoed `req_id`, a caller may ignore reqs with a non-increasing id;
//! (3) alignment itself is forward-only, so a stale ACCEPTED state can
//! never move a pointer backward (worst case it burns nothing).
use alloc::vec::Vec;
use core::fmt;

use crate::session::{Session, SessionError};
use crate::wire::{decode_frame, encode_frame, Frame, FrameType};

/// The ledger-state block one resync frame carries:
/// `req_id u32 ‖ send_total u32 ‖ send_otp_off u64 ‖ recv_total u32 ‖
///  recv_otp_off u64`, little-endian, fixed width, no trailing bytes.
pub const STATE_BLOCK_LEN: usize = 4 + STATE_LEN;
/// The state block without the req_id prefix.
const STATE_LEN: usize = 4 + 8 + 4 + 8;

/// One endpoint's ledger state (the counters ARE the ledger pointers, spec
/// §5, `send_total` positions the send tagpad at `send_total·16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerState {
    /// Total records this side has sent on its send direction.
    pub send_total: u32,
    /// OTP allowance bytes sealed on the send direction.
    pub send_otp_offset: u64,
    /// Total records this side has accepted on its recv direction.
    pub recv_total: u32,
    /// OTP allowance bytes opened on the recv direction.
    pub recv_otp_offset: u64,
}

impl LedgerState {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.send_total.to_le_bytes());
        out.extend_from_slice(&self.send_otp_offset.to_le_bytes());
        out.extend_from_slice(&self.recv_total.to_le_bytes());
        out.extend_from_slice(&self.recv_otp_offset.to_le_bytes());
    }

    fn decode(buf: &[u8]) -> Result<LedgerState, SessionError> {
        if buf.len() != STATE_LEN {
            return Err(SessionError::BadResyncPayload);
        }
        Ok(LedgerState {
            send_total: u32::from_le_bytes(buf[0..4].try_into().expect("4")),
            send_otp_offset: u64::from_le_bytes(buf[4..12].try_into().expect("8")),
            recv_total: u32::from_le_bytes(buf[12..16].try_into().expect("4")),
            recv_otp_offset: u64::from_le_bytes(buf[16..24].try_into().expect("8")),
        })
    }
}

/// Which resync frame a report describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResyncFrame {
    Req,
    Ack,
}

/// What handling one resync frame did to THIS side's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResyncReport {
    pub frame: ResyncFrame,
    /// The `req_id` the frame carried (echoed on acks).
    pub req_id: u32,
    /// The peer's ledger state, verbatim.
    pub peer: LedgerState,
    /// Tagpad bytes burned on MY recv side to align (gap messages × 16).
    pub burned_tagpad: u64,
    /// OTP allowance bytes burned on MY recv side to align.
    pub burned_otp: u64,
    /// Whether my recv pointer moved (there was a gap to burn).
    pub aligned: bool,
}

impl fmt::Display for ResyncReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "resync {} #{}: peer sent {} (otp {}), recv {} (otp {}); burned {} tagpad B, {} OTP B{}",
            match self.frame {
                ResyncFrame::Req => "req",
                ResyncFrame::Ack => "ack",
            },
            self.req_id,
            self.peer.send_total,
            self.peer.send_otp_offset,
            self.peer.recv_total,
            self.peer.recv_otp_offset,
            self.burned_tagpad,
            self.burned_otp,
            if self.aligned { ", aligned" } else { ", in sync" }
        )
    }
}

/// Encode a `ResyncReq` carrying this side's ledger state (audit-MAC'd,
/// slot-free). `req_id` is the caller's monotone resync counter.
pub fn encode_resync_req(session: &mut Session, req_id: u32) -> Result<Vec<u8>, SessionError> {
    encode_resync_frame(session, FrameType::ResyncReq, req_id)
}

/// Encode the `ResyncAck` answering `req_id` (audit-MAC'd, slot-free).
pub fn encode_resync_ack(session: &mut Session, req_id: u32) -> Result<Vec<u8>, SessionError> {
    encode_resync_frame(session, FrameType::ResyncAck, req_id)
}

fn encode_resync_frame(
    session: &mut Session,
    frame_type: FrameType,
    req_id: u32,
) -> Result<Vec<u8>, SessionError> {
    let mut payload = Vec::with_capacity(STATE_BLOCK_LEN);
    payload.extend_from_slice(&req_id.to_le_bytes());
    session.ledger_state().encode(&mut payload);
    let frame = Frame {
        frame_type,
        tier: session.tier(),
        flags: 0,
        epoch: 0,
        seq: 0,
        stream_id: session.stream_id,
        payload,
    };
    let blocks = t3s_core::mac::message_blocks(&frame.mac_input());
    let tag = session
        .audit_sign(&blocks)
        .ok_or(SessionError::TagpadExhausted)?;
    Ok(encode_frame(&frame, &tag))
}

/// Align THIS side forward from the PEER's ledger state, the in-process
/// form (tests, and callers that hold both endpoints). Same burn-forward
/// semantics as the wire path; never rewinds.
///
/// The application is all-or-nothing. Both burns are feasibility-checked
/// BEFORE anything moves: a claim the pads cannot cover is refused whole
/// (the guard, the tagpad pointer, and the OTP pointer all stay put), a
/// half-applied resync would strand the guard ahead of the peer's real
/// counter and brick the direction on every later record.
///
/// The claim is also bounded by construction: every OTP byte the peer
/// sealed belongs to one sent record, each record masking at most the wire
/// v0 payload cap, so the claimed OTP gap (the bytes beyond what THIS side
/// already opened) can never exceed the messages THIS side has not
/// accepted, times that cap. A claim violating it is impossible for any
/// honest sender and is refused without touching state. Trusting the
/// counters (R-11's documented residual) begins only INSIDE this envelope.
pub fn resync_to_peer_counts(
    session: &mut Session,
    peer: LedgerState,
) -> Result<ResyncReport, SessionError> {
    let max_per_frame =
        (crate::link::MAX_FRAME - crate::wire::HEADER_LEN - crate::wire::TAG_LEN) as u64;
    let mpe = session.msgs_per_epoch();
    let expected = session.total_accepted();
    let mut burned_tagpad = 0u64;
    let mut aligned = false;
    let otp_gap = peer
        .send_otp_offset
        .saturating_sub(session.otp_recv_offset());
    let gap_msgs = peer.send_total.saturating_sub(expected) as u64;
    if otp_gap > gap_msgs * max_per_frame {
        return Err(SessionError::BadResyncPayload);
    }
    let tag_needed = gap_msgs * crate::session::TAG_BYTES_PER_MESSAGE as u64;
    // Feasibility first, mutation second: a hostile oversized gap is a
    // clean exhaustion error (never a giant buffer, never a partial burn),
    // and a refused resync reaches no state at all.
    if tag_needed > 0 && session.mac_recv_mut().remaining() < tag_needed {
        return Err(SessionError::TagpadExhausted);
    }
    if otp_gap > 0 && session.otp_recv_remaining() < otp_gap {
        return Err(SessionError::OtpExhausted);
    }
    if tag_needed > 0 {
        // One bounded burn: PadStream::take checks remaining BEFORE any
        // allocation and erases the burned slice exactly as consumed pad.
        session
            .mac_recv_mut()
            .burn(tag_needed as usize)
            .ok_or(SessionError::TagpadExhausted)?;
        burned_tagpad = tag_needed;
        session.recv_guard_mut().skip_to(peer.send_total, mpe)?;
        aligned = true;
    }
    if otp_gap > 0 {
        session
            .otp_recv_mut()
            .skip(otp_gap)
            .ok_or(SessionError::OtpExhausted)?;
        aligned = true;
    }
    Ok(ResyncReport {
        frame: ResyncFrame::Ack,
        req_id: 0,
        peer,
        burned_tagpad,
        burned_otp: otp_gap,
        aligned,
    })
}

/// Handle one inbound resync frame: strict-parse, verify under the shared
/// audit counter, THEN align forward where behind. Rejection paths move no
/// state except the audit-pad slice a failed verify burns (the same
/// one-time discipline as data tags, an attacker can spend one audit slice
/// per attempt, and the counter moves on both sides only in lockstep).
pub fn handle_resync(
    session: &mut Session,
    wire_bytes: &[u8],
) -> Result<ResyncReport, SessionError> {
    let (frame, tag) = decode_frame(wire_bytes)?;
    handle_resync_frame(session, frame, tag)
}

/// [`handle_resync`] for an already-decoded frame (the connection driver's
/// dispatch point).
pub fn handle_resync_frame(
    session: &mut Session,
    frame: Frame,
    tag: t3s_core::mac::Tag,
) -> Result<ResyncReport, SessionError> {
    if frame.stream_id != session.stream_id {
        return Err(SessionError::WrongStream {
            got: frame.stream_id,
            expected: session.stream_id,
        });
    }
    let resync_frame = match frame.frame_type {
        FrameType::ResyncReq => ResyncFrame::Req,
        FrameType::ResyncAck => ResyncFrame::Ack,
        _ => {
            return Err(SessionError::NotData {
                frame_type: frame.frame_type,
            })
        }
    };
    if frame.payload.len() != STATE_BLOCK_LEN {
        return Err(SessionError::BadResyncPayload);
    }
    let req_id = u32::from_le_bytes(frame.payload[0..4].try_into().expect("4"));
    let peer = LedgerState::decode(&frame.payload[4..])?;
    // Verify BEFORE any alignment (a forged or replayed frame must not move
    // a pointer). A failed verify burns its audit slice exactly as a
    // successful one does, the counter stays in lockstep.
    let blocks = t3s_core::mac::message_blocks(&frame.mac_input());
    let ok = session
        .audit_verify(&blocks, &tag)
        .ok_or(SessionError::TagpadExhausted)?;
    if !ok {
        return Err(SessionError::BadAuditTag);
    }
    let mut report = resync_to_peer_counts(session, peer)?;
    report.frame = resync_frame;
    report.req_id = req_id;
    Ok(report)
}

/// Answer an inbound `ResyncReq`: verify/apply it, then emit the ack. This
/// is the "ahead side" half of the exchange.
pub fn answer_resync_req(
    session: &mut Session,
    req: ResyncReport,
) -> Result<Vec<u8>, SessionError> {
    if req.frame != ResyncFrame::Req {
        return Err(SessionError::BadResyncPayload);
    }
    encode_resync_ack(session, req.req_id)
}
