//! Connection management over the framed TCP link: the DoS budgets, the
//! inbound dispatch (data / tier / resync), the epoch-window advance
//! policy, and the reconnect flow that re-syncs from ledger state.
//!
//! The session owns the cryptography and the discipline; this module owns
//! the *link-lifetime* policy:
//!
//! * **Bad-frame budget**, a frame that fails decode, the guard, a MAC,
//!   or the resync audit verify spends one strike. When the budget is out
//!   the connection is dead (`ConnError::BudgetExhausted`): a peer that
//!   cannot produce valid frames is either broken or attacking, and both
//!   cases end the same way, close, then resync on reconnect if the peer
//!   is honest. (Every failed frame ALSO burns its pad slice first, the
//!   burn-on-fail rule, so an attacker pays pad for every strike.)
//! * **Resync budget**, resync exchanges are counted; a peer hammering
//!   resync (each one legitimately burns pad) exhausts its budget and is
//!   disconnected. The audit pad bounds what one exchange can cost.
//! * **Reconnect = resync from ledger state**, a new TCP stream carries
//!   no state; the counters are the ledger. Both sides exchange
//!   `ResyncReq`/`ResyncAck`, align forward where behind (burning gaps),
//!   and only then resume data. The exchange is symmetric and idempotent:
//!   both sides may fire it, both acks get applied, the second application
//!   is a no-op (forward-only).
//! * **Epoch advance policy** (the IMPL-NOTES deviation-15 seam): the
//!   transport is per-direction, each direction's monotone pointer guards
//!   its own pad slice, so a sender whose window is exactly full advances
//!   its own label at the boundary, mirroring the receiver's auto-advance
//!   in `RecvGuard::accept`. The joint both-directions advance of the TLC
//!   model reflects its single shared session pad; the byte transport has
//!   separate pads. Labels stay contiguous per direction; a gap (records
//!   lost in flight) is repaired by resync, never by silent skip.
use crate::link::{read_frame, write_frame, LinkError, ReadWrite};
use crate::resync::{self, ResyncFrame, ResyncReport};
use crate::session::{Protection, Session, SessionError};
use crate::wire::{decode_frame, FrameType};

/// The queue capacity between the reader and the session thread, in BATCH
/// buffers. Each batch buffer is a [`WireBatch`] holding at most
/// [`FRAME_BATCH_BYTES`](crate::link::FRAME_BATCH_BYTES) bytes (four 64 KiB
/// frames with their prefixes), so the queued bytes are bounded at
/// 8 x 262 160 B, about 2 MiB, the same stated bound the per-frame queue
/// carried (32 x 64 KiB); beyond it the reader blocks on its send, stops
/// reading the socket, and the kernel's receive buffer is the next bound,
/// so TCP backpressure propagates to the peer exactly as it did in the
/// one-thread design (the unbounded channel that stood here first let a
/// peer queue megabytes per millisecond with zero consumption: the DoS
/// budget a queue between I/O and crypto must carry is this bound, and it
/// is stated, not assumed).
pub const PIPELINE_QUEUE_CAP: usize = 8;

/// The two-thread connection driver: a reader thread reads BATCHES of
/// coalesced frames off the wire while the session thread verifies and
/// answers.
///
/// The overlap is I/O with crypto, never crypto with crypto: the reader
/// thread touches ONLY bytes (it holds a [`FrameBatchReader`] over its own
/// `try_clone` of the stream) and hands whole [`WireBatch`] buffers across
/// a BOUNDED channel of [`PIPELINE_QUEUE_CAP`] batches; when the session
/// thread is slow the reader blocks on its send, which stops the socket
/// reads and propagates backpressure to the peer.
/// The session - its pad streams, its ledgers, the punctuality gate - lives
/// entirely on the session thread, so pad consumption order is untouched
/// (the same consumption, on the same thread, in the same order) and no
/// secret ever crosses to the reader. The reader ends when the stream
/// closes or errors, delivering that outcome as the last channel item.
///
/// Teardown note: the reader's read blocks indefinitely on a live but
/// silent peer, so [`join`](SessionPipeline::join) waits on the socket
/// policy the caller set; a host that needs teardown on silence sets a
/// read timeout on the stream it hands to [`spawn`](SessionPipeline::spawn).
pub struct SessionPipeline {
    rx: std::sync::mpsc::Receiver<Result<crate::link::WireBatch, LinkError>>,
    /// A batch the `next_wire` compatibility form received with frames
    /// still undelivered: the buffer plus a cursor over its frame ranges.
    pending: Option<(crate::link::WireBatch, std::vec::IntoIter<(usize, usize)>)>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl SessionPipeline {
    /// Spawn the reader thread over `stream`'s read half. The session thread
    /// keeps its own handle for writing.
    pub fn spawn<S: ReadWrite + Send + 'static>(mut stream: S) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel(PIPELINE_QUEUE_CAP);
        let reader = std::thread::Builder::new()
            .name("t3s-frame-reader".into())
            .spawn(move || {
                let mut fr = crate::link::FrameBatchReader::new();
                loop {
                    match fr.read_batch(&mut stream) {
                        Ok(batch) => {
                            // Blocks when the session thread has not
                            // consumed a frame yet: the socket read stops,
                            // and backpressure propagates. Wakes with an
                            // error when the session thread drops the
                            // receiver.
                            if tx.send(Ok(batch)).is_err() {
                                return; // session thread gone: stop reading
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    }
                }
            })
            .expect("spawn frame reader");
        SessionPipeline {
            rx,
            pending: None,
            reader: Some(reader),
        }
    }

    /// The session thread's receive step: the next wire BATCH, or the
    /// terminal link error. `None` after the reader has exited and the
    /// channel drained (peer closed cleanly between frames surfaces as the
    /// link error the free forms return, never as `None`).
    pub fn next_batch(&mut self) -> Option<Result<crate::link::WireBatch, LinkError>> {
        self.rx.recv().ok()
    }

    /// The per-frame compatibility form of [`next_batch`]: the next wire
    /// buffer, one frame at a time, batches split as they arrive. The frame
    /// byte sequence is identical to the batch form's frames in order.
    pub fn next_wire(&mut self) -> Option<Result<Vec<u8>, LinkError>> {
        loop {
            if let Some((batch, iter)) = &mut self.pending {
                if let Some((start, len)) = iter.next() {
                    return Some(Ok(batch.buf[start..start + len].to_vec()));
                }
                self.pending = None;
            }
            match self.next_batch()? {
                Err(e) => return Some(Err(e)),
                Ok(batch) => {
                    if batch.is_empty() {
                        continue;
                    }
                    let iter = batch.frames.clone().into_iter();
                    self.pending = Some((batch, iter));
                }
            }
        }
    }

    /// Wait for the reader thread. Called on teardown; the reader exits on
    /// its own when the stream closes or the session thread drops the
    /// channel.
    pub fn join(&mut self) {
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SessionPipeline {
    fn drop(&mut self) {
        self.join();
    }
}

/// DoS/link-lifetime policy. Defaults are demo-scale: a hostile peer should
/// be expensive to itself, not to the endpoint.
#[derive(Clone, Copy, Debug)]
pub struct LinkGuard {
    /// Invalid frames tolerated before the link is declared dead.
    pub max_bad_frames: u32,
    /// Resync exchanges tolerated per connection lifetime.
    pub max_resyncs: u32,
}

impl Default for LinkGuard {
    fn default() -> LinkGuard {
        LinkGuard {
            max_bad_frames: 8,
            max_resyncs: 16,
        }
    }
}

/// Mutable budget counters (one per session, shared by the driver threads
/// through whatever lock the host uses).
#[derive(Debug)]
pub struct Budgets {
    pub guard: LinkGuard,
    bad_frames: u32,
    resyncs: u32,
    next_req_id: u32,
    dead: bool,
}

impl Default for Budgets {
    fn default() -> Budgets {
        Budgets::new(LinkGuard::default())
    }
}

impl Budgets {
    pub fn new(guard: LinkGuard) -> Budgets {
        Budgets {
            guard,
            bad_frames: 0,
            resyncs: 0,
            next_req_id: 1,
            dead: false,
        }
    }

    pub fn bad_frames(&self) -> u32 {
        self.bad_frames
    }

    pub fn resyncs(&self) -> u32 {
        self.resyncs
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    fn mark_dead(&mut self) -> ConnError {
        self.dead = true;
        ConnError::BudgetExhausted {
            bad_frames: self.bad_frames,
            resyncs: self.resyncs,
        }
    }

    /// Record one invalid frame and get the error to return: `BadFrame`
    /// while the budget holds, `BudgetExhausted` (link dead) once out.
    pub fn note_bad(&mut self) -> ConnError {
        self.bad_frames += 1;
        if self.bad_frames > self.guard.max_bad_frames {
            self.mark_dead()
        } else {
            ConnError::BadFrame {
                strikes: self.bad_frames,
                budget: self.guard.max_bad_frames,
            }
        }
    }

    /// Take the next resync request id (monotone, session-lifetime).
    pub fn next_req_id(&mut self) -> Result<u32, ConnError> {
        if self.dead {
            return Err(ConnError::BudgetExhausted {
                bad_frames: self.bad_frames,
                resyncs: self.resyncs,
            });
        }
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        Ok(id)
    }

    fn note_resync(&mut self) -> Result<(), ConnError> {
        self.resyncs += 1;
        if self.resyncs > self.guard.max_resyncs {
            return Err(self.mark_dead());
        }
        Ok(())
    }
}

/// What the inbound dispatcher produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnEvent {
    /// Application data (OTP-opened if flagged).
    Data(Vec<u8>),
    /// A tier announce was applied (`from == to` means a re-assertion).
    TierChanged { from: u8, to: u8 },
    /// A resync frame was handled. When this side must send the ack itself
    /// (no reply stream was available to the dispatcher), `ack_to_send`
    /// carries the encoded ack bytes; otherwise it is empty.
    Resync {
        report: ResyncReport,
        ack_to_send: Vec<u8>,
    },
}

#[derive(Debug)]
pub enum ConnError {
    Link(LinkError),
    Session(SessionError),
    /// A frame failed its checks; the link lives but the budget moved.
    BadFrame {
        strikes: u32,
        budget: u32,
    },
    /// A budget ran out, the link must be torn down.
    BudgetExhausted {
        bad_frames: u32,
        resyncs: u32,
    },
}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> ConnError {
        ConnError::Link(LinkError::Io(e))
    }
}

impl From<LinkError> for ConnError {
    fn from(e: LinkError) -> ConnError {
        ConnError::Link(e)
    }
}

impl From<SessionError> for ConnError {
    fn from(e: SessionError) -> ConnError {
        ConnError::Session(e)
    }
}

impl core::fmt::Display for ConnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ConnError::Link(e) => write!(f, "link: {}", e),
            ConnError::Session(e) => write!(f, "session: {}", e),
            ConnError::BadFrame { strikes, budget } => {
                write!(f, "bad frame (strike {}/{})", strikes, budget)
            }
            ConnError::BudgetExhausted {
                bad_frames,
                resyncs,
            } => {
                write!(
                    f,
                    "budget exhausted ({} bad frames, {} resyncs), link torn down",
                    bad_frames, resyncs
                )
            }
        }
    }
}

impl std::error::Error for ConnError {}

/// Send one data record over the link, advancing the epoch window when it
/// is exactly full (per-direction auto-advance, see the module docs).
pub fn send_data(
    session: &mut Session,
    stream: &mut impl ReadWrite,
    payload: &[u8],
    protection: Protection,
) -> Result<(), ConnError> {
    let wire = match session.send_record(payload, protection) {
        Ok(w) => w,
        Err(SessionError::Guard(_)) => {
            // Window full: advance THIS direction (legal the moment the
            // window is exactly full; deviation 15's per-direction rule),
            // then retry once. Any other error propagates.
            session.advance_epoch()?;
            session.send_record(payload, protection)?
        }
        Err(e) => return Err(e.into()),
    };
    write_frame(stream, &wire)?;
    Ok(())
}

/// Send a tier announce (downgrade only) and write it.
pub fn send_tier_announce(
    session: &mut Session,
    stream: &mut impl ReadWrite,
    new_tier: u8,
) -> Result<(), ConnError> {
    let wire = session.announce_tier(new_tier)?;
    write_frame(stream, &wire)?;
    Ok(())
}

/// Receive one frame and dispatch it. Data flows the strict punctual gate;
/// resync frames ride the audit path; everything else is a strike.
pub fn recv_event(
    session: &mut Session,
    budgets: &mut Budgets,
    stream: &mut impl ReadWrite,
) -> Result<ConnEvent, ConnError> {
    let buf = match read_frame(stream) {
        Ok(b) => b,
        Err(e) => return Err(ConnError::Link(e)),
    };
    dispatch_buffer(session, budgets, &buf, Some(stream))
}

/// Dispatch an already-read wire buffer (the drop-simulation seam used by
/// the demo's loss injection: the driver may swallow a buffer BEFORE this
/// call, which is exactly a lost record, the receiver stays behind, later
/// frames are rejected as non-punctual, and reconnect+resync repairs).
pub fn dispatch_buffer(
    session: &mut Session,
    budgets: &mut Budgets,
    buf: &[u8],
    mut reply_stream: Option<&mut impl ReadWrite>,
) -> Result<ConnEvent, ConnError> {
    if budgets.is_dead() {
        return Err(ConnError::BudgetExhausted {
            bad_frames: budgets.bad_frames(),
            resyncs: budgets.resyncs(),
        });
    }
    let (frame, tag) = match decode_frame(buf) {
        Ok(x) => x,
        Err(_) => return Err(budgets.note_bad()),
    };
    match frame.frame_type {
        FrameType::Data | FrameType::TierAnnounce => match session.recv_frame(frame, tag) {
            Ok(crate::session::RecvOutcome::Data(p)) => Ok(ConnEvent::Data(p)),
            Ok(crate::session::RecvOutcome::TierChanged { from, to }) => {
                Ok(ConnEvent::TierChanged { from, to })
            }
            Err(
                SessionError::Guard(_)
                | SessionError::BadTag { .. }
                | SessionError::WrongStream { .. },
            ) => Err(budgets.note_bad()),
            Err(e) => Err(e.into()),
        },
        FrameType::ResyncReq | FrameType::ResyncAck => {
            match resync::handle_resync_frame(session, frame, tag) {
                Ok(report) => {
                    budgets.note_resync()?;
                    if report.frame == ResyncFrame::Req {
                        let id = report.req_id;
                        let ack =
                            resync::encode_resync_ack(session, id).map_err(ConnError::Session)?;
                        if let Some(w) = reply_stream.as_deref_mut() {
                            write_frame(w, &ack)?;
                            Ok(ConnEvent::Resync {
                                report,
                                ack_to_send: Vec::new(),
                            })
                        } else {
                            Ok(ConnEvent::Resync {
                                report,
                                ack_to_send: ack,
                            })
                        }
                    } else {
                        Ok(ConnEvent::Resync {
                            report,
                            ack_to_send: Vec::new(),
                        })
                    }
                }
                Err(
                    SessionError::BadAuditTag
                    | SessionError::BadResyncPayload
                    | SessionError::WrongStream { .. },
                ) => Err(budgets.note_bad()),
                Err(e) => Err(e.into()),
            }
        }
        // v0 routes establishment-wave frames nowhere on this link; a peer
        // sending them here is broken or hostile either way.
        _ => Err(budgets.note_bad()),
    }
}

/// The reconnect flow: run the symmetric resync exchange over an
/// already-established fresh stream. This side sends its `ResyncReq` first,
/// then reads until the PEER's `ResyncAck` (echoing this side's `req_id`)
/// has been applied; a peer `ResyncReq` arriving mid-exchange is answered
/// with an ack on the spot. Alignment is idempotent, so concurrent
/// exchanges on both sides converge.
///
/// The caller establishes the fresh stream first (listen-accept or
/// connect-retry, the role lives with the endpoint, not here).
pub fn reconnect(
    session: &mut Session,
    budgets: &mut Budgets,
    stream: &mut impl ReadWrite,
) -> Result<ResyncReport, ConnError> {
    let req_id = budgets.next_req_id()?;
    let req = resync::encode_resync_req(session, req_id).map_err(ConnError::Session)?;
    write_frame(stream, &req)?;
    budgets.note_resync()?;
    // The returned report describes the WHOLE exchange: the burns
    // accumulated across every resync frame handled while waiting (a
    // concurrent peer req is often where this side's own alignment
    // happens), the peer state from the ack (the freshest view).
    let mut total_burned_tagpad = 0u64;
    let mut total_burned_otp = 0u64;
    let mut any_aligned = false;
    loop {
        let buf = read_frame(stream)?;
        let (frame, tag) = match decode_frame(&buf) {
            Ok(x) => x,
            Err(_) => {
                let e = budgets.note_bad();
                if matches!(e, ConnError::BudgetExhausted { .. }) {
                    return Err(e);
                }
                continue;
            }
        };
        match frame.frame_type {
            FrameType::ResyncReq | FrameType::ResyncAck => {
                match resync::handle_resync_frame(session, frame, tag) {
                    Ok(report) => {
                        budgets.note_resync()?;
                        total_burned_tagpad += report.burned_tagpad;
                        total_burned_otp += report.burned_otp;
                        any_aligned |= report.aligned;
                        match report.frame {
                            ResyncFrame::Ack if report.req_id == req_id => {
                                return Ok(ResyncReport {
                                    frame: ResyncFrame::Ack,
                                    req_id,
                                    peer: report.peer,
                                    burned_tagpad: total_burned_tagpad,
                                    burned_otp: total_burned_otp,
                                    aligned: any_aligned,
                                })
                            }
                            ResyncFrame::Ack => {
                                // A verified ack for a request this side did not
                                // send: peer confusion, strike and keep waiting
                                // for the real one.
                                let e = budgets.note_bad();
                                if matches!(e, ConnError::BudgetExhausted { .. }) {
                                    return Err(e);
                                }
                            }
                            ResyncFrame::Req => {
                                let ack = resync::encode_resync_ack(session, report.req_id)
                                    .map_err(ConnError::Session)?;
                                write_frame(stream, &ack)?;
                            }
                        }
                    }
                    // A resync frame that fails its checks is hostile or
                    // broken traffic like any other: strike it and keep
                    // waiting for the ack (the dispatcher treats the same
                    // frames the same way). Only OUR OWN tagpad exhaustion
                    // is fatal here: the audit channel's halt-and-resync
                    // condition, recovery is re-establishment.
                    Err(SessionError::TagpadExhausted) => {
                        return Err(ConnError::Session(SessionError::TagpadExhausted));
                    }
                    Err(_) => {
                        let e = budgets.note_bad();
                        if matches!(e, ConnError::BudgetExhausted { .. }) {
                            return Err(e);
                        }
                    }
                }
            }
            // Data before resync completes violates the reconnect rule;
            // strike it and keep waiting for the ack.
            _ => {
                let e = budgets.note_bad();
                if matches!(e, ConnError::BudgetExhausted { .. }) {
                    return Err(e);
                }
            }
        }
    }
}
