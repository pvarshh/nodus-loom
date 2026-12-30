//! The in-place receive, batch receive, and echo-seal paths must be
//! BIT-IDENTICAL twins of the materialized paths they mirror: same
//! decisions, same errors, same acceptance state, same payload bytes, same
//! wire bytes. Differential tests: every scenario runs twice, once on the
//! materialized API and once on the in-place API, over identical fresh
//! sessions, and the traces must match step for step.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::conn::SessionPipeline;
use t3s_transport::link::{send_session_frame, FrameBatchReader, FrameReader, LinkError};
use t3s_transport::session::{BatchRecvError, Protection, RecvOutcomeInPlace, Session, Side};
use t3s_transport::wire::TIER_FEDERATED;

const MSGS_PER_EPOCH: u32 = 8;
const EPOCHS: usize = 4;
const STREAM: StreamId = StreamId([7; 16]);

fn layout() -> CarveLayout {
    let tagpad = 32 + (MSGS_PER_EPOCH as usize) * EPOCHS * 16;
    CarveLayout {
        tagpad_send: tagpad,
        tagpad_recv: tagpad,
        otp_allowance: 8192,
        prep: 0,
        audit_pad: 64,
    }
}

fn delivered_pad(seed: u8) -> PadStream {
    let bytes: Vec<u8> = (0..layout().total())
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed ^ 0x5a))
        .collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn session_pair(seed: u8) -> (Session, Session) {
    let a = Session::from_carve(
        SessionCarve::carve(delivered_pad(seed), layout()).expect("carve a"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        Side::Initiator,
    )
    .expect("session a");
    let b = Session::from_carve(
        SessionCarve::carve(delivered_pad(seed), layout()).expect("carve b"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        Side::Responder,
    )
    .expect("session b");
    (a, b)
}

/// A short content fingerprint (FNV-1a) so payload bytes ride the trace.
fn fp(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// One step of the differential scenario. `Fresh` sends a new record from
/// the peer; every other step reworks the PREVIOUS wire body or hand-builds
/// a frame at the receiver's own punctual expectation.
#[derive(Clone)]
enum Step {
    Fresh(usize, Protection),
    Replay,
    TamperedFresh(usize, Protection),
    BadVersion,
    /// The first byte becomes v0's magic `T`: the structural cross-version
    /// refusal, v0 frames cannot satisfy the v1 parser.
    V0Frame,
    /// The control byte's type field becomes 9 (outside the nine-value enum).
    BadType,
    /// The control byte's tier field becomes 5 (outside the ladder).
    BadTier,
    Truncated,
    TierAnnounce,
}

/// The shared scenario: accepts, a replay, a punctual tampered tag (the
/// burn path), the strict-parse refusals (bad version, a v0 frame, a type
/// and a tier outside their fields, truncation), a real tier announce
/// (state mutation), and a closing accept.
fn scenario() -> Vec<Step> {
    vec![
        Step::Fresh(64, Protection::Otp),
        Step::Fresh(64, Protection::MacOnly),
        Step::Replay,
        Step::TamperedFresh(200, Protection::Otp),
        Step::Fresh(1, Protection::Otp),
        Step::BadVersion,
        Step::V0Frame,
        Step::BadType,
        Step::BadTier,
        Step::Truncated,
        Step::TierAnnounce,
        Step::Fresh(1500, Protection::Otp),
    ]
}

/// Which receive path the differential run exercises.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Materialized,
    InPlace,
}

/// Run the scenario on one path; returns one trace line per step:
/// the normalized outcome, the accepted payload fingerprint, and the
/// receiver's acceptance count.
fn run_scenario(mode: Mode) -> Vec<String> {
    let (mut a, mut b) = session_pair(11);
    let mut last: Vec<u8> = Vec::new();
    let mut trace: Vec<String> = Vec::new();
    for step in scenario() {
        let line = match step {
            Step::Fresh(len, prot) => {
                let payload = vec![0x5au8; len];
                let wire = a.send_record(&payload, prot).expect("send");
                last = wire;
                deliver(mode, &mut b, &last)
            }
            Step::Replay => deliver(mode, &mut b, &last),
            Step::TamperedFresh(len, prot) => {
                let payload = vec![0x5au8; len];
                let mut wire = a.send_record(&payload, prot).expect("send");
                let n = wire.len();
                wire[n - 1] ^= 0x01;
                last = wire;
                deliver(mode, &mut b, &last)
            }
            Step::BadVersion => {
                let mut wire = last.clone();
                wire[0] = 9;
                deliver(mode, &mut b, &wire)
            }
            Step::V0Frame => {
                let mut wire = last.clone();
                wire[0] = b'T';
                deliver(mode, &mut b, &wire)
            }
            Step::Truncated => {
                let wire = last[..last.len() - 3].to_vec();
                deliver(mode, &mut b, &wire)
            }
            Step::BadType => {
                let mut wire = last.clone();
                wire[1] = (wire[1] & 0xF0) | 9;
                deliver(mode, &mut b, &wire)
            }
            Step::BadTier => {
                let mut wire = last.clone();
                wire[1] = (wire[1] & 0x8F) | (5 << 4);
                deliver(mode, &mut b, &wire)
            }
            Step::TierAnnounce => {
                let wire = a.announce_tier(3).expect("announce");
                last = wire;
                deliver(mode, &mut b, &last)
            }
        };
        trace.push(format!("{line}|acc={}", b.total_accepted()));
    }
    trace
}

/// Deliver one wire body on one path, normalized to a trace line.
fn deliver(mode: Mode, b: &mut Session, body: &[u8]) -> String {
    match mode {
        Mode::Materialized => match b.recv_frame_bytes(body) {
            Ok(t3s_transport::RecvOutcome::Data(p)) => {
                format!("DATA fp={:x} len={}", fp(&p), p.len())
            }
            Ok(t3s_transport::RecvOutcome::TierChanged { from, to }) => {
                format!("TIER {from}->{to}")
            }
            Err(e) => format!("ERR {e:?}"),
        },
        Mode::InPlace => {
            let mut buf = body.to_vec();
            match b.recv_frame_in_buf(&mut buf) {
                Ok(RecvOutcomeInPlace::Data(r)) => {
                    format!(
                        "DATA fp={:x} len={}",
                        fp(&buf[r.start..r.start + r.len]),
                        r.len
                    )
                }
                Ok(RecvOutcomeInPlace::TierChanged { from, to }) => {
                    format!("TIER {from}->{to}")
                }
                Err(e) => format!("ERR {e:?}"),
            }
        }
    }
}

#[test]
fn in_place_receive_matches_materialized() {
    let want = run_scenario(Mode::Materialized);
    let got = run_scenario(Mode::InPlace);
    assert_eq!(want.len(), got.len());
    for (i, (w, g)) in want.iter().zip(got.iter()).enumerate() {
        assert_eq!(
            w, g,
            "step {i} diverged:\n  materialized: {w}\n  in-place:     {g}"
        );
    }
}

/// A batch of consecutive frames verified in one `recv_batch_in_buf` call
/// must produce the identical per-frame outcomes and acceptance state as
/// the sequential loop over the same frames.
#[test]
fn batch_receive_matches_sequential() {
    for (sizes, prots) in [
        (
            vec![1500, 1500, 64, 64],
            vec![
                Protection::Otp,
                Protection::Otp,
                Protection::Otp,
                Protection::Otp,
            ],
        ),
        (
            vec![17000, 1500, 1500],
            vec![Protection::MacOnly, Protection::Otp, Protection::MacOnly],
        ),
    ] {
        // Sequential run.
        let (mut a, mut b) = session_pair(11);
        let mut seq_trace: Vec<String> = Vec::new();
        for (len, prot) in sizes.iter().zip(prots.iter()) {
            let payload = vec![0x5au8; *len];
            let wire = a.send_record(&payload, *prot).expect("send");
            let line = match b.recv_frame_bytes(&wire) {
                Ok(t3s_transport::RecvOutcome::Data(p)) => {
                    format!("DATA fp={:x} len={}", fp(&p), p.len())
                }
                Ok(other) => format!("OTHER {other:?}"),
                Err(e) => format!("ERR {e:?}"),
            };
            seq_trace.push(line);
        }
        seq_trace.push(format!("acc={}", b.total_accepted()));
        // Batch run: pack the same four bodies into one buffer.
        let (mut a, mut b) = session_pair(11);
        let mut buf: Vec<u8> = Vec::new();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (len, prot) in sizes.iter().zip(prots.iter()) {
            let payload = vec![0x5au8; *len];
            let wire = a.send_record(&payload, *prot).expect("send");
            let off = buf.len();
            buf.extend_from_slice(&wire);
            ranges.push((off, wire.len()));
        }
        let outcomes = b.recv_batch_in_buf(&mut buf, &ranges).expect("batch recv");
        let mut batch_trace: Vec<String> = Vec::new();
        for o in &outcomes {
            let line = match o {
                RecvOutcomeInPlace::Data(r) => format!(
                    "DATA fp={:x} len={}",
                    fp(&buf[r.start..r.start + r.len]),
                    r.len
                ),
                other => format!("OTHER {other:?}"),
            };
            batch_trace.push(line);
        }
        batch_trace.push(format!("acc={}", b.total_accepted()));
        assert_eq!(seq_trace, batch_trace, "batch diverged for sizes {sizes:?}");
    }
}

/// A mid-batch failure stops the batch exactly where the sequential loop
/// would stop: same failing index, same error, and the frames before it
/// fully processed with the identical acceptance state.
#[test]
fn batch_stops_at_first_failure_like_the_sequential_loop() {
    // Sequential: frames 0 and 1 accept; frame 2's tampered tag fails after
    // its accept and burn; the driver stops there.
    let (mut a, mut b) = session_pair(11);
    let mut wires: Vec<Vec<u8>> = Vec::new();
    for len in [1500usize, 1500, 64, 64] {
        let payload = vec![0x5au8; len];
        wires.push(a.send_record(&payload, Protection::Otp).expect("send"));
    }
    let mut seq_state = String::new();
    for (i, wire) in wires.iter().enumerate() {
        let mut body = wire.clone();
        if i == 2 {
            let n = body.len();
            body[n - 1] ^= 0x01;
        }
        match b.recv_frame_bytes(&body) {
            Ok(_) => {}
            Err(e) => {
                seq_state = format!("stopped at {i} with {e:?} acc={}", b.total_accepted());
                break;
            }
        }
    }
    // Batch: the same four bodies in one buffer, frame 2 tampered.
    let (mut a, mut b) = session_pair(11);
    let mut buf: Vec<u8> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for len in [1500usize, 1500, 64, 64] {
        let payload = vec![0x5au8; len];
        let wire = a.send_record(&payload, Protection::Otp).expect("send");
        let off = buf.len();
        buf.extend_from_slice(&wire);
        ranges.push((off, wire.len()));
    }
    let n3 = ranges[2].0 + ranges[2].1;
    buf[n3 - 1] ^= 0x01;
    let err = b
        .recv_batch_in_buf(&mut buf, &ranges)
        .expect_err("batch must stop at the tampered frame");
    let BatchRecvError {
        index,
        error,
        partial,
    } = &err;
    let batch_state = format!(
        "stopped at {index} with {error:?} acc={}",
        b.total_accepted()
    );
    assert_eq!(seq_state, batch_state);
    assert_eq!(
        partial.len(),
        2,
        "the two frames before the failure delivered"
    );
}

/// The echo seal must emit wire bytes identical to `send_record` on the
/// same payload and session state, in place, with the identical consumption
/// ledger.
#[test]
fn echo_seal_matches_send_record() {
    for (len, prot) in [
        (64usize, Protection::Otp),
        (64, Protection::MacOnly),
        (1500, Protection::Otp),
        (17000, Protection::MacOnly),
    ] {
        // Echo path: a1 sends, b1 receives in place, b1 echoes in place.
        let (mut a1, mut b1) = session_pair(11);
        let payload = vec![0x5au8; len];
        let wire = a1.send_record(&payload, prot).expect("send");
        let mut buf = wire;
        let got = b1.recv_frame_in_buf(&mut buf).expect("recv");
        let RecvOutcomeInPlace::Data(r) = got else {
            panic!("expected data outcome");
        };
        assert_eq!(r.len, len, "received payload length");
        b1.echo_record_in_buf(&mut buf, prot).expect("echo seal");
        assert_eq!(buf.len(), 10 + len + 16, "echo wire length");
        let echo = buf;
        // Materialized path: an identical fresh pair; b2 receives the same
        // record the materialized way, then sends the same reply the
        // materialized way.
        let (mut a2, mut b2) = session_pair(11);
        let wire = a2.send_record(&payload, prot).expect("send");
        let (frame, tag) = t3s_transport::wire::decode_frame(&wire).expect("decode");
        let plain = b2.recv_frame(frame, tag).expect("recv");
        let t3s_transport::session::RecvOutcome::Data(plain) = plain else {
            panic!("expected data outcome");
        };
        let sent = b2.send_record(&plain, prot).expect("send");
        assert_eq!(
            echo, sent,
            "echo wire bytes diverged (payload {len}, {prot:?})"
        );
        assert_eq!(b1.total_sent(), b2.total_sent(), "send slots");
        assert_eq!(b1.total_accepted(), b2.total_accepted(), "accepts");
    }
}

/// A byte source that hands out at most `chunk` bytes per read call, so the
/// same byte stream can be replayed at any segmentation.
struct Chunky {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl Chunky {
    fn new(data: Vec<u8>, chunk: usize) -> Self {
        Chunky {
            data,
            pos: 0,
            chunk,
        }
    }
}

impl Read for Chunky {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.data.len() - self.pos;
        if remaining == 0 {
            return Ok(0);
        }
        let n = remaining.min(self.chunk).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for Chunky {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn frame_bytes(payload: &[u8]) -> Vec<u8> {
    let mut v = (payload.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(payload);
    v
}

/// Under every arrival segmentation, the batch reader's frame sequence is
/// identical to the per-frame reader's.
#[test]
fn batch_reader_matches_frame_reader_under_every_segmentation() {
    let payloads: Vec<Vec<u8>> = vec![
        b"alpha".to_vec(),
        vec![0x42u8; 200],
        b"gamma".to_vec(),
        vec![0x07u8; 1000],
        b"delta".to_vec(),
        vec![0x99u8; 60_000],
        b"epsilon".to_vec(),
    ];
    let wire: Vec<u8> = payloads.iter().flat_map(|p| frame_bytes(p)).collect();
    for chunk in [1usize, 3, 7, 13, 64, 9999, usize::MAX] {
        let mut want: Vec<Vec<u8>> = Vec::new();
        let mut s = Chunky::new(wire.clone(), chunk);
        let mut r = FrameReader::new();
        loop {
            match r.read_frame(&mut s) {
                Ok(f) => want.push(f),
                Err(_) => break,
            }
        }
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut s = Chunky::new(wire.clone(), chunk);
        let mut r = FrameBatchReader::new();
        loop {
            match r.read_batch(&mut s) {
                Ok(batch) => {
                    for (off, len) in &batch.frames {
                        got.push(batch.buf[*off..*off + *len].to_vec());
                    }
                }
                Err(_) => break,
            }
        }
        assert_eq!(want, got, "segmentation {chunk} diverged");
    }
}

/// A boundary-cut frame completes at its full length, so the batch buffer
/// can overshoot the batch target by up to one frame when the whole frames
/// already filled it: the next loop's target subtraction must saturate, not
/// wrap (a peer controls segmentation; the pump produced this exact shape).
/// Byte sequence stays identical to repeated per-frame reads.
#[test]
fn batch_target_overrun_from_a_boundary_cut_frame_is_byte_identical() {
    let a = vec![0xAAu8; 65_512];
    let b = vec![0xBBu8; 65_512];
    let wire = [
        frame_bytes(&a),
        frame_bytes(&a),
        frame_bytes(&a),
        frame_bytes(&a),
        frame_bytes(&b),
    ]
    .concat();
    // One read hands over 262160 bytes: four whole 65512-byte frames
    // (262048 body bytes) plus the 4-byte prefix and 92 body bytes of the
    // fifth frame. The cut frame completes at full length and overshoots
    // the batch target; the reader must return all five frames.
    let mut s = Chunky::new(wire.clone(), usize::MAX);
    let mut want: Vec<Vec<u8>> = Vec::new();
    let mut fr = FrameReader::new();
    loop {
        match fr.read_frame(&mut s) {
            Ok(f) => want.push(f),
            Err(_) => break,
        }
    }
    assert_eq!(want.len(), 5, "the wire encodes five frames");
    let mut s = Chunky::new(wire, usize::MAX);
    let mut r = FrameBatchReader::new();
    let batch = r.read_batch(&mut s).expect("batch survives the overrun");
    let got: Vec<Vec<u8>> = batch
        .frames
        .iter()
        .map(|&(off, len)| batch.buf[off..off + len].to_vec())
        .collect();
    assert_eq!(want, got, "overrun batch diverged from the per-frame read");
}

fn local_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = TcpStream::connect(addr).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    (client, server)
}

/// The batch pipeline delivers every frame in order over real sockets, and
/// the clean close surfaces as the terminal link error exactly once.
#[test]
fn pipeline_delivers_batches_in_order() {
    let (mut client, server) = local_pair();
    let read_half = server.try_clone().expect("try_clone");
    let _write_half = server;
    let mut pipe = SessionPipeline::spawn(read_half);
    let payloads: Vec<Vec<u8>> = (0..64u32)
        .map(|i| {
            let mut p = i.to_be_bytes().to_vec();
            p.resize(16 * (i as usize % 7 + 1), 0xA5);
            p
        })
        .collect();
    for p in &payloads {
        send_session_frame(&mut client, p).expect("client send");
    }
    drop(client);
    let mut got: Vec<Vec<u8>> = Vec::new();
    let mut terminal = false;
    loop {
        match pipe.next_batch() {
            None => break,
            Some(Ok(batch)) => {
                assert!(!batch.is_empty(), "no empty batches on this path");
                for (off, len) in &batch.frames {
                    got.push(batch.buf[*off..*off + *len].to_vec());
                }
            }
            Some(Err(e)) => {
                assert!(matches!(e, LinkError::Io(_)), "got {e:?}");
                terminal = true;
                break;
            }
        }
    }
    assert_eq!(got, payloads, "frames must arrive whole and in order");
    assert!(terminal, "the clean close surfaces as the terminal error");
    assert!(
        pipe.next_batch().is_none(),
        "channel closed after the terminal item"
    );
    pipe.join();
}
