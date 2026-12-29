//! Adversarial round-2 transport tests: the arrival patterns, frame shapes,
//! injection/splice/reflection classes, resync trust edges, and exhaustion
//! ordering the existing suites do not pin. Every test states the property
//! it holds the implementation to; the exhaustion-ordering tests are the
//! regression proof for the fixes in this wave.

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::mac::{message_blocks, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::conn::{dispatch_buffer, reconnect, Budgets, ConnError, ConnEvent, LinkGuard};
use t3s_transport::link::{read_frame, write_frame, MAX_FRAME};
use t3s_transport::resync::{handle_resync, LedgerState, STATE_BLOCK_LEN};
use t3s_transport::session::{Protection, Session, SessionError, Side};
use t3s_transport::wire::{decode_frame, encode_frame, Frame, FrameType, HEADER_LEN, TAG_LEN};

const MPE: u32 = 4;
const STREAM: StreamId = StreamId([0xB2; 16]);

/// Small layout: 2 epochs x 4 msgs of tagpad per direction, a 128-byte OTP
/// allowance (64 per direction after the positional split, so exhaustion is
/// reachable in a handful of frames), and roomy audit pad for the resync
/// exchanges.
fn layout() -> CarveLayout {
    CarveLayout {
        tagpad_send: 32 + 2 * MPE as usize * 16,
        tagpad_recv: 32 + 2 * MPE as usize * 16,
        otp_allowance: 128,
        prep: 0,
        audit_pad: 1024,
    }
}

fn delivered_pad(seed: u8) -> PadStream {
    let bytes: Vec<u8> = (0..layout().total())
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(0x37))
        .collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn pair() -> (Session, Session) {
    let mk = |side| {
        Session::from_carve(
            SessionCarve::carve(delivered_pad(29), layout()).expect("carve"),
            MPE,
            t3s_transport::wire::TIER_FEDERATED,
            side,
        )
        .expect("session")
    };
    (mk(Side::Initiator), mk(Side::Responder))
}

fn socketpair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let addr = l.local_addr().expect("addr");
    let client = TcpStream::connect(addr).expect("connect");
    let (server, _) = l.accept().expect("accept");
    (client, server)
}

/// A wire-format Data frame with attacker-chosen fields and tag (no key
/// needed: the whole point is that the guard sees it before the tag does).
fn forged_data_frame(epoch: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    let frame = Frame {
        frame_type: FrameType::Data,
        tier: t3s_transport::wire::TIER_FEDERATED,
        flags: 0,
        epoch,
        seq,
        payload: payload.to_vec(),
    };
    encode_frame(&frame, &Tag([0u8; 16]))
}

/// A resync frame carrying an ATTACKER-CHOSEN ledger state, signed with the
/// genuine audit pad. This is what a buggy or hostile endpoint's software
/// can emit: the audit MAC is honest, the claim inside is not.
fn poisoned_resync_req(a: &mut Session, req_id: u32, claim: LedgerState) -> Vec<u8> {
    let mut payload = Vec::with_capacity(STATE_BLOCK_LEN);
    payload.extend_from_slice(&req_id.to_le_bytes());
    payload.extend_from_slice(&claim.send_total.to_le_bytes());
    payload.extend_from_slice(&claim.send_otp_offset.to_le_bytes());
    payload.extend_from_slice(&claim.recv_total.to_le_bytes());
    payload.extend_from_slice(&claim.recv_otp_offset.to_le_bytes());
    let frame = Frame {
        frame_type: FrameType::ResyncReq,
        tier: a.tier(),
        flags: 0,
        epoch: 0,
        seq: 0,
        payload,
    };
    let blocks = message_blocks(&frame.mac_input());
    let tag = a.audit_mac(&blocks).expect("audit sign");
    encode_frame(&frame, &tag)
}

// ---------------------------------------------------------------------------
// 1. The send side must never consume a slot it cannot deliver.
// ---------------------------------------------------------------------------

/// An OTP send whose payload exceeds the remaining allowance must be
/// refused BEFORE the slot is consumed. The old order (consume_slot, then
/// seal) burned a slot on a frame that never existed, holed the sequence,
/// and left every later record non-punctual: a self-inflicted resync at the
/// exact moment the pad ran low, which is a normal end-of-life condition.
#[test]
fn otp_send_exhaustion_refuses_before_consuming_the_slot() {
    let (mut a, mut b) = pair();
    // Remaining allowance: 64. This frame leaves 4.
    let w0 = a.send_record(&[0u8; 60], Protection::Otp).expect("send 0");
    b.recv_record(&w0).expect("accept 0");
    assert_eq!(a.total_sent(), 1);
    assert_eq!(b.total_accepted(), 1);

    // 10 bytes cannot be sealed (4 remain). The refusal must move nothing.
    let err = a
        .send_record(&[0u8; 10], Protection::Otp)
        .expect_err("OTP exhausted");
    assert!(
        matches!(err, SessionError::OtpExhausted),
        "expected OtpExhausted, got {err:?}"
    );
    assert_eq!(
        a.total_sent(),
        1,
        "a refused send must not consume a message slot (no hole)"
    );

    // The session stays punctual: MAC-only traffic continues at the same seq.
    let w1 = a.send_record(b"fine", Protection::MacOnly).expect("send 1");
    let back = b.recv_record(&w1).expect("the stream must not be holed");
    assert_eq!(back, b"fine");
    assert_eq!(a.total_sent(), 2);
    assert_eq!(b.total_accepted(), 2);
}

// ---------------------------------------------------------------------------
// 2. Resync must apply a peer's ledger claim all-or-nothing.
// ---------------------------------------------------------------------------

/// A resync claim whose OTP gap cannot be burned must be refused with NO
/// state movement. The old order burned the tagpad gap and moved the guard
/// BEFORE the OTP skip, so a claim the allowance cannot cover half-applied:
/// the guard jumped ahead of the peer's real counter and every later record
/// struck as non-punctual until a resync that can now never converge.
#[test]
fn failed_resync_moves_nothing() {
    let (mut a, mut b) = pair();
    let w0 = a.send_record(&[0u8; 20], Protection::Otp).expect("send 0");
    let w1 = a.send_record(&[1u8; 20], Protection::Otp).expect("send 1");
    b.recv_record(&w0).expect("accept 0");
    b.recv_record(&w1).expect("accept 1");
    assert_eq!(b.ledger_state().recv_otp_offset, 40);

    // An internally consistent claim (the peer's third record sealed the
    // full 65486-byte payload cap) whose OTP gap exceeds everything B has
    // left.
    let claim = LedgerState {
        send_total: 3,
        send_otp_offset: 40 + 65486,
        recv_total: 0,
        recv_otp_offset: 0,
    };
    let req = poisoned_resync_req(&mut a, 7, claim);
    let err = handle_resync(&mut b, &req).expect_err("the OTP gap cannot be burned");
    assert!(
        matches!(err, SessionError::OtpExhausted),
        "expected OtpExhausted, got {err:?}"
    );
    assert_eq!(
        b.total_accepted(),
        2,
        "a refused resync must not move the receive guard"
    );
    assert_eq!(
        b.ledger_state().recv_otp_offset,
        40,
        "a refused resync must not burn any allowance"
    );

    // The session is still exactly where it was: the peer's next record is
    // accepted punctually.
    let w2 = a
        .send_record(b"still here", Protection::MacOnly)
        .expect("send 2");
    let back = b
        .recv_record(&w2)
        .expect("the session must survive a refused resync");
    assert_eq!(back, b"still here");
}

/// A ledger claim that is INTERNALLY IMPOSSIBLE (an OTP offset larger than
/// send_total frames could ever have sealed) must be refused outright. The
/// old code applied any claim forward-only: the allowance burned to the
/// claimed offset, and because the OTP pointer then disagreed with the
/// peer's true one, later OTP frames opened against the wrong pad region
/// and delivered garbage with VALID tags: silent corruption, the exact
/// failure class the punctual gate exists to prevent on the tagpad side.
#[test]
fn impossible_ledger_claim_is_refused() {
    let (mut a, mut b) = pair();
    let w0 = a.send_record(&[0u8; 20], Protection::Otp).expect("send 0");
    b.recv_record(&w0).expect("accept 0");

    // 1 frame sent, 10^6 OTP bytes claimed: no honest sender can produce it.
    let claim = LedgerState {
        send_total: 1,
        send_otp_offset: 1_000_000,
        recv_total: 0,
        recv_otp_offset: 0,
    };
    let req = poisoned_resync_req(&mut a, 9, claim);
    let err = handle_resync(&mut b, &req).expect_err("the claim is impossible");
    assert!(
        matches!(err, SessionError::BadResyncPayload),
        "expected BadResyncPayload, got {err:?}"
    );
    assert_eq!(b.total_accepted(), 1, "the refusal moved no state");
    assert_eq!(b.ledger_state().recv_otp_offset, 20);

    // The honest session continues untouched.
    let w1 = a.send_record(b"after", Protection::Otp).expect("send 1");
    let back = b.recv_record(&w1).expect("accept after refused claim");
    assert_eq!(back, b"after");
}

/// The flip side of the trust question: an honest claim with a REAL gap
/// still aligns exactly as before (the round-1 regression must keep
/// passing through the new pre-checks).
#[test]
fn honest_resync_gap_still_burns_exactly_the_gap() {
    let (mut a, mut b) = pair();
    let w0 = a.send_record(&[0u8; 12], Protection::Otp).expect("send 0");
    a.send_record(&[1u8; 12], Protection::Otp)
        .expect("send 1 (lost)");
    a.send_record(&[2u8; 12], Protection::Otp)
        .expect("send 2 (lost)");
    b.recv_record(&w0).expect("accept 0");
    // Frames 1 and 2 lost in flight.
    let claim = LedgerState {
        send_total: 3,
        send_otp_offset: 36,
        recv_total: 0,
        recv_otp_offset: 0,
    };
    let req = poisoned_resync_req(&mut a, 3, claim);
    let report = handle_resync(&mut b, &req).expect("honest claim aligns");
    assert!(report.aligned);
    assert_eq!(report.burned_tagpad, 32, "two lost messages of tagpad");
    assert_eq!(report.burned_otp, 24, "two lost messages of OTP");
    assert_eq!(b.total_accepted(), 3);
    assert_eq!(b.ledger_state().recv_otp_offset, 36);
    // Traffic resumes punctually; the OTP pointer is in lockstep again.
    let w3 = a.send_record(&[3u8; 12], Protection::Otp).expect("send 3");
    let back = b.recv_record(&w3).expect("accept 3 after resync");
    assert_eq!(back[0], 3);
}

// ---------------------------------------------------------------------------
// 3. The budget must bound every hostile frame shape.
// ---------------------------------------------------------------------------

/// A well-formed frame with an attacker-chosen tag is hostile traffic like
/// any other: it must spend a strike. (v0's wrong-stream shape is gone with
/// the per-frame stream field; the v1 decode-valid hostile shape is the
/// forged tag, and the budget must bound it exactly the same way: no
/// strike-free, no death-free, unlimited decode work at line rate.)
#[test]
fn forged_tag_frames_spend_strikes() {
    let (_a, mut b) = pair();
    let mut budgets = Budgets::new(LinkGuard {
        max_bad_frames: 3,
        max_resyncs: 16,
    });
    let alien = forged_data_frame(0, 0, b"noise");
    for strike in 1..=3u32 {
        let err = dispatch_buffer(&mut b, &mut budgets, &alien, None::<&mut TcpStream>)
            .expect_err("wrong stream is refused");
        assert!(
            matches!(err, ConnError::BadFrame { strikes, budget: 3 } if strikes == strike),
            "got {err:?}"
        );
    }
    let err = dispatch_buffer(&mut b, &mut budgets, &alien, None::<&mut TcpStream>)
        .expect_err("budget out");
    assert!(
        matches!(err, ConnError::BudgetExhausted { .. }),
        "got {err:?}"
    );
    assert!(budgets.is_dead());
}

// ---------------------------------------------------------------------------
// 4. Wire attack classes the one-time discipline must catch (verified
//    negatives, pinned so a future refactor cannot loosen them).
// ---------------------------------------------------------------------------

/// REFLECTION: the initiator's own record reflected back at it must fail.
/// The record carries the shared stream id and whatever epoch/seq the
/// reflector copied, but the tag was folded under the SEND direction's key
/// and pad; the receive direction verifies under different material, so the
/// tag fails. Direction separation is the reflection defense; this pins it.
#[test]
fn reflected_own_frame_fails_the_direction_tag() {
    let (mut a, mut b) = pair();
    let wire = a.send_record(b"hello", Protection::Otp).expect("send");
    // Reflected at the initiator while its recv guard happens to sit at the
    // same (epoch, seq) the send side used: the guard passes, the tag cannot.
    let err = a
        .recv_record(&wire)
        .expect_err("a reflected record must not verify");
    assert!(
        matches!(err, SessionError::BadTag { epoch: 0, seq: 0 }),
        "expected BadTag, got {err:?}"
    );
    // The genuine record still reaches the responder untouched.
    let back = b.recv_record(&wire).expect("the real record is unaffected");
    assert_eq!(back, b"hello");
}

/// RESYNC REPLAY: a captured, once-valid resync frame replayed later fails
/// its audit tag (the slice it was signed under is consumed), and a replay
/// moves no state even when the claim inside is stale.
#[test]
fn replayed_resync_frame_fails_the_audit_tag() {
    let (mut a, mut b) = pair();
    let req = t3s_transport::encode_resync_req(&mut a, 1).expect("req");
    let first = handle_resync(&mut b, &req).expect("first handling aligns");
    let _ = first;
    let accepted_before = b.total_accepted();
    let err = handle_resync(&mut b, &req).expect_err("the replay must fail");
    assert!(
        matches!(err, SessionError::BadAuditTag),
        "expected BadAuditTag, got {err:?}"
    );
    assert_eq!(
        b.total_accepted(),
        accepted_before,
        "a replayed resync frame must move no state"
    );
}

/// INJECTION AT THE PUNCTUAL SLOT (design-owned cost, pinned here so the
/// trade is explicit): a forged frame at the exact expected (epoch, seq)
/// passes the guard, fails the tag, and burns the slice in parity; the real
/// record it displaced is then non-punctual; the stream recovers on the
/// NEXT punctual record. The cost of one injection is one lost record plus
/// two strikes, not a desync: assert exactly that shape.
#[test]
fn injected_frame_at_the_punctual_slot_displaces_exactly_one_record() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::default();
    let real = a
        .send_record(b"payload-0", Protection::MacOnly)
        .expect("send");
    let evil = forged_data_frame(0, 0, b"evil");
    // The injection lands first.
    let err = dispatch_buffer(&mut b, &mut budgets, &evil, None::<&mut TcpStream>)
        .expect_err("the forged tag must fail");
    assert!(
        matches!(err, ConnError::BadFrame { strikes: 1, .. }),
        "got {err:?}"
    );
    // The displaced real record: non-punctual, a second strike.
    let err = dispatch_buffer(&mut b, &mut budgets, &real, None::<&mut TcpStream>)
        .expect_err("the displaced record cannot be accepted");
    assert!(
        matches!(err, ConnError::BadFrame { strikes: 2, .. }),
        "got {err:?}"
    );
    assert_eq!(b.total_accepted(), 1, "the burn-in-parity guard moved");
    // Recovery on the next punctual record, no resync needed.
    let next = a
        .send_record(b"payload-1", Protection::MacOnly)
        .expect("send");
    match dispatch_buffer(&mut b, &mut budgets, &next, None::<&mut TcpStream>).expect("accept") {
        ConnEvent::Data(p) => assert_eq!(p, b"payload-1"),
        other => panic!("expected data, got {other:?}"),
    }
    assert_eq!(a.total_sent(), b.total_accepted());
}

// ---------------------------------------------------------------------------
// 5. Framing arrival patterns over a real stream: the record reader must be
//    byte-exact for every segmentation of the same byte stream.
// ---------------------------------------------------------------------------

/// The link prefix plus frame for one record, as one contiguous buffer.
fn prefixed(wire: &[u8]) -> Vec<u8> {
    let mut out = (wire.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(wire);
    out
}

/// One record written one byte at a time (fragmentation at every offset,
/// including mid-header and mid-tag), read back byte-identical.
#[test]
fn frame_arriving_byte_by_byte_is_byte_identical() {
    let (mut a, mut b) = pair();
    let (mut c, mut s) = socketpair();
    let wire = a.send_record(b" drip feed", Protection::Otp).expect("send");
    for b in prefixed(&wire) {
        c.write_all(&[b]).expect("write one byte");
        c.flush().expect("flush");
    }
    let got = read_frame(&mut s).expect("read the dripped frame");
    assert_eq!(got, wire, "fragmented arrival must be byte-identical");
    let back = b.recv_record(&got).expect("accept");
    assert_eq!(back, b" drip feed");
}

/// Two records coalesced into one segment (one write, both prefixes and
/// bodies), read back as two byte-identical frames: the bytes the first
/// read did not consume must wait in the stream for the second read, never
/// be dropped.
#[test]
fn coalesced_frames_in_one_segment_keep_every_byte() {
    let (mut a, mut b) = pair();
    let (mut c, mut s) = socketpair();
    let w0 = a.send_record(b"first", Protection::Otp).expect("send 0");
    let w1 = a
        .send_record(b"second", Protection::MacOnly)
        .expect("send 1");
    let mut blob = prefixed(&w0);
    blob.extend_from_slice(&prefixed(&w1));
    c.write_all(&blob).expect("one write, two records");
    c.flush().expect("flush");
    let g0 = read_frame(&mut s).expect("read 0");
    let g1 = read_frame(&mut s).expect("read 1 (the coalesced tail)");
    assert_eq!(g0, w0, "first record byte-identical");
    assert_eq!(g1, w1, "the coalesced second record must survive whole");
    assert_eq!(b.recv_record(&g0).expect("accept 0"), b"first");
    assert_eq!(b.recv_record(&g1).expect("accept 1"), b"second");
}

/// The split exactly at the prefix/body boundary (the 4-byte prefix in its
/// own segment), then a body split mid-header: both read back identical.
#[test]
fn boundary_and_mid_header_splits_are_byte_identical() {
    let (mut a, mut b) = pair();
    let (mut c, mut s) = socketpair();
    let wire = a
        .send_record(b"split me anywhere", Protection::MacOnly)
        .expect("send");
    let bytes = prefixed(&wire);
    c.write_all(&bytes[..4]).expect("prefix alone");
    c.flush().expect("flush");
    let mid_header = 4 + 17; // inside the 34-byte header
    c.write_all(&bytes[4..mid_header]).expect("header half");
    c.flush().expect("flush");
    c.write_all(&bytes[mid_header..]).expect("the rest");
    c.flush().expect("flush");
    let got = read_frame(&mut s).expect("read the multi-split frame");
    assert_eq!(got, wire);
    b.recv_record(&got).expect("accept");
}

/// A zero-length length prefix parses as an empty frame: the wire layer
/// calls it TooShort and the dispatcher spends one strike on it (a hostile
/// prefix shape cannot wedge the reader or skip the budget).
#[test]
fn zero_length_prefix_is_one_strike_not_a_wedge() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::new(LinkGuard {
        max_bad_frames: 2,
        max_resyncs: 16,
    });
    let (mut c, mut s) = socketpair();
    c.write_all(&0u32.to_le_bytes())
        .expect("write empty prefix");
    c.flush().expect("flush");
    let empty = read_frame(&mut s).expect("the empty frame is read");
    let err = dispatch_buffer(&mut b, &mut budgets, &empty, None::<&mut TcpStream>)
        .expect_err("an empty frame is not a frame");
    assert!(
        matches!(err, ConnError::BadFrame { strikes: 1, .. }),
        "got {err:?}"
    );
    // The reader is still alive: a real record flows and is accepted.
    let wire = a.send_record(b"alive", Protection::MacOnly).expect("send");
    write_frame(&mut c, &wire).expect("write");
    let got = read_frame(&mut s).expect("read after the empty frame");
    let ev = dispatch_buffer(&mut b, &mut budgets, &got, None::<&mut TcpStream>)
        .expect("the link still works");
    match ev {
        ConnEvent::Data(p) => assert_eq!(p, b"alive"),
        other => panic!("expected data, got {other:?}"),
    }
}

/// The largest legal record (65486-byte payload) round-trips over the
/// stream and through the guards: the cap boundary is a working shape, not
/// a truncation or a panic.
#[test]
fn max_size_frame_roundtrips_over_the_stream() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::default();
    let (mut c, mut s) = socketpair();
    let payload = vec![0xA5u8; MAX_FRAME - HEADER_LEN - TAG_LEN];
    let wire = a
        .send_record(&payload, Protection::MacOnly)
        .expect("send at cap");
    write_frame(&mut c, &wire).expect("write the full record");
    let got = read_frame(&mut s).expect("read the full record");
    assert_eq!(got.len(), MAX_FRAME);
    match dispatch_buffer(&mut b, &mut budgets, &got, None::<&mut TcpStream>).expect("accept") {
        ConnEvent::Data(p) => assert_eq!(p, payload),
        other => panic!("expected data, got {other:?}"),
    }
}

/// A length prefix one past the cap is refused before any body read; the
/// stream stays aligned (the prefix was consumed, no body was promised) and
/// a following record reads normally.
#[test]
fn over_cap_prefix_is_refused_and_the_stream_stays_aligned() {
    let (mut a, mut b) = pair();
    let (mut c, mut s) = socketpair();
    c.write_all(&(MAX_FRAME as u32 + 1).to_le_bytes())
        .expect("write over-cap prefix");
    c.flush().expect("flush");
    let err = read_frame(&mut s).expect_err("over-cap prefix refused");
    assert!(
        matches!(err, t3s_transport::link::LinkError::FrameTooLarge { .. }),
        "got {err:?}"
    );
    // Aligned: a real record still reads whole.
    let wire = a
        .send_record(b"aligned", Protection::MacOnly)
        .expect("send");
    write_frame(&mut c, &wire).expect("write");
    let got = read_frame(&mut s).expect("read after the refusal");
    assert_eq!(got, wire);
    b.recv_record(&got).expect("accept");
}

// ---------------------------------------------------------------------------
// 6. Small shapes the guards must treat as ordinary records.
// ---------------------------------------------------------------------------

/// A zero-length data payload is a legal record: it consumes its slot and
/// its 16-byte tag slice, delivers an empty payload, and keeps the stream
/// punctual (an attacker-chosen shape in the sense that it must NOT be a
/// special case the guard treats differently from any other record).
#[test]
fn zero_length_data_record_is_legal_and_punctual() {
    let (mut a, mut b) = pair();
    let w0 = a.send_record(b"", Protection::MacOnly).expect("send empty");
    let (frame, _) = decode_frame(&w0).expect("decode");
    assert_eq!(frame.payload.len(), 0);
    assert_eq!(frame.seq, 0);
    b.recv_record(&w0).expect("accept empty");
    assert_eq!(b.total_accepted(), 1);
    let w1 = a.send_record(b"next", Protection::Otp).expect("send next");
    assert_eq!(b.recv_record(&w1).expect("accept next"), b"next");
    // The empty record consumed no OTP bytes (nothing to mask).
    assert_eq!(b.ledger_state().recv_otp_offset, 4);
}

/// A resync frame that fails its checks must cost a strike DURING the
/// reconnect exchange too, not abort the exchange: the dispatcher treats
/// the same frames as strikes, and a hostile injection must not be able to
/// stall the one flow that repairs a desync (only our own tagpad
/// exhaustion is fatal there, the honest halt-and-resync condition).
#[test]
fn reconnect_survives_a_garbage_resync_frame() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::default();
    let (mut c, mut s) = socketpair();
    let handle = std::thread::spawn(move || {
        let report = reconnect(&mut a, &mut budgets, &mut c).expect("reconnect completes");
        (report, budgets)
    });
    // The peer's genuine resync request arrives first.
    let req = read_frame(&mut s).expect("read the req");
    let (frame, _) = decode_frame(&req).expect("the req decodes");
    assert_eq!(frame.frame_type, FrameType::ResyncReq);
    let req_id = u32::from_le_bytes(frame.payload[0..4].try_into().expect("4"));
    // A hostile resync-shaped frame that fails STRICT PARSING (a wrong
    // payload length) costs a strike and no state, and the exchange keeps
    // going. v1 note: this is the strike-CHEAP shape. A frame that fails
    // LATER, at the audit-tag verify, also costs a strike but burns the
    // peer-audit slice (burn-on-fail is the one-time discipline), which
    // desyncs the audit pairing until re-establishment, on v0 exactly as
    // on v1 (the v0 shape here reached the strike through the per-frame
    // wrong-stream check that v1 made structurally unreachable).
    let evil = {
        let frame = Frame {
            frame_type: FrameType::ResyncReq,
            tier: t3s_transport::wire::TIER_FEDERATED,
            flags: 0,
            epoch: 0,
            seq: 0,
            payload: vec![0u8; STATE_BLOCK_LEN + 4],
        };
        encode_frame(&frame, &Tag([7u8; 16]))
    };
    write_frame(&mut s, &evil).expect("write the hostile frame");
    // The honest ack (signed with the responder's audit pad) completes the
    // exchange.
    let ack = t3s_transport::encode_resync_ack(&mut b, req_id).expect("ack");
    write_frame(&mut s, &ack).expect("write the ack");
    let (report, budgets) = handle.join().expect("reconnect thread");
    assert_eq!(report.req_id, req_id);
    assert!(!report.aligned, "nothing to align: b never sent");
    assert_eq!(
        budgets.bad_frames(),
        1,
        "the hostile frame cost exactly one strike"
    );
}

/// THE R-11 RESIDUAL, SHARPENED AND PINNED. A peer whose software LIES in
/// an audit-MAC'd resync claim (a compromised or buggy endpoint; a wire
/// attacker cannot produce the audit MAC) can move our OTP pointer past
/// its own true position. The tagpad direction then fails LOUDLY (the
/// punctual gate), but the OTP direction has no such check: a later
/// record's tag verifies, the open consumes the WRONG pad region, and the
/// payload is delivered as garbage with no error. This test pins today's
/// trust boundary so the residual is visible in code, not just in the
/// readiness ledger; if the hardening proposed in the findings report
/// lands (an application-level gap policy or an OTP pointer echo), this
/// test changes with it.
#[test]
fn lying_peer_otp_claim_misopens_later_records() {
    let (mut a, mut b) = pair();
    // The lie: b claims one record sent sealing 20 OTP bytes beyond its
    // true state. The claim is internally CONSISTENT (one record may
    // carry up to the payload cap), so the construction bound accepts it.
    let claim = LedgerState {
        send_total: 1,
        send_otp_offset: 84,
        recv_total: 0,
        recv_otp_offset: 0,
    };
    let req = poisoned_resync_req(&mut b, 5, claim);
    let report = handle_resync(&mut a, &req).expect("the consistent lie is accepted");
    assert!(report.aligned);
    assert_eq!(
        a.total_accepted(),
        1,
        "the guard moved to the claimed count"
    );

    // b's honest traffic: two OTP records. The first is displaced by the
    // lie (a now expects seq 1), rejected non-punctually, no OTP opened.
    let p0 = b.send_record(&[0x11; 8], Protection::Otp).expect("send 0");
    let _ = a
        .recv_record(&p0)
        .expect_err("seq 0 is non-punctual after the lie");
    // The second: tag verifies (tagpad aligned), OTP opens at the WRONG
    // region, garbage is delivered with no error.
    let p1 = b.send_record(&[0x22; 8], Protection::Otp).expect("send 1");
    let back = a.recv_record(&p1).expect("the record is ACCEPTED");
    assert_ne!(
        back, [0x22; 8],
        "the payload opened against the wrong pad region: silent mis-delivery"
    );
    // The counters show nothing: both sides advanced in lockstep.
    assert_eq!(a.total_accepted(), b.total_sent());
}
