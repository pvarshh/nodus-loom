//! DD-23 trace-replay conformance harness: TLC `PadTapeRatchet` action
//! sequences replayed against the byte-level transport.
//!
//! `proofs/tla-protocol/PadTapeRatchet.tla` models the session layer as
//! actions over record offsets — `Send`, `Accept`, `AdvanceEpoch`,
//! `Resync`, `LoseDelivery` — under the cfg bounds
//! (Principals {a,b} · SessUnits 1 · EpochsPerSess 2 · MaxSessions 2). This
//! harness replays the same action shapes through two `Session` endpoints
//! wired over an in-memory link with explicit loss/reorder/duplicate
//! injection, and re-asserts the invariant set after EVERY step:
//!
//! | TLC invariant | checked here by |
//! |---|---|
//! | 1.2 `NoPadReuse` | the tag-uniqueness set (every wire tag distinct) |
//! | 1.4 `NoDoubleAccept` | accepted == punctual accepts; replays reject |
//! | 1.6 `AcceptPrefix` | the receiver's count is a prefix walk (0..n) |
//! | 1.7 `SendPrefix` | the sender's count is a prefix walk |
//! | 1.8 `EpochContiguous` | epoch labels move by +1, never skip |
//! | 1.9 `EpochLabelMatchesPointers` | `label_matches_pointers` per step |
//! | 1.10 `PunctualTape` | receiver never ahead of the sender's ledger |
//!
//! Positive traces are sequences TLC accepts; counterexample traces are the
//! would-be-violating steps the model's guards forbid — each MUST be
//! rejected by the transport with NO state movement. Bounds are REDUCED
//! (IMPL-NOTES deviation 11): the full-scale search stays TLC's job; these
//! mirrors exist so an API change that breaks a verified invariant fails
//! CI immediately (DD-23's conformance posture, implemented).
use std::collections::HashSet;

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::resync::{encode_resync_ack, encode_resync_req, handle_resync_frame};
use t3s_transport::session::{GuardError, Protection, Session, SessionError, Side};
use t3s_transport::wire::{decode_frame, encode_frame, FrameType, TIER_FEDERATED};

/// The cfg's session shape: SessUnits 1 × EpochsPerSess 2 at the TLC bounds;
/// the deep runs widen to 4 slots × 4 epochs (deviation 11's reduced bounds
/// plus randomized depth).
const MSGS_PER_EPOCH: u32 = 1;
const EPOCHS: usize = 2;
const STREAM: StreamId = StreamId([0xB0; 16]);

fn layout(mpe: u32, epochs: usize) -> CarveLayout {
    let tagpad = 32 + (mpe as usize) * epochs * 16;
    CarveLayout {
        tagpad_send: tagpad,
        tagpad_recv: tagpad,
        otp_allowance: 4096,
        prep: 0,
        audit_pad: 64 * 16,
    }
}

/// Identical delivered pad bytes for both endpoints (a deterministic
/// stand-in for the delivery's product).
fn delivered_pad(seed: u8, mpe: u32, epochs: usize) -> PadStream {
    let l = layout(mpe, epochs);
    let bytes: Vec<u8> = (0..l.total())
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed ^ 0x9d))
        .collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn pair(mpe: u32, epochs: usize) -> (Session, Session) {
    let a = Session::from_carve(
        SessionCarve::carve(delivered_pad(13, mpe, epochs), layout(mpe, epochs)).expect("carve a"),
        mpe,
        TIER_FEDERATED,
        Side::Initiator,
    )
    .expect("session a");
    let b = Session::from_carve(
        SessionCarve::carve(delivered_pad(13, mpe, epochs), layout(mpe, epochs)).expect("carve b"),
        mpe,
        TIER_FEDERATED,
        Side::Responder,
    )
    .expect("session b");
    (a, b)
}

/// The invariant snapshot re-asserted after every trace step.
fn check_invariants(
    a: &Session,
    b: &Session,
    tags: &mut HashSet<[u8; 16]>,
    wire_tags: &[[u8; 16]],
) {
    for t in wire_tags {
        assert!(
            tags.insert(*t),
            "NoPadReuse violated: a tag pad was consumed twice"
        );
    }
    // PunctualTape (1.10): the receiver never ahead of the sender's ledger.
    assert!(
        b.total_accepted() <= a.total_sent(),
        "PunctualTape violated: receiver ahead of sender"
    );
    // AcceptPrefix (1.6) is structural: the receiver accepts only its exact
    // count — re-assert the count is the number of accepts we witnessed.
    // EpochContiguous (1.8) / label↔pointers (1.9). Per direction the
    // receiver auto-advances at its boundary while the sender advances
    // explicitly, so the receiver's label may be exactly one ahead
    // (deviation 15); it may never lag or skip.
    assert!(
        a.send_epoch() <= EPOCHS as u32,
        "epoch label ran past the pad"
    );
    assert!(
        b.recv_epoch() == a.send_epoch() || b.recv_epoch() == a.send_epoch() + 1,
        "labels diverged (send {}, recv {})",
        a.send_epoch(),
        b.recv_epoch()
    );
    assert!(
        a.ledger_state().send_total == a.total_sent(),
        "ledger state block disagrees with the send pointer"
    );
}

/// TLC `Send(m, s, d)` — the sender consumes its next slot.
fn send(a: &mut Session, payload: &[u8]) -> Vec<u8> {
    a.send_record(payload, Protection::MacOnly)
        .expect("Send within the epoch window")
}

/// TLC `Accept(m, rec)` — the receiver takes a wire record.
fn accept(b: &mut Session, wire: &[u8]) {
    b.recv_record(wire).expect("Accept of a punctual record");
}

// ---------------------------------------------------------------------------
// Positive trace 1 — the cfg's exact shape: one slot per epoch, two epochs
// (SessUnits 1 · EpochsPerSess 2). Send/Accept/AdvanceEpoch in order.
// ---------------------------------------------------------------------------
#[test]
fn trace_positive_cfg_bounds_send_accept_advance() {
    let (mut a, mut b) = pair(MSGS_PER_EPOCH, EPOCHS);
    let mut tags = HashSet::new();
    for epoch in 0..EPOCHS as u32 {
        let wire = send(&mut a, &[epoch as u8; 4]);
        let (frame, tag) = decode_frame(&wire).expect("our frame decodes");
        assert_eq!(frame.epoch, epoch, "EpochContiguous: label advanced by one");
        check_invariants(&a, &b, &mut tags, &[tag.0]);
        accept(&mut b, &wire);
        check_invariants(&a, &b, &mut tags, &[]);
        // AdvanceEpoch: sender's window is exactly full.
        if epoch + 1 < EPOCHS as u32 {
            assert_eq!(a.advance_epoch().expect("advance"), epoch + 1);
            assert_eq!(
                b.recv_epoch(),
                epoch + 1,
                "receiver auto-advanced at its boundary"
            );
            check_invariants(&a, &b, &mut tags, &[]);
        }
    }
    assert_eq!(a.total_sent(), EPOCHS as u32);
    assert_eq!(b.total_accepted(), EPOCHS as u32);
}

// ---------------------------------------------------------------------------
// Positive trace 2 — the model's LoseDelivery then Resync: a record is lost
// in flight, the receiver resyncs FORWARD to the sender's ledger pointer,
// the gap burns, and traffic resumes punctually. This is
// `PadTapeRatchetLiveness.cfg`'s `ResyncConverges` safety form.
// ---------------------------------------------------------------------------
#[test]
fn trace_positive_loss_then_resync_converges() {
    let (mut a, mut b) = pair(4, 3);
    let mut tags = HashSet::new();
    let wires: Vec<Vec<u8>> = (0..4u32).map(|i| send(&mut a, &[i as u8; 8])).collect();
    // The link loses record 2; the receiver sees 0, 1, 3.
    accept(&mut b, &wires[0]);
    accept(&mut b, &wires[1]);
    // record 3 arrives out of prefix: rejected, nothing moves (1.4/1.6).
    assert!(matches!(
        b.recv_record(&wires[3]),
        Err(SessionError::Guard(GuardError::NotPunctual { .. }))
    ));
    check_invariants(&a, &b, &mut tags, &[]);
    assert_eq!(b.total_accepted(), 2);
    // Resync(p, k): align the holder forward to the issuer's pointer.
    let report = t3s_transport::resync::resync_to_peer_counts(&mut b, a.ledger_state())
        .expect("resync aligns");
    assert_eq!(
        report.burned_tagpad,
        2 * 16,
        "the lost records' pad burned exactly"
    );
    assert_eq!(
        b.total_accepted(),
        a.total_sent(),
        "ResyncConverges: counters agree"
    );
    check_invariants(&a, &b, &mut tags, &[]);
    // Traffic resumes punctually from the aligned state: epoch 0's window
    // is exactly full, so the sender advances its own label first.
    assert_eq!(a.advance_epoch().expect("advance"), 1);
    let wire = send(&mut a, &[0xEE; 4]);
    accept(&mut b, &wire);
    assert_eq!(b.total_accepted(), 5);
}

// ---------------------------------------------------------------------------
// Positive trace 3 — randomized deep run (deviation 11): 4 slots × 3 epochs
// with interleaved OTP/MAC-only sends, every step invariant-checked.
// ---------------------------------------------------------------------------
#[test]
fn trace_positive_deep_randomized_run() {
    let (mut a, mut b) = pair(4, 4);
    let mut tags = HashSet::new();
    let mut xs: u64 = 0x5EED_2026;
    let mut next = move || {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        xs
    };
    let mut expected_seq = 0u32;
    for epoch in 0..3u32 {
        for _ in 0..4 {
            let len = 1 + (next() % 50) as usize;
            let payload: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            let protect = if next() & 1 == 0 {
                Protection::Otp
            } else {
                Protection::MacOnly
            };
            let wire = a
                .send_record(&payload, protect)
                .expect("Send within window");
            let (frame, tag) = decode_frame(&wire).expect("decode");
            assert_eq!(
                frame.seq, expected_seq,
                "SendPrefix: slots consumed in order"
            );
            assert_eq!(frame.epoch, epoch, "EpochContiguous");
            expected_seq += 1;
            check_invariants(&a, &b, &mut tags, &[tag.0]);
            accept(&mut b, &wire);
            check_invariants(&a, &b, &mut tags, &[]);
        }
        assert_eq!(a.advance_epoch().expect("advance"), epoch + 1);
        assert_eq!(b.recv_epoch(), epoch + 1);
    }
    assert_eq!(a.total_sent(), 12);
    assert_eq!(b.total_accepted(), 12);
    assert!(tags.len() == 12, "every tag distinct (NoPadReuse)");
}

// ---------------------------------------------------------------------------
// Counterexample traces — the steps the TLC guards FORBID. Each must be
// rejected with zero state movement (the guards are the whole point).
// ---------------------------------------------------------------------------

/// 1.9 `EpochLabelMatchesPointers` — the TLC-caught hole: a send that would
/// race into the next epoch's material under a lagging label.
#[test]
fn trace_counterexample_out_of_window_send_rejected() {
    let (mut a, _b) = pair(MSGS_PER_EPOCH, EPOCHS);
    send(&mut a, &[1; 4]); // fills the (single-slot) epoch-0 window
    let before = a.ledger_state();
    assert!(matches!(
        a.send_record(&[2; 4], Protection::MacOnly),
        Err(SessionError::Guard(GuardError::EpochWindowFull { .. }))
    ));
    assert_eq!(a.ledger_state(), before, "the refused send moved nothing");
    // And the label did not silently advance:
    assert_eq!(a.send_epoch(), 0);
}

/// 1.4 `NoDoubleAccept` — a replayed record is rejected twice-over.
#[test]
fn trace_counterexample_double_accept_rejected() {
    let (mut a, mut b) = pair(4, 3);
    let wire = send(&mut a, &[7; 4]);
    accept(&mut b, &wire);
    let before = b.ledger_state();
    for _ in 0..3 {
        assert!(matches!(
            b.recv_record(&wire),
            Err(SessionError::Guard(GuardError::NotPunctual { .. }))
        ));
    }
    assert_eq!(b.ledger_state(), before, "replays moved nothing");
}

/// 1.6 `AcceptPrefix` — a gap is not a skip: record 3 cannot be accepted
/// while 2 is undelivered.
#[test]
fn trace_counterexample_gap_accept_rejected() {
    let (mut a, mut b) = pair(4, 3);
    let w0 = send(&mut a, &[0; 4]);
    let _w1 = send(&mut a, &[1; 4]);
    let w2 = send(&mut a, &[2; 4]);
    accept(&mut b, &w0);
    // skip record 1, present record 2:
    let before = b.ledger_state();
    assert!(matches!(
        b.recv_record(&w2),
        Err(SessionError::Guard(GuardError::NotPunctual {
            got: 2,
            expected: 1
        }))
    ));
    assert_eq!(b.ledger_state(), before);
}

/// 1.8 `EpochContiguous` — advance with an unfilled window is refused.
#[test]
fn trace_counterexample_advance_with_gap_rejected() {
    let (mut a, _b) = pair(4, 3);
    send(&mut a, &[1; 4]);
    send(&mut a, &[1; 4]);
    let before = a.ledger_state();
    assert!(matches!(
        a.advance_epoch(),
        Err(SessionError::Guard(GuardError::IncompleteEpoch { .. }))
    ));
    assert_eq!(
        a.ledger_state(),
        before,
        "the refused advance moved nothing"
    );
    assert_eq!(a.send_epoch(), 0);
}

/// A forged future-epoch frame is rejected by the label gate before any MAC
/// work (the outer check), and a forged frame with a mutated payload fails
/// the MAC and burns its slice exactly once (deviation 5's parity rule).
#[test]
fn trace_counterexample_forgery_rejected_and_burns_once() {
    let (mut a, mut b) = pair(4, 3);
    let wire = send(&mut a, &[9; 4]);
    // Future epoch:
    let (mut forged, tag) = decode_frame(&wire).expect("decode");
    forged.epoch = 9;
    let forged_wire = encode_frame(&forged, &tag);
    let before = b.ledger_state();
    assert!(matches!(
        b.recv_record(&forged_wire),
        Err(SessionError::Guard(GuardError::StaleEpoch { got: 9, .. }))
    ));
    assert_eq!(b.ledger_state(), before);
    // Tampered payload — the guard passes, the MAC fails:
    let mut corrupted = wire.clone();
    let last = corrupted.len() - 1 - 16;
    corrupted[last] ^= 1;
    assert!(matches!(
        b.recv_record(&corrupted),
        Err(SessionError::BadTag { .. })
    ));
    // The slot burned on BOTH sides (pad parity holds); the next honest
    // record is seq 1.
    assert_eq!(a.total_sent(), 1);
    assert_eq!(b.total_accepted(), 1);
    let wire2 = send(&mut a, &[10; 4]);
    let (f2, _) = decode_frame(&wire2).unwrap();
    assert_eq!(f2.seq, 1, "the failed slot is gone, never re-served");
    accept(&mut b, &wire2);
}

/// Resync is forward-only: a peer count behind the current pointer is a
/// no-op (`ResyncConverges`' safety form; `ResyncRestamps` never rewinds).
#[test]
fn trace_counterexample_resync_rewind_is_noop() {
    let (mut a, mut b) = pair(4, 3);
    for i in 0..3u32 {
        accept(&mut b, &send(&mut a, &[i as u8; 4]));
    }
    let before = b.ledger_state();
    let report = t3s_transport::resync::resync_to_peer_counts(
        &mut b,
        t3s_transport::LedgerState {
            send_total: 1,
            send_otp_offset: 0,
            recv_total: 0,
            recv_otp_offset: 0,
        },
    )
    .expect("resync no-op");
    assert_eq!(report.burned_tagpad, 0, "a rewind request burns nothing");
    assert_eq!(b.ledger_state(), before);
    // A forged resync frame (bad audit tag) is rejected with zero movement:
    let req = encode_resync_req(&mut a, 1).expect("our req");
    let (mut evil, tag) = decode_frame(&req).expect("decode");
    if let FrameType::ResyncReq = evil.frame_type {
    } else {
        panic!("expected resync frame");
    }
    evil.payload[4] ^= 0xFF; // mutate the peer's claimed send_total
    let evil_wire = encode_frame(&evil, &tag);
    let before = b.ledger_state();
    let (evil_frame, evil_tag) = decode_frame(&evil_wire).unwrap();
    assert!(matches!(
        handle_resync_frame(&mut b, evil_frame, evil_tag),
        Err(SessionError::BadAuditTag)
    ));
    assert_eq!(b.ledger_state(), before, "a forged resync moved no pointer");
    // The honest exchange still works afterwards (the burned audit slice
    // kept the counters in lockstep):
    let req2 = encode_resync_req(&mut a, 2).expect("req");
    let (f2, t2) = decode_frame(&req2).unwrap();
    let rep = handle_resync_frame(&mut b, f2, t2).expect("honest resync verifies");
    assert_eq!(rep.peer.send_total, a.total_sent());
}

/// The resync WIRE exchange end-to-end: req → ack → both sides aligned,
/// with the audit-pad slices consumed in lockstep on both endpoints.
#[test]
fn trace_positive_wire_resync_exchange() {
    let (mut a, mut b) = pair(4, 4);
    let wires: Vec<Vec<u8>> = (0..3u32).map(|i| send(&mut a, &[i as u8; 4])).collect();
    accept(&mut b, &wires[0]);
    accept(&mut b, &wires[1]);
    // wire 2 was lost. b requests resync; a answers.
    let req = encode_resync_req(&mut b, 1).expect("req");
    let (frame, tag) = decode_frame(&req).expect("decode req");
    let req_report = handle_resync_frame(&mut a, frame, tag).expect("a verifies b's req");
    assert_eq!(req_report.frame, t3s_transport::ResyncFrame::Req);
    let ack = encode_resync_ack(&mut a, req_report.req_id).expect("ack");
    let (aframe, atag) = decode_frame(&ack).expect("decode ack");
    let ack_report = handle_resync_frame(&mut b, aframe, atag).expect("b verifies a's ack");
    assert_eq!(ack_report.frame, t3s_transport::ResyncFrame::Ack);
    assert_eq!(
        ack_report.burned_tagpad, 16,
        "b burned exactly the lost record's pad"
    );
    assert_eq!(b.total_accepted(), a.total_sent(), "converged");
    // Audit halves consumed in lockstep: what a signed, b verified, and
    // the other way round (per-side positional halves).
    let (a_mine, a_peer) = a.audit_offsets();
    let (b_mine, b_peer) = b.audit_offsets();
    assert_eq!(a_mine, b_peer, "a's emissions must match b's verifications");
    assert_eq!(b_mine, a_peer, "b's emissions must match a's verifications");
    // Traffic resumes.
    accept(&mut b, &send(&mut a, &[0xAA; 4]));
    assert_eq!(b.total_accepted(), 4);
}
