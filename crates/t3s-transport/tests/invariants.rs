//! Property tests mirroring the TLC-verified PadTapeRatchet invariants
//! (`proofs/tla-protocol/PROOF-STATUS.md` spec 1) at the byte-transport
//! level, plus wire-format tamper tests. Deterministic xorshift inputs —
//! these are protocol-discipline tests, not entropy tests.

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::session::{GuardError, Protection, Session, SessionError, Side};
use t3s_transport::wire::{decode_frame, encode_frame, TIER_FEDERATED};

const MSGS_PER_EPOCH: u32 = 4;
const EPOCHS: usize = 4;
const STREAM: StreamId = StreamId([7; 16]);

fn layout() -> CarveLayout {
    let tagpad = 32 + (MSGS_PER_EPOCH as usize) * EPOCHS * 16;
    CarveLayout {
        tagpad_send: tagpad,
        tagpad_recv: tagpad,
        otp_allowance: 4096,
        prep: 0,
        audit_pad: 64,
    }
}

/// Identical delivered pad bytes for both endpoints (a deterministic
/// stand-in for the delivery's product).
fn delivered_pad(seed: u8) -> PadStream {
    let bytes: Vec<u8> = (0..layout().total())
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed ^ 0x5a))
        .collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn session_pair() -> (Session, Session) {
    let a = Session::from_carve(
        SessionCarve::carve(delivered_pad(11), layout()).expect("carve a"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        Side::Initiator,
    )
    .expect("session a");
    let b = Session::from_carve(
        SessionCarve::carve(delivered_pad(11), layout()).expect("carve b"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        Side::Responder,
    )
    .expect("session b");
    (a, b)
}

/// Deterministic xorshift for test inputs only.
struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// NO-REUSE (TLC 1.2 NoPadReuse / 1.3 NoCarveOverlap) + SendPrefix (1.7):
/// under randomized sending across several epochs, every record carries a
/// distinct one-time tag, epochs advance contiguously, and every payload
/// round-trips with OTP pointers in lockstep.
#[test]
fn no_reuse_under_random_sending() {
    let (mut a, mut b) = session_pair();
    let mut rng = Xs(0xC0FFEE);
    let mut tags_seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    let mut otp_used = 0usize;
    for epoch in 0..3u32 {
        for i in 0..MSGS_PER_EPOCH {
            let len = 1 + (rng.next() % 64) as usize;
            let payload: Vec<u8> = (0..len).map(|j| (i as u8).wrapping_add(j as u8)).collect();
            let protect = if rng.next() & 1 == 0 {
                Protection::Otp
            } else {
                Protection::MacOnly
            };
            let wire = a
                .send_record(&payload, protect)
                .expect("send within window");
            let (frame, tag) = decode_frame(&wire).expect("our own frame decodes");
            assert!(
                tags_seen.insert(tag.0),
                "a one-time tag pad was reused (epoch {epoch}, slot {i})"
            );
            assert_eq!(frame.epoch, epoch);
            assert_eq!(frame.seq, epoch * MSGS_PER_EPOCH + i);
            let back = b.recv_record(&wire).expect("accept");
            assert_eq!(back, payload);
            if protect == Protection::Otp {
                otp_used += len;
            }
        }
        a.advance_epoch().expect("sender advance");
        // The receiver auto-advanced at its boundary (punctual accepts).
        assert_eq!(b.recv_epoch(), epoch + 1);
    }
    assert_eq!(a.total_sent(), 3 * MSGS_PER_EPOCH);
    assert_eq!(b.total_accepted(), 3 * MSGS_PER_EPOCH);
    assert_eq!(a.send_epoch(), 3);
    assert_eq!(b.recv_epoch(), 3);
    assert!(
        otp_used > 0,
        "the randomized run must have exercised the OTP path"
    );
}

/// REPLAY-IMPOSSIBLE (TLC 1.4 NoDoubleAccept / 1.6 AcceptPrefix) +
/// PunctualTape (1.10): replay, reorder, gaps, and stale epochs are all
/// rejected; only punctual accepts move the receiver's state.
#[test]
fn replay_and_reorder_are_rejected() {
    let (mut a, mut b) = session_pair();
    let wires: Vec<Vec<u8>> = (0..4)
        .map(|i| {
            a.send_record(&[i as u8; 8], Protection::MacOnly)
                .expect("send")
        })
        .collect();

    // Reorder: record 1 arrives before record 0 — rejected, nothing accepted.
    assert!(matches!(
        b.recv_record(&wires[1]),
        Err(SessionError::Guard(GuardError::NotPunctual { .. }))
    ));
    assert_eq!(b.total_accepted(), 0);

    // In order, with replays interleaved:
    b.recv_record(&wires[0]).expect("accept 0");
    assert!(matches!(
        b.recv_record(&wires[0]),
        Err(SessionError::Guard(GuardError::NotPunctual {
            expected: 1,
            ..
        }))
    ));
    assert!(matches!(
        b.recv_record(&wires[2]),
        Err(SessionError::Guard(GuardError::NotPunctual { .. }))
    ));
    b.recv_record(&wires[1]).expect("accept 1");
    b.recv_record(&wires[2]).expect("accept 2");
    b.recv_record(&wires[3]).expect("accept 3");
    assert!(
        matches!(b.recv_record(&wires[3]), Err(SessionError::Guard(_))),
        "a replay after completion is rejected (stale epoch or non-punctual)"
    );

    // A forged frame with a future epoch is rejected by the guard before any
    // MAC work (the label gate is the outer check).
    let (mut forged, tag) = decode_frame(&wires[0]).expect("decode own frame");
    forged.epoch = 9;
    let forged_wire = encode_frame(&forged, &tag);
    assert!(matches!(
        b.recv_record(&forged_wire),
        Err(SessionError::Guard(GuardError::StaleEpoch { got: 9, .. }))
    ));
}

/// Tampered payload ⟹ MAC failure. Burn-on-fail semantics: the receiver's
/// pad slice for that slot is consumed exactly as if the tag had verified,
/// so pad parity across endpoints is preserved; the record is NOT delivered,
/// and both sides continue from the next sequence — a MAC failure behaves
/// like a lost record (resync/retransmit territory, never a pad rewind).
#[test]
fn tampered_payload_fails_mac_and_burns_in_parity() {
    let (mut a, mut b) = session_pair();
    let wire = a
        .send_record(b"tamper me", Protection::MacOnly)
        .expect("send");
    let mut corrupted = wire.clone();
    let last_payload_byte = corrupted.len() - 1 - 16; // last byte before the tag
    corrupted[last_payload_byte] ^= 0x01;
    assert!(matches!(
        b.recv_record(&corrupted),
        Err(SessionError::BadTag { seq: 0, .. })
    ));
    // The slot burned on BOTH sides (sender signed it, receiver verified it).
    assert_eq!(a.total_sent(), 1);
    assert_eq!(
        b.total_accepted(),
        1,
        "burn-on-fail advanced the receiver's expected slot"
    );
    // The next honest record flows from seq 1 on both sides.
    let w = a.send_record(b"after", Protection::MacOnly).expect("send");
    b.recv_record(&w).expect("accept after failed MAC");
    assert_eq!(a.total_sent(), 2);
    assert_eq!(b.total_accepted(), 2);
}

/// EpochContiguous (1.8) + the epoch-coupled send guard (1.9
/// EpochLabelMatchesPointers): a sender cannot race into the next epoch's
/// material under a lagging label, and advance requires BOTH directions
/// fully consumed.
#[test]
fn epoch_advance_requires_full_consumption() {
    let (mut a, mut b) = session_pair();
    let wires: Vec<Vec<u8>> = (0..MSGS_PER_EPOCH - 1)
        .map(|_| a.send_record(b"x", Protection::MacOnly).expect("send"))
        .collect();
    // Sender's window not yet full: advance refused regardless.
    assert!(matches!(
        a.advance_epoch(),
        Err(SessionError::Guard(GuardError::IncompleteEpoch {
            epoch: 0,
            ..
        }))
    ));
    // Send the last slot; the sender's window is now full.
    let last = a.send_record(b"y", Protection::MacOnly).expect("send");
    // THE TLC-CAUGHT HOLE, closed: a further send is refused — no
    // next-epoch consumption under the lagging label.
    assert!(matches!(
        a.send_record(b"z", Protection::MacOnly),
        Err(SessionError::Guard(GuardError::EpochWindowFull {
            epoch: 0,
            ..
        }))
    ));
    assert_eq!(
        a.send_epoch(),
        0,
        "the label must not have silently advanced"
    );
    // The receiver catches up and auto-advances at its boundary; the sender
    // advances explicitly. Labels move contiguously on both sides.
    for w in wires.iter().chain(std::iter::once(&last)) {
        b.recv_record(w).expect("accept");
    }
    assert_eq!(a.advance_epoch().expect("sender advance"), 1);
    assert_eq!(b.recv_epoch(), 1, "receiver auto-advanced at the boundary");
    let w = a
        .send_record(b"epoch 1", Protection::MacOnly)
        .expect("send in epoch 1");
    let (frame, _) = decode_frame(&w).unwrap();
    assert_eq!(frame.epoch, 1, "label advanced contiguously");
    assert_eq!(frame.seq, MSGS_PER_EPOCH);
    b.recv_record(&w).expect("accept in epoch 1");
}

/// Resync from ledger state: the receiver several records behind aligns
/// FORWARD to the peer's count, burns exactly the gap, and the counters
/// converge (ResyncConverges' safety form). Never rewinds.
#[test]
fn resync_converges_from_lost_records() {
    let (mut a, mut b) = session_pair();
    let mut wires = Vec::new();
    for i in 0..3 {
        wires.push(
            a.send_record(&[i as u8; 4], Protection::MacOnly)
                .expect("send"),
        );
    }
    // Receiver got only the first two; the third was lost in flight.
    for w in &wires[..2] {
        b.recv_record(w).expect("accept");
    }
    let (burned_tag, burned_otp) = b.resync_to_peer(a.total_sent(), 0).expect("resync");
    assert_eq!(burned_tag, 16, "exactly one lost message's pad burned");
    assert_eq!(burned_otp, 0, "MAC-only traffic burns no OTP");
    assert_eq!(b.total_accepted(), a.total_sent());
    assert_eq!(b.recv_epoch(), a.send_epoch());
    // Resync never rewinds: asking for an earlier state is a no-op.
    let (burned_again, _) = b.resync_to_peer(1, 0).expect("resync backward is a no-op");
    assert_eq!(burned_again, 0);
    assert_eq!(b.total_accepted(), 3);
    // Traffic continues from the aligned state: the sender's last epoch-0
    // slot lands punctually.
    let w = a
        .send_record(b"after resync", Protection::MacOnly)
        .expect("send");
    b.recv_record(&w).expect("accept after resync");
    assert_eq!(a.total_sent(), 4);
    assert_eq!(b.total_accepted(), 4);
}

/// OTP-protected payloads round-trip byte-exactly (the encryptor's
/// invariant at the session level, across the wire).
#[test]
fn otp_payloads_roundtrip_across_the_wire() {
    let (mut a, mut b) = session_pair();
    for i in 0..3u32 {
        let payload: Vec<u8> = (0..40)
            .map(|j| (i as u8).wrapping_mul(j as u8 + 1).wrapping_add(1))
            .collect();
        let wire = a.send_record(&payload, Protection::Otp).expect("send");
        // The wire bytes must NOT contain the plaintext.
        assert!(!wire
            .windows(payload.len().min(8))
            .any(|w| w == &payload[..payload.len().min(8)]));
        let back = b.recv_record(&wire).expect("accept");
        assert_eq!(back, payload);
    }
}
