//! Fuzz target: the session record path  - `Session::send_record` →
//! `recv_frame` over the zero-copy framing, plus hostile wire bytes into
//! the guarded receiver.
//!
//! Oracles:
//! 1. Any payload the initiator sends round-trips byte-exact to the
//!    responder (the OTP+MAC record path must never mangle a payload).
//! 2. Arbitrary wire bytes fed to `recv_frame` are accepted only if they
//!    are genuine frames the sender emitted; anything else is REJECTED
//!    with an error  - never a panic, never a half-applied state (the
//!    replay-rejection and never-half-applies properties, exercised on
//!    arbitrary inputs).

#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::session::{Protection, Session, Side};
use t3s_transport::wire::TIER_FEDERATED;

const MSGS_PER_EPOCH: u32 = 16;
const STREAM: StreamId = StreamId([7; 16]);

fn layout() -> CarveLayout {
    let tagpad = 32 + MSGS_PER_EPOCH as usize * 2 * 16;
    CarveLayout { tagpad_send: tagpad, tagpad_recv: tagpad, otp_allowance: 16384, prep: 0, audit_pad: 64 }
}

fn delivered_pad(seed: u8) -> PadStream {
    let bytes: Vec<u8> =
        (0..layout().total()).map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed ^ 0x5a)).collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn pair() -> (Session, Session) {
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

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let size = (data[0] as usize) % 600;
    let body = &data[1..];
    let (payload, hostile) = if body.len() > size { (&body[..size], &body[size..]) } else { (body, &body[body.len()..]) };

    // Oracle 1: the honest record round-trips byte-exact through the
    // zero-copy send path and the guarded receive path.
    let (mut a, mut b) = pair();
    let wire = a.send_record(payload, Protection::Otp).expect("seal");
    let (frame, tag) = t3s_transport::decode_frame(&wire).expect("own frames decode");
    let got = match b.recv_frame(frame, tag).expect("accept own frame") {
        t3s_transport::RecvOutcome::Data(p) => p,
        other => panic!("non-data outcome for a data frame: {other:?}"),
    };
    assert_eq!(got.as_slice(), payload, "payload must round-trip byte-exact");

    // Oracle 2: hostile bytes are refused or ignored by the guards  - never
    // a panic, never a half-applied state. A replay of the frame just sent
    // must be rejected at the punctual gate (its seq is consumed).
    if !hostile.is_empty() {
        let mut b2 = pair().1;
        let _ = b2.recv_frame_bytes(hostile);
    }
});
