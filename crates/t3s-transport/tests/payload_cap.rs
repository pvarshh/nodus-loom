//! Review-crypto regression: an oversized `send_record` must be refused
//! BEFORE consuming the message slot or any pad. The old code consumed the
//! slot, sealed the OTP, and signed before any length check — a payload over
//! the wire v0 record cap burned a message slot, OTP pad, and tag pad on a
//! frame every peer must reject (the header's u16 pay_len cannot describe
//! it; the link's 64 KiB cap refuses the rest), desyncing the session into a
//! resync.

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::link::MAX_FRAME;
use t3s_transport::session::{Protection, Session, SessionError, Side};
use t3s_transport::wire::{HEADER_LEN, TAG_LEN};

fn fresh_session() -> Session {
    let bytes: Vec<u8> = (0..8192).map(|i| (i * 7 % 251) as u8).collect();
    let carve = SessionCarve::carve(
        PadStream::new(StreamId([2; 16]), bytes.into_boxed_slice()),
        CarveLayout::DEFAULT,
    )
    .expect("carve");
    Session::from_carve(carve, 16, 0, Side::Initiator).expect("session")
}

#[test]
fn oversized_payload_is_refused_before_any_consumption() {
    let mut a = fresh_session();
    let max_payload = MAX_FRAME - HEADER_LEN - TAG_LEN;
    let oversized = vec![0u8; max_payload + 1];
    let err = a.send_record(&oversized, Protection::Otp).unwrap_err();
    assert!(
        matches!(err, SessionError::PayloadTooLong { got, max } if got == max_payload + 1 && max == max_payload),
        "expected PayloadTooLong, got {err:?}"
    );
    assert_eq!(
        a.total_sent(),
        0,
        "a refused send must not consume a message slot"
    );
    // Exactly at the cap still works, and the session keeps working.
    let at_cap = vec![0u8; max_payload];
    let wire = a
        .send_record(&at_cap, Protection::MacOnly)
        .expect("send at cap");
    assert_eq!(wire.len(), HEADER_LEN + max_payload + TAG_LEN);
    assert_eq!(a.total_sent(), 1);
    let follow = a
        .send_record(b"still alive", Protection::MacOnly)
        .expect("follow-up send");
    assert_eq!(a.total_sent(), 2);
    let _ = follow;
}
