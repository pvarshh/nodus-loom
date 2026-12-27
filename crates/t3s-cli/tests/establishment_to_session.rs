//! Review-crypto regression: the span contract's product must open as a
//! session. `mutual_finish` used to strand the established carves with EMPTY
//! tagpads — each proof's `SessionMac` moved the direction's whole remaining
//! tagpad out of the carve (`SessionCarve::session_mac` hands the stream to
//! the MAC) and erased it on drop — so `Session::from_carve` failed with
//! TagpadExhausted on the sessions `establish_pair` had just returned. The
//! establishment's own output was unusable, which is why the only end-to-end
//! flow (the CLI demo) skipped FINISH entirely and fell back to the
//! demo-only KSV check. The fix restores each proof MAC's tagpad into its
//! carve; this test pins the composition.

use t3s_core::carve::CarveLayout;
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::span::{EstablishmentSpan, RingSpan};
use t3s_tape::EndpointTag;
use t3s_transport::session::{Protection, Session, Side};

fn ep(name: u8) -> EndpointTag {
    EndpointTag([name; 8])
}

#[test]
fn established_carve_opens_as_a_working_session() {
    let total = CarveLayout::DEFAULT.total();
    let bytes: Vec<u8> = (0..2 * total).map(|i| (i * 17 % 251) as u8).collect();
    let mut span = RingSpan::new(
        PadStream::new(StreamId([1; 16]), bytes.clone().into_boxed_slice()),
        PadStream::new(StreamId([1; 16]), bytes.into_boxed_slice()),
        CarveLayout::DEFAULT,
    );
    let (sess_a, sess_b) = span.establish_pair(ep(1), ep(2)).expect("establish");
    // The regression: from_carve on the ESTABLISHED carves must succeed —
    // it failed with TagpadExhausted while mutual_finish stranded the
    // tagpads.
    let mut a = Session::from_carve(
        sess_a.carve,
        sess_a.label.msgs_per_epoch,
        0,
        Side::Initiator,
    )
    .expect("initiator session opens from the established carve");
    let mut b = Session::from_carve(
        sess_b.carve,
        sess_b.label.msgs_per_epoch,
        0,
        Side::Responder,
    )
    .expect("responder session opens from the established carve");
    // And the pair works end to end: both directions, OTP-protected.
    let wire = a
        .send_record(b"established and open", Protection::Otp)
        .expect("send a→b");
    let open = b.recv_record(&wire).expect("recv at b");
    assert_eq!(open, b"established and open");
    let wire_ba = b
        .send_record(b"ack from b", Protection::Otp)
        .expect("send b→a");
    let open_ba = a.recv_record(&wire_ba).expect("recv at a");
    assert_eq!(open_ba, b"ack from b");
}
