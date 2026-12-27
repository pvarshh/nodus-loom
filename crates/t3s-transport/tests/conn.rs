//! Connection-layer tests over real localhost TCP: the reconnect flow
//! (resync from ledger state), the DoS budgets, tier announces, and the
//! drop-a-frame loss drill the demo replays.
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::conn::{
    dispatch_buffer, reconnect, send_data, Budgets, ConnError, ConnEvent, LinkGuard,
};
use t3s_transport::link::read_frame;
use t3s_transport::session::{Protection, Session, Side};
use t3s_transport::wire::TIER_FEDERATED;

const MPE: u32 = 4;
const STREAM: StreamId = StreamId([0xC1; 16]);

fn layout() -> CarveLayout {
    // 32-byte keys + 8 epochs × 4 msgs × 16 B per direction; OTP 1 KiB.
    CarveLayout {
        tagpad_send: 32 + 8 * MPE as usize * 16,
        tagpad_recv: 32 + 8 * MPE as usize * 16,
        otp_allowance: 1024,
        prep: 0,
        audit_pad: 1024,
    }
}

fn delivered_pad(seed: u8) -> PadStream {
    let bytes: Vec<u8> = (0..layout().total())
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(0x71))
        .collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn pair() -> (Session, Session) {
    let mk = |side| {
        Session::from_carve(
            SessionCarve::carve(delivered_pad(21), layout()).expect("carve"),
            MPE,
            TIER_FEDERATED,
            side,
        )
        .expect("session")
    };
    (mk(Side::Initiator), mk(Side::Responder))
}

/// A localhost socketpair.
fn socketpair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let addr = l.local_addr().expect("addr");
    let client = TcpStream::connect(addr).expect("connect");
    let (server, _) = l.accept().expect("accept");
    (client, server)
}

/// The receiver side of one exchange: read a frame, dispatch it (resync
/// requests are acked automatically by the dispatcher).
fn pump(session: &mut Session, budgets: &mut Budgets, stream: &mut TcpStream) -> ConnEvent {
    let buf = read_frame(stream).expect("read frame");
    match dispatch_buffer(session, budgets, &buf, Some(stream)) {
        Ok(ev) => ev,
        Err(e) => panic!("dispatch failed: {e}"),
    }
}

/// RECONNECT-FROM-LEDGER-STATE: the sender runs ahead (the receiver lost
/// records), the link dies, a fresh stream is established, and BOTH sides
/// run the resync exchange over it — the receiver aligns forward, burning
/// the gap, and traffic resumes punctually on the new link.
#[test]
fn reconnect_resyncs_from_ledger_state_over_tcp() {
    let (mut a, mut b) = pair();
    let mut budgets_a = Budgets::default();
    let mut budgets_b = Budgets::default();

    // Phase 1: three records over the first link; the receiver loses the
    // last one (it never dispatches frame 2).
    let (mut c1, mut s1) = socketpair();
    for i in 0..3 {
        send_data(&mut a, &mut c1, &[i as u8; 8], Protection::MacOnly).expect("send");
    }
    pump(&mut b, &mut budgets_b, &mut s1); // 0
    pump(&mut b, &mut budgets_b, &mut s1); // 1
    let lost = read_frame(&mut s1).expect("read (then discard) frame 2");
    drop(lost);
    assert_eq!(b.total_accepted(), 2);

    // The link dies; a fresh stream is established.
    drop(c1);
    drop(s1);
    let (mut c2, mut s2) = socketpair();

    // Both sides run the exchange CONCURRENTLY (each blocks until the
    // peer's ack lands, so the two calls must overlap): the acks cross and
    // the idempotent exchange converges either way.
    let (_rep_a, rep_b, mut b, mut budgets_b, mut s2) = {
        let handle = std::thread::spawn(move || {
            let rep = reconnect(&mut b, &mut budgets_b, &mut s2);
            (b, budgets_b, s2, rep)
        });
        let ra = reconnect(&mut a, &mut budgets_a, &mut c2).expect("a resyncs");
        let (b_back, budgets_back, s2_back, rep) = handle.join().expect("b thread");
        (ra, rep.expect("b resyncs"), b_back, budgets_back, s2_back)
    };
    assert!(rep_b.aligned, "b was behind and aligned forward");
    assert_eq!(
        rep_b.burned_tagpad, 16,
        "exactly the lost record's pad burned"
    );
    assert_eq!(rep_b.peer.send_total, 3);
    assert_eq!(b.total_accepted(), a.total_sent(), "counters converged");
    assert_eq!(b.recv_epoch(), a.send_epoch());

    // Traffic resumes punctually on the new link.
    send_data(&mut a, &mut c2, &[0xEE; 8], Protection::Otp).expect("send after resync");
    match pump(&mut b, &mut budgets_b, &mut s2) {
        ConnEvent::Data(p) => assert_eq!(p, vec![0xEE; 8]),
        other => panic!("expected data, got {other:?}"),
    }
    // The lost record stays lost — nothing re-delivered it.
    assert_eq!(b.total_accepted(), 4);
    assert_eq!(a.total_sent(), 4);
}

/// DoS budget: garbage frames spend strikes; when the budget is out the
/// link is declared dead and further dispatch refuses.
#[test]
fn bad_frame_budget_tears_the_link_down() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::new(LinkGuard {
        max_bad_frames: 3,
        max_resyncs: 16,
    });
    let (mut c, mut s) = socketpair();

    // One honest record first.
    send_data(&mut a, &mut c, &[1; 4], Protection::MacOnly).expect("send");
    let _ = pump(&mut b, &mut budgets, &mut s);

    // Garbage frames (bad magic) — strikes 1..=3 are survivable errors.
    // The garbage goes through the PEER's end (c); s is the receiver.
    for strike in 1..=3 {
        c.write_all(&[0x05, 0x00, 0x00, 0x00, 9, 9, 9, 9, 9])
            .expect("write garbage");
        c.flush().expect("flush");
        let buf = {
            // read_frame on the receiver thread stand-in: read the bogus
            // length-prefixed blob and dispatch it.
            let mut lenb = [0u8; 4];
            use std::io::Read as _;
            s.read_exact(&mut lenb).unwrap();
            let len = u32::from_le_bytes(lenb) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            let mut all = lenb.to_vec();
            all.extend_from_slice(&body);
            all
        };
        let err = dispatch_buffer(&mut b, &mut budgets, &buf, None::<&mut TcpStream>)
            .expect_err("garbage must be rejected");
        assert!(
            matches!(err, ConnError::BadFrame { strikes, budget: 3 } if strikes == strike),
            "got {err:?}"
        );
    }
    // The fourth strike kills the link (no read needed — the dispatch is
    // fed the garbage directly).
    let _ = c.write_all(&[0x05, 0x00, 0x00, 0x00, 9, 9, 9, 9, 9]);
    let err = dispatch_buffer(&mut b, &mut budgets, &[9; 9], None::<&mut TcpStream>)
        .expect_err("budget out");
    assert!(
        matches!(err, ConnError::BudgetExhausted { bad_frames: 4, .. }),
        "got {err:?}"
    );
    assert!(budgets.is_dead());
    // A dead link refuses everything, even honest frames.
    let honest = a.send_record(&[2; 4], Protection::MacOnly).expect("send");
    let err = dispatch_buffer(&mut b, &mut budgets, &honest, None::<&mut TcpStream>)
        .expect_err("dead link");
    assert!(matches!(err, ConnError::BudgetExhausted { .. }));
}

/// Tier announce: a downgrade is loud and applied; an upgrade is refused.
#[test]
fn tier_announce_downgrades_loudly_refuses_upgrades() {
    let (mut a, mut b) = pair();
    let mut budgets_b = Budgets::default();
    let (mut c, mut s) = socketpair();
    assert_eq!(a.tier(), TIER_FEDERATED);

    // DOWNGRADE federated (1) → interim-T2 (3): announced, applied on both.
    let wire = a.announce_tier(3).expect("downgrade announce");
    t3s_transport::link::write_frame(&mut c, &wire).expect("write announce");
    let ev = pump(&mut b, &mut budgets_b, &mut s);
    assert!(
        matches!(
            ev,
            ConnEvent::TierChanged {
                from: TIER_FEDERATED,
                to: 3
            }
        ),
        "got {ev:?}"
    );
    assert_eq!(b.tier(), 3, "the label moved loudly");
    assert_eq!(
        a.tier(),
        3,
        "the sender's own label moved when it announced"
    );

    // Upgrade refused on both sides.
    assert!(matches!(
        a.announce_tier(1),
        Err(t3s_transport::SessionError::TierNotADowngrade { got: 1, current: 3 })
    ));
    // The slot discipline still holds: the announce consumed a real slot.
    assert_eq!(a.total_sent(), 1);
    assert_eq!(b.total_accepted(), 1);
}

/// The resync budget: a peer hammering resync exchanges exhausts its
/// budget and the link dies (each exchange costs real audit-pad bytes).
#[test]
fn resync_budget_bounds_the_exchange() {
    let (mut a, mut b) = pair();
    let mut budgets = Budgets::new(LinkGuard {
        max_bad_frames: 64,
        max_resyncs: 2,
    });
    let (_c, _s) = socketpair();

    // First two exchanges are fine (a req each; no peer reply needed for
    // the budget to move — handle counts the frame).
    for i in 1..=2u32 {
        let req = t3s_transport::encode_resync_req(&mut a, i).expect("req");
        dispatch_buffer(&mut b, &mut budgets, &req, None::<&mut TcpStream>)
            .expect("exchange 1 and 2 fine");
    }
    // The third exchange exceeds max_resyncs = 2 → link dead.
    let req3 = t3s_transport::encode_resync_req(&mut a, 3).expect("req");
    let err = dispatch_buffer(&mut b, &mut budgets, &req3, None::<&mut TcpStream>)
        .expect_err("budget out");
    assert!(
        matches!(err, ConnError::BudgetExhausted { resyncs: 3, .. }),
        "got {err:?}"
    );
}
