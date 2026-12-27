//! Review-crypto regression: a replayed establishment delivery must be
//! rejected WITHOUT consuming the next stride's tag + mask pads. The old
//! code consumed the pads first (tag take + mask XOR) and let the ledger's
//! late base check reject, so one replayed captured delivery burned the next
//! stride's pads and desynced the tape past repair — the transport's
//! RecvGuard discipline (reject without state movement) was missing on this
//! path. The fix adds the punctual pre-check before any consumption.

use t3s_establish::kdc::{
    endpoint_receive_share, KdcId, KdcNode, MaskedShare, TAPE_KEY_BYTES, TAPE_REQ_REGION,
};
use t3s_establish::source::DeterministicSource;
use t3s_establish::span::SpanError;
use t3s_tape::EndpointTag;

fn ep(name: u8) -> EndpointTag {
    EndpointTag([name; 8])
}

fn filled(byte: u8, len: usize) -> Vec<u8> {
    vec![byte; len]
}

#[test]
fn replayed_delivery_is_rejected_without_burning_pads() {
    let mut node = KdcNode::new(KdcId([7; 8]), Box::new(DeterministicSource::seeded(7)));
    let (mut tape, _envelope) = node
        .commission_tape(ep(1), TAPE_KEY_BYTES + TAPE_REQ_REGION + 4096)
        .expect("commission");
    let share = node
        .deliver_share(ep(1), &filled(0xAB, 48))
        .expect("deliver");
    // Honest receive: ledger-checked, pointer advances past the stride.
    let unmasked = endpoint_receive_share(&mut tape, &share).expect("receive");
    assert_eq!(unmasked, filled(0xAB, 48));
    let pointer_after_honest = tape.delivery_pads.next_offset();
    // Replay the SAME captured share: must be rejected as non-punctual
    // WITHOUT moving the pointer (the old code burned tag + mask pads here
    // and desynced the tape).
    let err = endpoint_receive_share(&mut tape, &share).unwrap_err();
    assert!(
        matches!(err, SpanError::NonPunctualDelivery { .. }),
        "replay must be rejected as non-punctual, got {err:?}"
    );
    assert_eq!(
        tape.delivery_pads.next_offset(),
        pointer_after_honest,
        "a rejected replay must consume nothing"
    );
    // And the NEXT honest delivery still verifies (no desync).
    let share2 = node
        .deliver_share(ep(1), &filled(0xCD, 48))
        .expect("deliver 2");
    let unmasked2 = endpoint_receive_share(&mut tape, &share2).expect("receive 2");
    assert_eq!(unmasked2, filled(0xCD, 48));
}

/// Keep the `MaskedShare` import honest (the replay exercises its fields).
#[test]
fn masked_share_shape_survives_the_roundtrip() {
    let mut node = KdcNode::new(KdcId([8; 8]), Box::new(DeterministicSource::seeded(8)));
    let (mut tape, _envelope) = node
        .commission_tape(ep(2), TAPE_KEY_BYTES + TAPE_REQ_REGION + 4096)
        .expect("commission");
    let share: MaskedShare = node
        .deliver_share(ep(2), &filled(0x11, 32))
        .expect("deliver");
    assert_eq!(share.masked.len(), 32);
    let unmasked = endpoint_receive_share(&mut tape, &share).expect("receive");
    assert_eq!(unmasked, filled(0x11, 32));
}
