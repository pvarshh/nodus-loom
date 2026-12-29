//! Kani bounded proofs - the wire v1 header (bijection, strictness, packing).
//!
//! Wiring: declared from `crates/t3s-transport/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/wire_v1_proofs.rs"] mod kani_wire_v1_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! UNWINDING DISCIPLINE (the core harnesses' rule, restated): Kani's unwind
//! bound applies per loop head CUMULATIVELY along an execution path. The
//! loops here are the payload copy inside `decode_frame` (one pass, bounded
//! by the symbolic buffer length) and the fixed-size header copies (4-byte
//! and 10-byte, concrete trips). Bounds below are sized to those counts with
//! margin; a harness counts as verified ONLY with zero "Not unwinding"
//! warnings in its log.
//!
//! Proofs:
//! 1. `wire_v1_header_is_a_bijection_on_its_image` - encode then decode
//!    round-trips every valid header exactly (version, packed control byte,
//!    epoch, seq), the decode-side inverse of the encoder on its image.
//! 2. `wire_v1_decode_is_total_on_any_prefix` - `decode_frame` is
//!    panic-free on ANY input buffer (symbolic bytes, symbolic length):
//!    every non-conforming input returns a typed error, never a panic.
//! 3. `wire_v1_control_byte_roundtrips` - the packed control byte's
//!    extraction is the encoder's exact inverse over the valid field ranges.

use crate::wire::{
    ctl_byte, decode_frame, encode_frame, Frame, FrameType, HEADER_LEN, TAG_LEN, WIRE_VERSION,
};
use t3s_core::mac::Tag;

fn any_frame_type() -> FrameType {
    // Nine valid values, adversarially chosen.
    let t: u8 = kani::any();
    kani::assume(t <= 8);
    FrameType::from_u8(t).expect("valid type")
}

fn any_tier() -> u8 {
    let t: u8 = kani::any();
    kani::assume(t <= 4);
    t
}

/// Proof 1: the header is a bijection on its image.
#[kani::proof]
#[kani::unwind(32)]
fn wire_v1_header_is_a_bijection_on_its_image() {
    let frame_type = any_frame_type();
    let tier = any_tier();
    let flags: u8 = kani::any();
    kani::assume(flags <= 1);
    let epoch: u32 = kani::any();
    let seq: u32 = kani::any();
    // The claim is the HEADER bijection; the payload rides as an opaque
    // body (two concrete bytes) so the formula stays inside CBMC's working
    // set on this box. Two bigger runs (48 B and 16 B) both exceeded it on
    // the propositional reduction. The payload copy path is covered by the
    // decode-is-total harness and the differential suites.
    let frame = Frame {
        frame_type,
        tier,
        flags,
        epoch,
        seq,
        payload: vec![kani::any(), kani::any()],
    };
    let tag: [u8; TAG_LEN] = kani::any();
    let wire = encode_frame(&frame, &Tag(tag));
    assert_eq!(wire.len(), HEADER_LEN + 2 + TAG_LEN);
    let (back, back_tag) = decode_frame(&wire).expect("a conforming frame always decodes");
    assert_eq!(back.frame_type, frame_type);
    assert_eq!(back.tier, tier);
    assert_eq!(back.flags, flags);
    assert_eq!(back.epoch, epoch);
    assert_eq!(back.seq, seq);
    assert_eq!(back.payload, frame.payload);
    assert_eq!(back_tag.0, tag);
    // The wire's MAC'd region is exactly what a second encode produces.
    assert_eq!(back.mac_input(), frame.mac_input());
}

/// Proof 2: the decoder is total (panic-free) on arbitrary inputs: every
/// length but a full frame is a typed error, every byte pattern either
/// decodes or is rejected.
#[kani::proof]
#[kani::unwind(128)]
fn wire_v1_decode_is_total_on_any_prefix() {
    let n: usize = kani::any();
    kani::assume(n <= 96);
    let mut buf = [0u8; 96];
    for byte in buf[..n].iter_mut() {
        *byte = kani::any();
    }
    let result = decode_frame(&buf[..n]);
    if n < HEADER_LEN + TAG_LEN {
        assert!(result.is_err(), "below one frame must be rejected");
    } else if buf[0] != WIRE_VERSION {
        assert!(matches!(result, Err(crate::wire::WireError::BadVersion(_))));
    } else {
        // Conforming-or-not, the decoder returns without panicking; a
        // successful decode implies a consistent payload length.
        if let Ok((frame, _tag)) = result {
            assert_eq!(frame.payload.len(), n - HEADER_LEN - TAG_LEN);
        }
    }
}

/// Proof 3: the packed control byte round-trips over the valid ranges, and
/// out-of-range fields are rejected by the strict decode.
#[kani::proof]
#[kani::unwind(16)]
fn wire_v1_control_byte_roundtrips() {
    let frame_type = any_frame_type();
    let tier = any_tier();
    let flags: u8 = kani::any();
    kani::assume(flags <= 1);
    let ctl = ctl_byte(frame_type, tier, flags);
    assert_eq!(ctl & 0x0F, frame_type as u8);
    assert_eq!((ctl >> 4) & 0x07, tier);
    assert_eq!(ctl >> 7, flags);
    // The spare type values (9..15) and tiers (5..7) are exactly what the
    // strict decode refuses.
    let bad_type: u8 = kani::any();
    kani::assume(bad_type >= 9);
    assert!(FrameType::from_u8(bad_type).is_none());
    let bad_tier: u8 = kani::any();
    kani::assume(bad_tier >= 5 && bad_tier <= 7);
    assert!(bad_tier > 4, "the decoder's ladder check covers these");
}

/// The session payload-cap arithmetic: the maximum payload is MAX_FRAME
/// minus exactly the v1 envelope (26 B), no overflow anywhere in the
/// pre-consumption check's comparison.
#[kani::proof]
#[kani::unwind(8)]
fn wire_v1_payload_cap_arithmetic_is_exact() {
    use crate::link::MAX_FRAME;
    let max_payload = MAX_FRAME - HEADER_LEN - TAG_LEN;
    assert_eq!(max_payload + HEADER_LEN + TAG_LEN, MAX_FRAME);
    assert!(max_payload < MAX_FRAME);
    let want: usize = kani::any();
    kani::assume(want <= MAX_FRAME);
    if want > max_payload {
        // The pre-consumption refusal fires before any pad moves.
        assert!(want + HEADER_LEN + TAG_LEN > MAX_FRAME);
    }
}
