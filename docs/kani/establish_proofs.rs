//! Kani bounded proofs — t3s-establish: the FINISH three-block wiring
//! (`finish_blocks`, RESE-28's F-2 fix).
//!
//! Wiring: declared from `crates/t3s-establish/src/kdc.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/establish_proofs.rs"] mod kani_finish_proofs;`
//! (a child of module `kdc`, so the private `finish_blocks` is reachable via
//! `super`). Ordinary builds and tests never compile this file.
//!
//! What F-2's fix must guarantee, and what is proven here:
//! * the FINISH MAC input is a fixed-width three-block encoding of
//!   (nonce, stream id, epoch0, msgs_per_epoch) — fixed widths make it
//!   injective with no length prefix. Proven: two different labels (or
//!   nonces) can never produce the same three blocks, so a wire-delivered
//!   label cannot be rewritten past a valid tag without changing the MAC
//!   input (forgery is then bounded by the Lean SU2 result n/q — that bound
//!   is outside a model checker's reach and is NOT claimed here).
//! * decode(encode(x)) = x at the block level: `from_be_bytes∘to_be_bytes`
//!   roundtrips exactly for the nonce and the stream-id block.
//! * the real sign→verify path roundtrips: `check_finish` accepts the
//!   `FinishProof` produced by `make_finish` for arbitrary key/pad material
//!   and arbitrary labels (unwind 832: six field multiplies x 128 steps = 768 cumulative trips on the multiply loop head).
#![allow(dead_code)]

use super::{check_finish, finish_blocks, make_finish};
use crate::span::EpochLabel;
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::field::FieldElem;
use t3s_core::mac::Direction;
use t3s_core::pad::{PadStream, StreamId};

/// Encoding injectivity + byte-exact roundtrip. No field multiply on this
/// path; the fills are <=16 bytes x 4 = 64 cumulative trips, so unwind 96 suffices.
#[kani::proof]
#[kani::unwind(96)]
fn finish_encoding_is_injective_and_byte_exact() {
    let mut nonce1 = [0u8; 16];
    for b in nonce1.iter_mut() {
        *b = kani::any();
    }
    let mut sid1 = [0u8; 16];
    for b in sid1.iter_mut() {
        *b = kani::any();
    }
    let e1: u32 = kani::any();
    let m1: u32 = kani::any();
    let label1 = EpochLabel { stream_id: StreamId(sid1), epoch0: e1, msgs_per_epoch: m1 };
    let blocks1 = finish_blocks(nonce1, &label1);

    // decode(encode(x)) = x: the nonce and stream-id blocks roundtrip exactly.
    assert!(FieldElem::from_be_bytes(&nonce1).to_be_bytes() == nonce1, "nonce byte roundtrip");
    assert!(blocks1[1].to_be_bytes() == sid1, "stream-id block roundtrip");

    // Tail packing injectivity: epoch0 and msgs_per_epoch ride in the fixed
    // low 8 bytes of block 2; distinct (epoch0, mpe) pairs cannot share it.
    let e2: u32 = kani::any();
    let m2: u32 = kani::any();
    let label2 = EpochLabel { stream_id: StreamId(sid1), epoch0: e2, msgs_per_epoch: m2 };
    let blocks2 = finish_blocks(nonce1, &label2);
    if blocks1[2] == blocks2[2] {
        assert!(e1 == e2 && m1 == m2, "F-2: distinct epoch policies cannot share a MAC input block");
    }

    // Full-encoding injectivity: equal three-block MAC inputs imply equal
    // (nonce, label) — a rewritten label always changes the MAC input.
    let mut nonce2 = [0u8; 16];
    for b in nonce2.iter_mut() {
        *b = kani::any();
    }
    let mut sid2 = [0u8; 16];
    for b in sid2.iter_mut() {
        *b = kani::any();
    }
    let e3: u32 = kani::any();
    let m3: u32 = kani::any();
    let label3 = EpochLabel { stream_id: StreamId(sid2), epoch0: e3, msgs_per_epoch: m3 };
    let blocks3 = finish_blocks(nonce2, &label3);
    if blocks1 == blocks3 {
        assert!(nonce1 == nonce2 && label1 == label3, "the FINISH encoding is injective");
    }
}

/// The real FINISH roundtrip: make_finish then check_finish under the same
/// label accepts, for arbitrary key material, pads, nonces, and labels.
/// Unwind bound 140 covers the 128-iteration field multiply (three muls per
/// sign, three per verify) and the <=64-byte fill/carve/erase loops.
#[kani::proof]
#[kani::unwind(832)]
fn finish_sign_then_verify_roundtrips() {
    // 64-byte tagpad: 32-byte positional key carve + 32 bytes of one-time pad.
    let mut src = [0u8; 64];
    for b in src.iter_mut() {
        *b = kani::any();
    }
    let layout = CarveLayout { tagpad_send: 64, tagpad_recv: 0, otp_allowance: 0, prep: 0, audit_pad: 0 };
    let pad = PadStream::new(StreamId([5u8; 16]), Box::new(src));
    let mut c = SessionCarve::carve(pad, layout).unwrap(); // 64 == total: fits
    let mut mac = c.session_mac(Direction::Send).unwrap(); // 64 >= 32: key fits
    let mut nonce = [0u8; 16];
    for b in nonce.iter_mut() {
        *b = kani::any();
    }
    let mut sid_b = [0u8; 16];
    for b in sid_b.iter_mut() {
        *b = kani::any();
    }
    let sid = StreamId(sid_b);
    let label = EpochLabel { stream_id: sid, epoch0: kani::any(), msgs_per_epoch: kani::any() };
    let proof = make_finish(&mut mac, nonce, &label).unwrap(); // 32 >= 16: pad fits
    let verdict = check_finish(&mut mac, &proof, &label).unwrap(); // 16 >= 16
    assert!(matches!(verdict, Ok(true)), "sign→verify roundtrips through the real MAC path");
}
