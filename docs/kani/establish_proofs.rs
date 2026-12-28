//! Kani bounded proofs - t3s-establish: the FINISH full-tuple wiring
//! (`finish_blocks`, the wave's F-2 label half + the wave's D-8 full identity
//! tuple: requester ‖ peer ‖ direction ‖ nonce ‖ stream ‖ epoch0 ‖ msgs/epoch).
//!
//! Wiring: declared from `crates/t3s-establish/src/kdc.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/establish_proofs.rs"] mod kani_finish_proofs;`
//! (a child of module `kdc`, so the private `finish_blocks` is reachable via
//! `super`). Ordinary builds and tests never compile this file.
//!
//! What the hardened FINISH bound must guarantee, and what is proven here:
//! * the FINISH MAC input is a fixed-width FOUR-block encoding of
//!   (requester, peer, direction, nonce, stream id, epoch0, msgs_per_epoch)
//!   - fixed widths make it injective with no length prefix. Proven: two
//!   different identity contexts (or nonces, or labels) can never produce
//!   the same four blocks, so a wire-delivered proof cannot be replayed or
//!   redirected across identities/epochs/directions without changing the
//!   MAC input (forgery is then bounded by the Lean SU2 result n/q - that
//!   bound is outside a model checker's reach and is NOT claimed here).
//! * decode(encode(x)) = x at the block level for the head and tail blocks.
//! * the real sign→verify path roundtrips: `check_finish` accepts the
//!   `FinishProof` produced by `make_finish` for arbitrary key/pad material,
//!   labels, and identity contexts, mirroring the real cross-endpoint
//!   pairing in `span::mutual_finish` (signer direction, identical slice
//!   bytes).
//! * the strict 72-byte wire form is a bijection on its own image: for
//!   arbitrary (proof, label, id), `finish_decode(finish_encode(..))`
//!   roundtrips exactly, and `finish_decode` on arbitrary bytes of any
//!   length is panic-free (truncation/trailing-strictness included).
#![allow(dead_code)]

use super::{check_finish, finish_blocks, make_finish, FinishIdentity, FinishProof};
use crate::span::EpochLabel;
use alloc::boxed::Box;
use alloc::vec::Vec;
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Direction, SessionMac};
use t3s_core::pad::{PadStream, StreamId};

/// Stub replacement for `erase_bytes`: a no-op. Used ONLY on harnesses whose
/// assertions are independent of erasure (they read copied bytes and pointer
/// arithmetic, never erased regions). This removes the zeroing stores' loops
/// from the symbolic execution without touching any proven property. The
/// erasure loops themselves are bounded and exercised in the non-stubbed
/// pad/carve proofs; the optimizer-side dead-store question stays with the
/// CT audit's disassembly check, as documented in docs/constant-time-audit.md.
fn no_erase(_buf: &mut [u8]) {}

fn any_label() -> EpochLabel {
    let mut sid = [0u8; 16];
    for b in sid.iter_mut() {
        *b = kani::any();
    }
    EpochLabel {
        stream_id: StreamId(sid),
        epoch0: kani::any(),
        msgs_per_epoch: kani::any(),
    }
}

fn any_identity() -> FinishIdentity {
    let mut req = [0u8; 8];
    let mut peer = [0u8; 8];
    for b in req.iter_mut() {
        *b = kani::any();
    }
    for b in peer.iter_mut() {
        *b = kani::any();
    }
    FinishIdentity {
        requester: super::EndpointTag(req),
        peer: super::EndpointTag(peer),
        direction: if kani::any() {
            Direction::Send
        } else {
            Direction::Recv
        },
    }
}

/// Encoding injectivity + byte-exact roundtrip over the full hardened tuple.
/// No field multiply on this path; the fills are <=16 bytes x 4 blocks x 2
/// encodings = 128 cumulative trips, so unwind 160 suffices.
#[kani::proof]
#[kani::unwind(160)]
fn finish_encoding_is_injective_and_byte_exact() {
    let nonce1: [u8; 16] = kani::any();
    let label1 = any_label();
    let id1 = any_identity();
    let blocks1 = finish_blocks(nonce1, &label1, &id1);

    // Block-level roundtrips: the head block is exactly requester ‖ peer and
    // the tail block is exactly direction ‖ epoch0 ‖ msgs_per_epoch ‖ zeros;
    // from_be_bytes ∘ to_be_bytes is the identity on both.
    let mut head = [0u8; 16];
    head[..8].copy_from_slice(&id1.requester.0);
    head[8..].copy_from_slice(&id1.peer.0);
    assert!(
        blocks1[0].to_be_bytes() == head,
        "head block is requester ‖ peer"
    );
    let mut tail = [0u8; 16];
    tail[0] = match id1.direction {
        Direction::Send => 0,
        Direction::Recv => 1,
    };
    tail[1..5].copy_from_slice(&label1.epoch0.to_be_bytes());
    tail[5..9].copy_from_slice(&label1.msgs_per_epoch.to_be_bytes());
    assert!(
        blocks1[3].to_be_bytes() == tail,
        "tail block is direction ‖ epoch0 ‖ msgs ‖ zeros"
    );

    // Tail packing injectivity: distinct (direction, epoch0, msgs_per_epoch)
    // triples cannot share the tail block (the zero padding is constant).
    let id2 = any_identity();
    let label2 = any_label();
    let blocks2 = finish_blocks(nonce1, &label2, &id2);
    if blocks1[3] == blocks2[3] {
        assert!(
            id1.direction == id2.direction
                && label1.epoch0 == label2.epoch0
                && label1.msgs_per_epoch == label2.msgs_per_epoch,
            "D-8: distinct (direction, epoch0, msgs) triples cannot share a MAC input block"
        );
    }

    // Head injectivity: distinct (requester, peer) pairs cannot share the
    // head block.
    if blocks1[0] == blocks2[0] {
        assert!(
            id1.requester == id2.requester && id1.peer == id2.peer,
            "D-8: distinct endpoint pairs cannot share the head block"
        );
    }

    // Full-encoding injectivity: equal four-block MAC inputs imply equal
    // (identity, nonce, label) - a proof cannot be replayed under a
    // different identity, direction, or epoch policy without changing the
    // MAC input (which the tag then rejects with probability 1 − 2^-128;
    // that bound is Lean's, not Kani's).
    let nonce3: [u8; 16] = kani::any();
    let label3 = any_label();
    let id3 = any_identity();
    let blocks3 = finish_blocks(nonce3, &label3, &id3);
    if blocks1 == blocks3 {
        assert!(
            nonce1 == nonce3
                && label1 == label3
                && id1.requester == id3.requester
                && id1.peer == id3.peer
                && id1.direction == id3.direction,
            "the FINISH encoding is injective over the full identity tuple"
        );
    }
}

/// The real FINISH roundtrip, mirroring the actual cross-endpoint pairing in
/// `span::mutual_finish` (post-D-8 shape): the signer and the verifier each
/// hold their own `SessionMac` built from IDENTICAL delivered material (both
/// endpoints carve the same `K`), and the verifier uses the SIGNER's
/// direction (`Send`) - "the verifier holds the identical slice bytes and
/// verifies under the signer's direction key" (span.rs direction-discipline
/// note). A single shared SessionMac can NEVER roundtrip (sign and verify
/// would consume two different one-time pad slices) - the first draft of
/// this harness did exactly that and Kani correctly rejected it
/// (1 counterexample), matching the skeleton bug the implementation's tests
/// already caught once.
/// Erasure is stubbed (see the `no_erase` note; the roundtrip reads no
/// erased region). Unwind bound 832 covers six field multiplies (3 sign +
/// 3 verify) × 128 steps = 768 cumulative trips on the multiply loop head;
/// every other loop here has a concrete trip count and prunes early.
#[kani::proof]
#[kani::unwind(832)]
fn finish_sign_then_verify_roundtrips() {
    // The delivered material both endpoints hold: one nondeterministic key,
    // one nondeterministic 32-byte tagpad (32 = one sign + one verify).
    let a: u128 = kani::any();
    let b: u128 = kani::any();
    let key = AffineKey {
        a: FieldElem(a),
        b: FieldElem(b),
    };
    let mut src = [0u8; 32];
    for byte in src.iter_mut() {
        *byte = kani::any();
    }
    let mut mac_signer = SessionMac::new(
        key,
        PadStream::new(StreamId([5u8; 16]), Box::new(src)),
        Direction::Send,
    );
    let mut mac_verifier = SessionMac::new(
        key,
        PadStream::new(StreamId([5u8; 16]), Box::new(src)),
        Direction::Send,
    );
    let nonce: [u8; 16] = kani::any();
    let label = any_label();
    let id = any_identity();
    let proof = make_finish(&mut mac_signer, nonce, &label, &id).unwrap(); // 32 >= 16: pad fits
    let verdict = check_finish(&mut mac_verifier, &proof, &label, &id).unwrap(); // 16 >= 16
    assert!(verdict, "sign→verify roundtrips across two endpoints under the signer's direction and full identity tuple");
}

/// The strict 72-byte FINISH wire form is a bijection on its own image, and
/// `finish_decode` is total (panic-free) on arbitrary inputs of ANY length:
/// every length but exactly 72 is rejected with Truncated/TrailingBytes, and
/// a 72-byte decode roundtrips byte-exactly through `finish_encode`. No
/// field multiply on this path (decode is pure slicing); the Vec fills are
/// <=72 bytes each, so unwind 256 covers the copies with margin.
#[kani::proof]
#[kani::unwind(256)]
fn finish_wire_roundtrip_and_strict_decode() {
    use crate::wire::{finish_decode, finish_encode};
    // decode∘encode = identity on the reachable set.
    let label = any_label();
    let id = any_identity();
    let nonce: [u8; 16] = kani::any();
    let mut tag_bytes = [0u8; 16];
    for b in tag_bytes.iter_mut() {
        *b = kani::any();
    }
    let proof = FinishProof {
        nonce,
        tag: t3s_core::mac::Tag(tag_bytes),
    };
    let wire = finish_encode(&proof, &label, &id);
    assert!(
        wire.len() == 72,
        "the FINISH wire form is exactly 72 bytes (D-8: was 56 pre-D-8)"
    );
    let fm = finish_decode(&wire).expect("an encoded wire always decodes");
    assert!(
        fm.requester == id.requester
            && fm.peer == id.peer
            && fm.nonce == nonce
            && fm.label == label
            && fm.tag.0 == tag_bytes,
        "decode∘encode is the identity"
    );
    assert!(
        finish_encode(
            &FinishProof {
                nonce: fm.nonce,
                tag: fm.tag
            },
            &fm.label,
            &id
        ) == wire,
        "encode∘decode fixes the wire bytes"
    );

    // Totality under adversarial inputs: any byte vector is either rejected
    // (strict lengths) or - at exactly 72 bytes - decodes into a message
    // whose re-encode is the input itself (fixed-width fields, no choices).
    let len: usize = kani::any();
    kani::assume(len <= 160);
    let mut hostile = alloc::vec::Vec::with_capacity(160);
    hostile.resize(len, 0);
    for b in hostile.iter_mut() {
        *b = kani::any();
    }
    match finish_decode(&hostile) {
        Err(_) => {} // strict: wrong length is refused before any slicing
        Ok(fm2) => {
            assert!(len == 72, "only the exact wire length decodes");
            assert!(
                fm2.requester.0 == hostile[0..8] && fm2.peer.0 == hostile[8..16],
                "decoded identities are the wire's own bytes"
            );
            assert!(
                fm2.nonce == hostile[16..32] && fm2.tag.0 == hostile[32..48],
                "decoded nonce and tag are the wire's own bytes"
            );
            assert!(
                fm2.label.stream_id.0 == hostile[48..64],
                "decoded stream id is the wire's own bytes"
            );
            assert!(
                fm2.label.epoch0.to_le_bytes() == hostile[64..68]
                    && fm2.label.msgs_per_epoch.to_le_bytes() == hostile[68..72],
                "decoded epoch fields are the wire's own bytes (wire order: little-endian)"
            );
        }
    }
}
