//! Kani bounded proofs  -  t3s-establish: the FINISH three-block wiring
//! (`finish_blocks`, RESE-28's F-2 fix).
//!
//! Wiring: declared from `crates/t3s-establish/src/kdc.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/establish_proofs.rs"] mod kani_finish_proofs;`
//! (a child of module `kdc`, so the private `finish_blocks` is reachable via
//! `super`). Ordinary builds and tests never compile this file.
//!
//! What F-2's fix must guarantee, and what is proven here:
//! * the FINISH MAC input is a fixed-width three-block encoding of
//!   (nonce, stream id, epoch0, msgs_per_epoch)  -  fixed widths make it
//!   injective with no length prefix. Proven: two different labels (or
//!   nonces) can never produce the same three blocks, so a wire-delivered
//!   label cannot be rewritten past a valid tag without changing the MAC
//!   input (forgery is then bounded by the Lean SU2 result n/q  -  that bound
//!   is outside a model checker's reach and is NOT claimed here).
//! * decode(encode(x)) = x at the block level: `from_be_bytes∘to_be_bytes`
//!   roundtrips exactly for the nonce and the stream-id block.
//! * the real sign→verify path roundtrips: `check_finish` accepts the
//!   `FinishProof` produced by `make_finish` for arbitrary key/pad material
//!   and arbitrary labels (unwind 832: six field multiplies x 128 steps = 768 cumulative trips on the multiply loop head).
#![allow(dead_code)]

use super::{check_finish, finish_blocks, make_finish};
use crate::span::EpochLabel;
use alloc::boxed::Box;
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Direction, SessionMac};
use t3s_core::pad::{PadStream, StreamId};

/// Stub replacement for `erase_bytes`: a no-op. Used ONLY on harnesses whose
/// assertions are independent of erasure (they read copied bytes and pointer
/// arithmetic, never erased regions). This removes the zeroing stores' loops
/// from the symbolic execution  -  which kept CBMC's SSA formula at ~11M steps
/// and out-of-memory  -  without touching any proven property. The erasure
/// loops themselves are bounded and exercised in the non-stubbed pad/carve
/// proofs; the optimizer-side dead-store question stays with the CT audit's
/// disassembly check, as documented in docs/constant-time-audit.md.
fn no_erase(_buf: &mut [u8]) {}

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
    // (nonce, label)  -  a rewritten label always changes the MAC input.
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

/// The real FINISH roundtrip, mirroring the actual cross-endpoint pairing in
/// `span::mutual_finish`: the signer and the verifier each hold their own
/// `SessionMac` built from IDENTICAL delivered material (both endpoints carve
/// the same `K`), and the verifier uses the SIGNER's direction (`Send`)  - 
/// "the verifier holds the identical slice bytes and verifies under the
/// signer's direction key" (span.rs direction-discipline note). A single
/// shared SessionMac can NEVER roundtrip (sign and verify would consume two
/// different one-time pad slices)  -  the first draft of this harness did
/// exactly that and Kani correctly rejected it (1 counterexample), matching
/// the skeleton bug the implementation's tests already caught once.
/// Erasure is stubbed (see the `no_erase` note; the roundtrip reads no
/// erased region). Unwind bound 832 covers six field multiplies (3 sign + 3
/// verify) × 128 steps = 768 cumulative trips on the multiply loop head;
/// every other loop here has a concrete trip count and prunes early.
#[kani::proof]
#[kani::unwind(832)]
#[kani::stub(t3s_core::pad::erase_bytes, no_erase)]
fn finish_sign_then_verify_roundtrips() {
    // The delivered material both endpoints hold: one nondeterministic key,
    // one nondeterministic 32-byte tagpad (32 = one sign + one verify).
    let a: u128 = kani::any();
    let b: u128 = kani::any();
    let key = AffineKey { a: FieldElem(a), b: FieldElem(b) };
    let mut src = [0u8; 32];
    for byte in src.iter_mut() {
        *byte = kani::any();
    }
    let mut mac_signer = SessionMac::new(key, PadStream::new(StreamId([5u8; 16]), Box::new(src)), Direction::Send);
    let mut mac_verifier = SessionMac::new(key, PadStream::new(StreamId([5u8; 16]), Box::new(src)), Direction::Send);
    let mut nonce = [0u8; 16];
    for byte in nonce.iter_mut() {
        *byte = kani::any();
    }
    let mut sid_b = [0u8; 16];
    for byte in sid_b.iter_mut() {
        *byte = kani::any();
    }
    let sid = StreamId(sid_b);
    let label = EpochLabel { stream_id: sid, epoch0: kani::any(), msgs_per_epoch: kani::any() };
    let proof = make_finish(&mut mac_signer, nonce, &label).unwrap(); // 32 >= 16: pad fits
    let verdict = check_finish(&mut mac_verifier, &proof, &label).unwrap(); // 16 >= 16
    assert!(verdict, "sign→verify roundtrips across two endpoints under the signer's direction");
}
