//! Kani bounded proofs — t3s-core (pad streams, session carve, MAC key indexing).
//!
//! Wiring: declared from `crates/t3s-core/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/core_proofs.rs"] mod kani_core_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! UNWINDING DISCIPLINE (measured, not assumed): Kani's unwind bound applies
//! per loop head CUMULATIVELY along an execution path — every dynamic call of
//! the same loop adds to the same counter (observed: `erase_bytes` on <=16-byte
//! buffers exhausting a bound of 20 after three takes). Every bound below is
//! therefore sized to the worst-case cumulative trip count of the hottest loop
//! head on any path (the pad-erase loop dominates), with margin. A harness
//! result counts as verified ONLY with zero "Not unwinding" warnings in its
//! log — the report's soundness criterion.
//!
//! Proofs:
//! 1. `pad_take_is_monotone_and_never_reuses` (brief item 1) — pad-index
//!    monotonicity + NO-REUSE over an adversarial carve sequence.
//! 2. `pad_xor_into_is_monotone_and_refuses_short` (brief item 1, hot path).
//! 3. `carve_indexing_is_total` (brief item 4) — carve/layout slicing and the
//!    positional MAC-key carve are in-bounds for arbitrary layouts/pads;
//!    slices are proven positional (byte-equality with their source window).
//! 4. `mac_sign_verify_indexing` (brief item 4) — one real sign and the
//!    exhausted-pad verify path are in-bounds with exact consumption.
#![allow(dead_code)]

use alloc::boxed::Box;

use crate::carve::{CarveLayout, SessionCarve};
use crate::field::FieldElem;
use crate::mac::{AffineKey, Direction, SessionMac};
use crate::pad::{PadStream, StreamId};

fn any_pad(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = kani::any();
    }
}

/// Stub replacement for `erase_bytes` (a no-op), used only where the proof's
/// assertions read copied bytes and pointer arithmetic, never erased regions
/// (see docs/kani/establish_proofs.rs for the full honesty note). Removing
/// the zeroing loops kept the carve harness inside CBMC's memory budget.
fn no_erase(_buf: &mut [u8]) {}

/// Proof 1 (brief item 1): pad-index monotonicity + NO-REUSE. Bound 80:
/// hottest loop head is erase_bytes — 3 successful takes x 16 + final drop 16
/// = 64 cumulative trips worst case; 80 gives margin.
#[kani::proof]
#[kani::unwind(80)]
fn pad_take_is_monotone_and_never_reuses() {
    const PAD_LEN: usize = 16;
    let mut src = [0u8; PAD_LEN];
    any_pad(&mut src);
    let mut s = PadStream::new(StreamId([7u8; 16]), Box::new(src));
    // Chronological record of every successful carve: (offset, len).
    let mut carved: [(u64, u64); 3] = [(0, 0); 3];
    let mut n = 0usize;
    for _ in 0..3 {
        let before = s.next_offset();
        let len: usize = kani::any();
        kani::assume(len <= PAD_LEN);
        match s.take(len) {
            Some(sl) => {
                assert!(sl.offset == before, "a carve starts exactly at the pointer");
                assert!(sl.bytes.len() == len, "the carved slice carries exactly len bytes");
                let after = s.next_offset();
                assert!(after == before + len as u64, "the pointer advances exactly by len");
                assert!(after <= PAD_LEN as u64, "the pointer never exceeds the delivered pad");
                // NO-REUSE (F-04 ii): this slice must not overlap any earlier one.
                for i in 0..n {
                    let (o, l) = carved[i];
                    assert!(sl.offset >= o + l, "NO-REUSE: a consumed offset is never served again");
                }
                assert!(n < 3);
                carved[n] = (sl.offset, len as u64);
                n += 1;
            }
            None => {
                assert!(s.next_offset() == before, "a refused carve must not advance the pointer");
                assert!(s.next_offset() <= PAD_LEN as u64);
            }
        }
    }
}

/// Proof 2 (brief item 1, hot path): `xor_into` obeys the same pointer
/// discipline. Bound 96: hottest head is erase_bytes (3 x 16 + drop 16 = 64);
/// the tail XOR loop adds <= 15 x 3 = 45 on its own head.
#[kani::proof]
#[kani::unwind(96)]
fn pad_xor_into_is_monotone_and_refuses_short() {
    const PAD_LEN: usize = 16;
    let mut src = [0u8; PAD_LEN];
    any_pad(&mut src);
    let mut s = PadStream::new(StreamId([7u8; 16]), Box::new(src));
    for _ in 0..3 {
        let before = s.next_offset();
        let len: usize = kani::any();
        kani::assume(len <= PAD_LEN);
        let mut data = [0u8; PAD_LEN];
        any_pad(&mut data);
        match s.xor_into(&mut data[..len]) {
            Some(()) => {
                assert!(s.next_offset() == before + len as u64, "XOR consumes exactly len");
                assert!(s.next_offset() <= PAD_LEN as u64, "the pointer never exceeds the pad");
            }
            None => {
                assert!(s.next_offset() == before, "a short pad consumes nothing (halt-and-resync, no partial use)");
            }
        }
    }
}

/// Proof 3 (brief item 4, carve side): carve/layout slicing and the
/// positional MAC-key carve are total (no panic, exact remainders, positional
/// byte-equality) for arbitrary layouts and pad contents up to the bounds.
/// SIZED DOWN once after an out-of-memory at unwind 160 (CBMC 11.1M SSA
/// steps): src 32 bytes, slice maxima 32/1/1/1/1 (sum ≤ 36 > 32 keeps
/// PadTooSmall reachable; send == 32 keeps the 32-byte key-carve Ok path
/// reachable). Bound 112: take's copy loop is the only symbolic-guard loop
/// (≤ 32 trips); the erase loops are stubbed (see `no_erase`) and the rest
/// have concrete trip counts.
#[kani::proof]
#[kani::unwind(112)]
#[kani::stub(crate::pad::erase_bytes, no_erase)]
fn carve_indexing_is_total() {
    const SRC: usize = 32;
    let mut src = [0u8; SRC];
    any_pad(&mut src);
    let layout = CarveLayout {
        tagpad_send: kani::any(),
        tagpad_recv: kani::any(),
        otp_allowance: kani::any(),
        prep: kani::any(),
        audit_pad: kani::any(),
    };
    kani::assume(layout.tagpad_send <= 32);
    kani::assume(layout.tagpad_recv <= 1);
    kani::assume(layout.otp_allowance <= 1);
    kani::assume(layout.prep <= 1);
    kani::assume(layout.audit_pad <= 1);
    let pad = PadStream::new(StreamId([9u8; 16]), Box::new(src));
    match SessionCarve::carve(pad, layout) {
        Err(_) => {}
        Ok(mut c) => {
            assert!(c.tagpad_send.remaining() == layout.tagpad_send as u64);
            assert!(c.tagpad_recv.remaining() == layout.tagpad_recv as u64);
            assert!(c.otp_allowance.remaining() == layout.otp_allowance as u64);
            assert!(c.audit_pad.remaining() == layout.audit_pad as u64);
            // Positional carving is observable: each slice's bytes equal its
            // source window (no shift, no overlap).
            let n: usize = kani::any();
            kani::assume(n <= 4);
            if let Some(sl) = c.tagpad_send.take(n) {
                for (i, b) in sl.bytes.iter().enumerate() {
                    assert!(*b == src[i], "send slice is the source prefix");
                }
            }
            let m: usize = kani::any();
            kani::assume(m as u64 <= layout.tagpad_recv as u64);
            if let Some(sl) = c.tagpad_recv.take(m) {
                for (i, b) in sl.bytes.iter().enumerate() {
                    assert!(*b == src[layout.tagpad_send + i], "recv slice follows the send slice positionally");
                }
            }
            // The MAC key carve: the only error is a tagpad too short for the
            // 32-byte positional key; on success the 16-byte indexings are
            // in-bounds (Kani's bounds checks prove it on this path).
            match c.session_mac(Direction::Send) {
                Err(_) => {
                    assert!(c.tagpad_send.remaining() < 32, "KeyCarveTooShort iff the tagpad cannot hold the key");
                }
                Ok(_) => {
                    assert!(layout.tagpad_send >= 32, "session_mac succeeds only when the key fits");
                }
            }
        }
    }
}

/// Proof 4 (brief item 4, MAC side): a real sign over a nondeterministic key
/// and pad, then the exhausted-pad verify. Bound 160: the field multiply is
/// 128 trips (single call here); pad-erase loops add <= 48 on their own head.
#[kani::proof]
#[kani::unwind(160)]
fn mac_sign_verify_indexing() {
    let a: u128 = kani::any();
    let b: u128 = kani::any();
    let mut src = [0u8; 16];
    any_pad(&mut src);
    let mac = SessionMac::new(AffineKey { a: FieldElem(a), b: FieldElem(b) }, PadStream::new(StreamId([4u8; 16]), Box::new(src)), Direction::Send);
    let mut mac = mac;
    let mut blk = [0u8; 16];
    any_pad(&mut blk);
    let blocks = [FieldElem::from_be_bytes(&blk)];
    let tag = mac.sign(&blocks);
    assert!(tag.is_some(), "a 16-byte pad serves exactly one sign");
    assert!(mac.consumed() == 16, "one sign consumes exactly one 16-byte slice");
    let verdict = mac.verify(&blocks, &tag.unwrap());
    assert!(verdict.is_none(), "an exhausted tagpad refuses without reuse");
}
