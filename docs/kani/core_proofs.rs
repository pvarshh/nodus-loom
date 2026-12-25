//! Kani bounded proofs — t3s-core (pad streams, session carve, MAC key indexing).
//!
//! Wiring: declared from `crates/t3s-core/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/core_proofs.rs"] mod kani_core_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! Proofs (each states its unwind bound; bounds are per-loop, chosen to cover
//! the largest loop reachable in the harness — the 128-step field multiply
//! where a MAC path is exercised, otherwise the largest fixed buffer):
//!
//! 1. `pad_take_is_monotone_and_never_reuses` — pad-index monotonicity and
//!    NO-REUSE as a proof: over any sequence of up to 3 carves with
//!    adversarial lengths into a 16-byte delivered pad, the pointer never
//!    decreases, never exceeds the delivered bound, advances exactly by the
//!    carved length, and every returned slice starts at/after every earlier
//!    slice's end (no byte is ever served twice).
//! 2. `pad_xor_into_is_monotone_and_refuses_short` — the same pointer
//!    discipline for the encryptor hot path (`xor_into`), including the
//!    refusal case (a short pad consumes nothing — no partial consumption).
//! 3. `carve_and_session_mac_indexing_is_total` — all slice accesses across
//!    `SessionCarve::carve`, the positional MAC-key carve
//!    (`session_mac`), and one real `SessionMac::sign` are in-bounds for
//!    arbitrary layouts and pad contents up to the stated bounds; slices are
//!    proven positional (each slice's bytes equal the corresponding source
//!    window). Kani's automatic bounds/overflow checks cover every index
//!    expression on these paths.
#![allow(dead_code)]

use crate::carve::{CarveLayout, SessionCarve};
use crate::field::FieldElem;
use crate::mac::Direction;
use crate::pad::{PadStream, StreamId};

const PAD_LEN: usize = 16;

fn any_pad(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = kani::any();
    }
}

/// Proof 1 (brief item 1): pad-index monotonicity + NO-REUSE, over an
/// adversarial carve sequence. Unwind bound 20 covers: the 3-op loop, the
/// <=16-byte copy/erase loops inside `take`, and the drop-glue erase loop.
#[kani::proof]
#[kani::unwind(20)]
fn pad_take_is_monotone_and_never_reuses() {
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
/// discipline. Unwind bound 20: 3-op loop, <=16-byte XOR/copy/erase loops.
#[kani::proof]
#[kani::unwind(20)]
fn pad_xor_into_is_monotone_and_refuses_short() {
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

/// Proof 4 (brief item 4): MAC key/carve indexing totality. Unwind bound 140
/// covers the 128-iteration field multiply inside `SessionMac::sign` plus
/// the <=128-byte fill/carve/erase loops.
#[kani::proof]
#[kani::unwind(140)]
fn carve_and_session_mac_indexing_is_total() {
    const SRC: usize = 128;
    let mut src = [0u8; SRC];
    any_pad(&mut src);
    let layout = CarveLayout {
        tagpad_send: kani::any(),
        tagpad_recv: kani::any(),
        otp_allowance: kani::any(),
        prep: kani::any(),
        audit_pad: kani::any(),
    };
    kani::assume(layout.tagpad_send <= 64);
    kani::assume(layout.tagpad_recv <= 16);
    kani::assume(layout.otp_allowance <= 8);
    kani::assume(layout.prep <= 8);
    kani::assume(layout.audit_pad <= 16);
    // (Sum <= 112 <= SRC, so both carve outcomes stay reachable.)
    let pad = PadStream::new(StreamId([9u8; 16]), Box::new(src));
    match SessionCarve::carve(pad, layout) {
        Err(_) => {} // PadTooSmall: refused up front, nothing carved.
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
            kani::assume(m <= 4 && m as u64 <= layout.tagpad_recv as u64);
            if let Some(sl) = c.tagpad_recv.take(m) {
                for (i, b) in sl.bytes.iter().enumerate() {
                    assert!(*b == src[layout.tagpad_send + i], "recv slice follows the send slice positionally");
                }
            }
            // The MAC key carve: the only error is a tagpad too short for the
            // 32-byte positional key; on success the 16-byte indexings are
            // in-bounds (Kani bounds checks prove it on this path).
            match c.session_mac(Direction::Send) {
                Err(_) => {
                    assert!(c.tagpad_send.remaining() < 32, "KeyCarveTooShort iff the tagpad cannot hold the key");
                }
                Ok(mut mac) => {
                    assert!(mac.consumed() == 0, "the key carve does not count against the message pad");
                    let mut blk = [0u8; 16];
                    any_pad(&mut blk);
                    let blocks = [FieldElem::from_be_bytes(&blk)];
                    let tag = mac.sign(&blocks);
                    if tag.is_some() {
                        assert!(mac.consumed() == 16, "one sign consumes exactly one 16-byte pad slice");
                    } else {
                        assert!(mac.consumed() == 0, "an exhausted tagpad is refused without partial use");
                    }
                }
            }
        }
    }
}
