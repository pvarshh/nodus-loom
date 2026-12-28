//! dudect-class timing tests for the MAC path (CT audit, readiness ledger
//! #2). The original canary covered the field multiplies, ct_eq, and the pad
//! XOR; this file extends the same harness to the FULL WC-MAC session
//! paths, `SessionMac::sign`/`verify` (fold + one-time pad consumption +
//! erasure) and `PolyMac::sign` (the deployed multi-block workhorse).
//!
//! Class discipline (the calibration lesson): fixed-vs-random pairs
//! share the block COUNT (public length) and differ only in block CONTENT;
//! for the verify path both classes verify TRUE so the acceptance outcome
//! is identical too (the verdict is wire-visible anyway, see the ct_eq
//! note in `access_flatness.rs`).

use std::hint::black_box;

mod dudect;

use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Direction, PolyMac, SessionMac, Tag};
use t3s_core::pad::{PadStream, StreamId};

use dudect::{dudect_median_of_medians, Xs, T_FLAT};

const N_BLOCKS: usize = 4;

fn blocks_of(class: usize, rng: &mut Xs) -> Vec<FieldElem> {
    (0..N_BLOCKS)
        .map(|_| {
            if class == 0 {
                // A fixed, value-structured block (same word twice), the
                // "fixed" class of the calibration note.
                FieldElem(0x0123_4567_89ab_cdefu128 << 64 | 0x0123_4567_89ab_cdef)
            } else {
                FieldElem((rng.next_u64() as u128) ^ ((rng.next_u64() as u128) << 64))
            }
        })
        .collect()
}

/// A deterministic tagpad pattern; both endpoints of a test sample rebuild
/// identical streams from it.
fn tagpad_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
        .collect()
}

fn mac_stream(id_byte: u8, len: usize) -> PadStream {
    PadStream::new(
        StreamId([id_byte; 16]),
        tagpad_bytes(len).into_boxed_slice(),
    )
}

const KEY: AffineKey = AffineKey {
    a: FieldElem(0xdead_beef_u64 as u128),
    b: FieldElem(42),
};

/// tagpad_len covers one sample's signs (batch × 16 B) with margin.
const TAGPAD_LEN: usize = 4096;

#[test]
fn session_mac_sign_is_content_flat() {
    // The timed op is the FULL sign path: Horner fold at the secret key,
    // one-time pad carve, tag XOR, and (post-fix) caller-side erasure.
    // Each sample gets its own SessionMac (untimed setup).
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        8,
        &mut |rng: &mut Xs, class| {
            let mac = SessionMac::new(KEY, mac_stream(9, TAGPAD_LEN), Direction::Send);
            let blocks = blocks_of(class, rng);
            (mac, blocks)
        },
        &mut |p: &mut (SessionMac, Vec<FieldElem>)| {
            black_box(p.0.sign(&p.1));
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "SessionMac::sign separates content classes: t={t}"
    );
}

#[test]
fn session_mac_verify_is_content_flat() {
    // Both classes verify TRUE (the reference tag is computed untimed from
    // an identical clone of the pad stream), so only the CONTENT of the
    // fold differs. The timed op includes the pad carve, the fold, ct_eq,
    // and the burn-the-slice bookkeeping on the accept path.
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        8,
        &mut |rng: &mut Xs, class| {
            let blocks = blocks_of(class, rng);
            // Untimed: compute the correct tag under the FIRST pad slice by
            // rebuilding the same deterministic stream and taking its head.
            let tag = {
                let mut probe = mac_stream(9, TAGPAD_LEN);
                let slice = probe.take(16).expect("pad fits");
                let mut pad = [0u8; 16];
                pad.copy_from_slice(&slice.bytes);
                KEY.sign_folded(&blocks, Tag(pad))
            };
            let mac = SessionMac::new(KEY, mac_stream(9, TAGPAD_LEN), Direction::Recv);
            (mac, blocks, tag)
        },
        &mut |p: &mut (SessionMac, Vec<FieldElem>, Tag)| {
            black_box(p.0.verify(&p.1, &p.2));
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "SessionMac::verify separates content classes: t={t}"
    );
}

#[test]
fn poly_mac_sign_is_content_flat() {
    // Pure compute path (no pad consumption): Horner at the secret key,
    // pad XOR, encode. The deployed multi-block workhorse.
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        256,
        &mut |rng: &mut Xs, class| {
            let blocks = blocks_of(class, rng);
            let pad = Tag([0x5a; 16]);
            let mac = PolyMac {
                k: FieldElem(0x1234_5678_9abc_def0u128),
            };
            (mac, blocks, pad)
        },
        &mut |p: &mut (PolyMac, Vec<FieldElem>, Tag)| {
            black_box(p.0.sign(&p.1, p.2));
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "PolyMac::sign separates content classes: t={t}"
    );
}

#[test]
fn message_blocks_encoding_is_length_only_flat() {
    // The block builder must be flat in CONTENT at a fixed payload length
    // (it reads every byte; the length block is public).
    let payload_fixed: Vec<u8> = vec![0xa5; 64];
    let t = dudect_median_of_medians(
        5,
        5,
        2000,
        0.70,
        256,
        &mut |rng: &mut Xs, class| {
            let payload: Vec<u8> = if class == 0 {
                payload_fixed.clone()
            } else {
                (0..64).map(|_| rng.next_u64() as u8).collect()
            };
            payload
        },
        &mut |p: &mut Vec<u8>| {
            black_box(message_blocks(p));
        },
    );
    assert!(
        t.abs() < T_FLAT,
        "message_blocks separates content classes: t={t}"
    );
}
