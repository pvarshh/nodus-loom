// Copyright 2026 Pranav Varshney
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Additional terms apply: use for or on behalf of AI systems, including
// ingestion into AI training corpora, is prohibited. See the LICENSE file.

//! Fuzz target: the chunked-fold recombination algebra in `t3s_core::mac`
//! - adversarial chunk-boundary lists into `fold_combine`, with the
//! sequential Horner fold as the oracle.
//!
//! 1. A valid split (starting at 0, contiguous, every end within the block
//!    count, empty chunks allowed) must reproduce the sequential fold BIT
//!    FOR BIT: `fold_combine == PolyMac::sign` with a zero pad, the fan's
//!    contract.
//! 2. XOR recombination is order-free: ANY permutation of the partial list
//!    must produce the same value, valid split or not.
//! 3. Contract violations (an end beyond the block count, overlapping
//!    chunks, gaps) must stay TOTAL: no panic, a deterministic value in both
//!    profiles (the saturating weight), never a hang.
//!
//! The transport's cross-core fan only engages at 1024+ blocks, which the
//! wire-format targets never reach, so this target is the recombination
//! algebra's own coverage.
//!
//! Input layout (little-endian): `[n u16][k u8]` then k records of
//! `[start u16][len u16]`, k in 1..=6, n in 0..=1200. Starts and lens are
//! arbitrary u16 values, the hostile shapes are the point. The key and the
//! block values are derived deterministically from the remaining bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::field::FieldElem;
use t3s_core::mac::{fold_combine, fold_range, PolyMac, Tag};

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let n = (u16::from_le_bytes([data[0], data[1]]) as usize) % 1201;
    let k = (data[2] as usize % 6) + 1;

    // Deterministic key and blocks from the remaining bytes: 16-byte
    // windows cycled over the input, byte-exact re-derivable.
    let mut key_bytes = [0u8; 16];
    for (i, b) in key_bytes.iter_mut().enumerate() {
        *b = *data.get(3 + i).unwrap_or(&0xA5);
    }
    let key = FieldElem(u128::from_be_bytes(key_bytes));
    let span = (data.len() - 3).max(1);
    let blocks: Vec<FieldElem> = (0..n)
        .map(|i| {
            let mut w = [0u8; 16];
            for (j, b) in w.iter_mut().enumerate() {
                *b = *data.get(((i * 16 + j) % span) + 3).unwrap_or(&0x5C);
            }
            FieldElem::from_be_bytes(&w)
        })
        .collect();

    // Parse the chunk records. A record is (start, len); the END is
    // start + len, NOT clamped: ends beyond n are the hostile shapes.
    let mut chunks: Vec<(usize, usize)> = Vec::with_capacity(k);
    for c in 0..k {
        let at = 3 + c * 4;
        if at + 4 > data.len() {
            break;
        }
        let start = u16::from_le_bytes([data[at], data[at + 1]]) as usize;
        let len = u16::from_le_bytes([data[at + 2], data[at + 3]]) as usize;
        chunks.push((start, start.saturating_add(len)));
    }
    if chunks.is_empty() {
        return;
    }

    // Partial values: the Horner range over the REAL blocks, clamped to the
    // block count for the value computation only (the hostile END travels
    // with the partial, that is what fold_combine must survive).
    let mut partials: Vec<(FieldElem, usize)> = Vec::with_capacity(chunks.len());
    for &(s, e) in &chunks {
        let ve = e.min(n);
        let value = if s >= ve {
            FieldElem::ZERO
        } else {
            fold_range(key, &blocks, s, ve)
        };
        partials.push((value, e));
    }

    // The oracle: a valid contiguous split must equal the sequential fold.
    // Valid means the chunks tile [0, n) EXACTLY: starting at 0, each chunk
    // starting where the last ended, every end within n, and the last end
    // AT n. A split that stops short (cursor < n) leaves blocks uncovered
    // and legitimately folds to a different value, that is not a defect.
    let mut valid = chunks[0].0 == 0;
    let mut cursor = 0usize;
    for &(s, e) in &chunks {
        if s != cursor || e > n {
            valid = false;
            break;
        }
        cursor = e;
    }
    valid = valid && cursor == n;
    let sequential = {
        let mac = PolyMac { k: key };
        mac.sign(&blocks, Tag([0u8; 16]))
    };
    if valid {
        let got = fold_combine(key, &partials, n);
        assert_eq!(
            got.to_be_bytes(),
            sequential.0,
            "a valid split diverged from the sequential fold at n={n}"
        );
    }

    // Order-freeness holds for EVERY input, valid or not.
    let mut reversed = partials.clone();
    reversed.reverse();
    let fwd = fold_combine(key, &partials, n);
    let rev = fold_combine(key, &reversed, n);
    assert_eq!(fwd, rev, "XOR recombination must be order-free at n={n}");

    // Determinism: the same input twice, the same value (no hidden state).
    let again = fold_combine(key, &partials, n);
    assert_eq!(fwd, again, "fold_combine must be deterministic at n={n}");
});
