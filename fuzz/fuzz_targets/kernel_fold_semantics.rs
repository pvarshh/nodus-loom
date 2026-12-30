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

//! Fuzz target: the fold-multiply kernel (`t3s_core::kernel`) - adversarial
//! part shapes and sizes against the sequential Horner fold as the oracle.
//!
//! 1. `fold_parts_kernel` over any part list (1 to 4 parts, arbitrary
//!    lengths, boundary straddles forced) must reproduce `fold_message`
//!    BIT FOR BIT.
//! 2. The two-part fast path (a short header part and a payload) and the
//!    single-part alias must agree with the general windows walk.
//! 3. `fold_parts_interleaved_kernel` over any frame batch (1 to 8 frames)
//!    must reproduce `fold_parts_interleaved` per frame.
//! 4. No input shape may panic or hang; empty parts and zero-length
//!    messages included.
//!
//! Input layout (little-endian): `[n_parts u8 1..=4][frame count u8 1..=8]`
//! then per part a `[len u16]` followed by that many bytes (cycled from the
//! remaining input); the key is derived deterministically from the first 16
//! payload bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::field::FieldElem;
use t3s_core::kernel::{fold_parts_interleaved_kernel, fold_parts_kernel, KeyPowers};
use t3s_core::mac::{fold_message, fold_parts_interleaved};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let nparts = (data[0] as usize % 4) + 1;
    let frames = (data[1] as usize % 8) + 1;
    // Deterministic key from the next 16 bytes.
    let mut key_bytes = [0u8; 16];
    for (i, b) in key_bytes.iter_mut().enumerate() {
        *b = *data.get(2 + i).unwrap_or(&0xA5);
    }
    let key = FieldElem(u128::from_be_bytes(key_bytes));
    let body = &data[18.min(data.len())..];
    let span = body.len().max(1);

    // Frame 0's parts are the kernel-vs-sequential oracle shape; every
    // frame's parts ride the batch twin.
    let mut frame_parts: Vec<Vec<Vec<u8>>> = Vec::with_capacity(frames);
    let mut cursor = 0usize;
    for f in 0..frames {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(nparts);
        for p in 0..nparts {
            let li = 18 + (cursor % span);
            cursor += 1;
            let len = if li < data.len() {
                (u16::from_le_bytes([data[li], data[(li + 1) % data.len()]]) as usize) % 600
            } else {
                34
            };
            let mut part = Vec::with_capacity(len);
            for j in 0..len {
                part.push(*body.get((f * 7 + p * 13 + j) % span).unwrap_or(&(0x5C ^ j as u8)));
            }
            parts.push(part);
        }
        // Force the transport's straddle shape on frame 0: a short header
        // part then the body.
        if f == 0 && nparts >= 2 {
            parts[0].resize(10, 0x77);
        }
        frame_parts.push(parts);
    }

    let powers = KeyPowers::new(key);
    let views: Vec<Vec<&[u8]>> = frame_parts
        .iter()
        .map(|fs| fs.iter().map(|p| p.as_slice()).collect())
        .collect();
    let refs: Vec<&[&[u8]]> = views.iter().map(|v| v.as_slice()).collect();

    // Oracle 1: the single-message kernel twin.
    let got = fold_parts_kernel(&powers, &views[0]);
    let want = fold_message(key, &views[0]);
    assert_eq!(got, want, "kernel diverged from the sequential fold");

    // Oracle 2: the batch twin, per frame.
    let got_batch = fold_parts_interleaved_kernel(&powers, &refs);
    let want_batch = fold_parts_interleaved(key, &refs);
    assert_eq!(got_batch, want_batch, "kernel batch twin diverged");
});
