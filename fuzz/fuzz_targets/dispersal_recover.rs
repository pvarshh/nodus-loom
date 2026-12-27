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

//! Fuzz target: dispersal share recovery and the manifest's canonical
//! encoding path (`t3s-dispersal`).
//!
//! Input layout (fixed, for corpus reproducibility):
//! ```text
//!   [0]        codec selector (mod 3: 0 = IDA, 1 = Yamamoto, 2 = Direct);
//!              bit 7 also selects a HOSTILE manifest secret_len for the
//!              client path (u64::MAX − data[1]) — the compromised-ledger
//!              manifest regime
//!   [1]        threshold / recover
//!   [2]        privacy / recover_width
//!   [3]        total shares n
//!   [4]        shares provided, 1..=9
//!   [5]        secret length quantum (×16 bytes)
//!   [6..6+n]   share index bytes (one per provided share)
//!   remainder  share payload bytes, split evenly across the provided shares
//! ```
//! The codec-level decode must return the secret or a clean error on any
//! input — never panic, never allocate unboundedly. The client-level
//! recover path runs with honestly-signed tags under the same pad stream,
//! so hostile manifests with matching tags reach the codec (the real
//! compromised-ledger attack). A panic anywhere is a bug.

#![no_main]
use libfuzzer_sys::fuzz_target;
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_dispersal::{
    CodecKind, DispersalClient, DirectRamp, IdaCodec, Jurisdiction, Manifest, ProviderRef,
    ShareLocator, YamamotoRamp,
};

const STREAM: StreamId = StreamId([9; 16]);
const OBJECT_ID: [u8; 16] = [0x42; 16];

fn codec_from(sel: u8, p1: u8, p2: u8, p3: u8) -> CodecKind {
    match sel % 3 {
        0 => CodecKind::Ida { threshold: p1.max(1), shares: p3.max(1) },
        1 => CodecKind::Yamamoto { recover: p1.max(1), privacy: p2, shares: p3.max(1) },
        _ => CodecKind::Direct { recover_width: p1.max(1), privacy: p2, shares: p3.max(1) },
    }
}

fn run_codec_decode(codec: &CodecKind, shares: &[(usize, &[u8])], secret_len: usize) {
    let _ = match *codec {
        CodecKind::Ida { threshold, shares: n } => {
            IdaCodec { threshold, shares: n }.decode(shares, secret_len)
        }
        CodecKind::Yamamoto { recover, privacy, shares: n } => {
            YamamotoRamp { recover, privacy, shares: n }.decode(shares, secret_len)
        }
        CodecKind::Direct { recover_width, privacy, shares: n } => {
            DirectRamp { recover_width, privacy, shares: n }.decode(shares, secret_len)
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let codec = codec_from(data[0], data[1], data[2], data[3]);
    let n_shares = (data[4] % 9) as usize + 1;
    let secret_len = data[5] as usize * 16;
    let header = 6;
    if data.len() < header + n_shares {
        return;
    }
    let idx_bytes = &data[header..header + n_shares];
    let payload = &data[header + n_shares..];
    let chunk = payload.len() / n_shares;
    let zero_based = matches!(codec, CodecKind::Ida { .. });
    let shares: Vec<(usize, &[u8])> = idx_bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let index = if zero_based { b as usize % 255 } else { b as usize % 255 + 1 };
            (index, &payload[i * chunk..(i + 1) * chunk])
        })
        .collect();
    run_codec_decode(&codec, &shares, secret_len);

    // The client recovery path: honestly-signed tags under the same pad
    // stream, hostile manifest fields (secret_len hostile when bit 7 of
    // data[0] is set). All outcomes must be clean errors or success.
    let mut pad_bytes = vec![0u8; 16 * 32];
    for (i, b) in pad_bytes.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xA5;
    }
    let key = AffineKey { a: FieldElem(0x0123_4567_89ab_cdef_u128), b: FieldElem(0xdead_beef_u128) };
    let period = 0u64;
    let mut sign_stream = PadStream::new(STREAM, pad_bytes.clone().into_boxed_slice());
    let mut share_tags = Vec::with_capacity(n_shares);
    for (i, (_, bytes)) in shares.iter().enumerate() {
        while sign_stream.next_offset() < 16 * i as u64 {
            sign_stream.take(16);
        }
        let pad = sign_stream.take(16).expect("pads sized for 32 slots");
        let mut input = Vec::with_capacity(16 + 8 + bytes.len());
        input.extend_from_slice(&OBJECT_ID);
        input.extend_from_slice(&period.to_be_bytes());
        input.extend_from_slice(bytes);
        share_tags.push(key.sign_folded(&message_blocks(&input), Tag(pad.bytes[..].try_into().expect("16"))));
    }
    let secret_len_client =
        if data[0] & 0x80 != 0 { u64::MAX - (data[1] as u64) } else { (data[5] as u64) * 16 };
    let manifest = Manifest {
        object_id: OBJECT_ID,
        codec,
        secret_len: secret_len_client,
        period,
        placement: shares
            .iter()
            .enumerate()
            .map(|(i, (idx, _))| ShareLocator { provider: i % 3, share_index: *idx })
            .collect(),
        share_tags,
    };
    let providers = vec![
        ProviderRef { id: [1; 8], jurisdiction: Jurisdiction([7, 7]) },
        ProviderRef { id: [2; 8], jurisdiction: Jurisdiction([9, 9]) },
        ProviderRef { id: [3; 8], jurisdiction: Jurisdiction([7, 7]) },
    ];
    let client = DispersalClient::new(providers);
    let stored: Vec<Vec<u8>> = shares.iter().map(|(_, b)| b.to_vec()).collect();
    let available: Vec<usize> = (0..3).collect();
    let mut verify_stream = PadStream::new(STREAM, pad_bytes.into_boxed_slice());
    let _ = client.recover(&manifest, &stored, &available, key, &mut verify_stream);
});
