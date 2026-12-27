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

//! Deterministic seed-corpus generator for the t3s fuzz targets.
//!
//! Run from `fuzz/`:
//!   cargo run --bin seedgen -- [transcript files...]
//!
//! Transcript files (the the integration demo logs) are ingested line-by-line as
//! negative seeds for the byte-format parsers; everything else is
//! generated from the library's own encoders so the corpora start from
//! byte-exact valid formats.

use std::fs;
use std::path::{Path, PathBuf};

use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_dispersal::{CodecKind, DispersalClient, IdaCodec, Jurisdiction, ProviderRef};
use t3s_groups::{EpochManifest, MANIFEST_FLAG_PREP};
use t3s_tape::ledger::{ByteRange, EventKind, LedgerEvent, WriteOffReason};
use t3s_tape::store::encode_log;
use t3s_tape::EndpointTag;
use t3s_transport::resync::encode_resync_req;
use t3s_transport::session::{Session, Side};
use t3s_transport::wire::{encode_frame, Frame, FrameType, TIER_FEDERATED};

const STREAM: StreamId = StreamId([7; 16]);
const MSGS_PER_EPOCH: u32 = 4;
const EPOCHS: usize = 4;

fn layout() -> CarveLayout {
    let tagpad = 32 + (MSGS_PER_EPOCH as usize) * EPOCHS * 16;
    CarveLayout { tagpad_send: tagpad, tagpad_recv: tagpad, otp_allowance: 4096, prep: 0, audit_pad: 64 }
}

fn delivered_pad() -> PadStream {
    let bytes: Vec<u8> =
        (0..layout().total()).map(|i| (i as u8).wrapping_mul(11).wrapping_add(11 ^ 0x5a)).collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn session(side: Side) -> Session {
    Session::from_carve(
        SessionCarve::carve(delivered_pad(), layout()).expect("carve"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        side,
    )
    .expect("session")
}

struct Seeds {
    root: PathBuf,
    n: usize,
}

impl Seeds {
    fn dir(&self, target: &str) -> PathBuf {
        let d = self.root.join("corpus").join(target);
        fs::create_dir_all(&d).expect("mkdir corpus");
        d
    }

    fn put(&mut self, target: &str, name: &str, bytes: &[u8]) {
        let d = self.dir(target);
        fs::write(d.join(format!("{name}.bin")), bytes).expect("write seed");
        self.n += 1;
    }
}

fn frame(frame_type: FrameType, payload: Vec<u8>) -> Frame {
    Frame { frame_type, tier: TIER_FEDERATED, flags: 0, epoch: 3, seq: 17, stream_id: STREAM, payload }
}

fn ev(seq: u64, kind: EventKind) -> LedgerEvent {
    LedgerEvent { kind, seq }
}

fn sample_log() -> Vec<LedgerEvent> {
    vec![
        ev(1, EventKind::Issued { range: ByteRange::new(0, 100) }),
        ev(2, EventKind::Dispatched { range: ByteRange::new(0, 50), to: EndpointTag([1; 8]), seq: 1, epoch: 3 }),
        ev(3, EventKind::DeliveryAcked { range: ByteRange::new(0, 50), from: EndpointTag([1; 8]), seq: 1 }),
        ev(4, EventKind::Consumed { range: ByteRange::new(0, 16) }),
        ev(5, EventKind::ConsumedAt { range: ByteRange::new(16, 16), epoch: 1, seq: 4 }),
        ev(6, EventKind::WrittenOff { range: ByteRange::new(32, 8), reason: WriteOffReason::BurnedOnSignal }),
        ev(7, EventKind::Destroyed { range: ByteRange::new(32, 8), cert: 42 }),
        ev(8, EventKind::Resynced { aligned_to: 96, burned: ByteRange::new(50, 46) }),
        ev(9, EventKind::Superseded { successor: Some(StreamId([9; 16])) }),
        ev(10, EventKind::Superseded { successor: None }),
    ]
}

fn ingest_transcripts(s: &mut Seeds, args: impl Iterator<Item = String>) {
    for path in args {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let stem = Path::new(&path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "log".into());
        for (i, line) in text.lines().filter(|l| !l.trim().is_empty()).take(60).enumerate() {
            let name = format!("transcript-{stem}-{i:03}");
            s.put("frame_decode", &name, line.as_bytes());
            s.put("tape_t3sl", &name, line.as_bytes());
            s.put("group_manifest", &name, line.as_bytes());
        }
    }
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut s = Seeds { root, n: 0 };

    // ---- frame_decode: valid frames across shapes + boundary payloads ----
    for &plen in &[0usize, 1, 5, 34, 64, 255, 1024] {
        for &ft in &[FrameType::Data, FrameType::Req, FrameType::GroupEpoch, FrameType::ResyncReq] {
            let buf = encode_frame(&frame(ft, vec![0x5Au8; plen]), &Tag([7; 16]));
            s.put("frame_decode", &format!("valid-{ft:?}-{plen}"), &buf);
        }
    }
    let buf = encode_frame(&frame(FrameType::Data, vec![0x33; 65535]), &Tag([7; 16]));
    s.put("frame_decode", "valid-max-payload", &buf);
    let mut truncated = encode_frame(&frame(FrameType::Data, vec![1, 2, 3]), &Tag([1; 16]));
    truncated.pop();
    s.put("frame_decode", "hostile-truncated", &truncated);
    let mut magic = encode_frame(&frame(FrameType::Data, vec![1]), &Tag([1; 16]));
    magic[0] = b'X';
    s.put("frame_decode", "hostile-magic", &magic);

    // ---- group_manifest: valid shapes + corrupted variants ----
    for &count in &[0usize, 1, 2, 5] {
        for &flags in &[0u8, MANIFEST_FLAG_PREP] {
            let m = EpochManifest {
                group_id: [9; 16],
                epoch: 3,
                membership_version: 2,
                material_len: 4096,
                flags,
                recipients: (0..count as u32).map(|i| crate_ids(i)).collect(),
            };
            s.put("group_manifest", &format!("valid-{}-{flags:02x}", m.recipients.len()), &m.encode());
        }
    }
    let mut m = EpochManifest {
        group_id: [1; 16],
        epoch: u64::MAX,
        membership_version: u64::MAX,
        material_len: u64::MAX,
        flags: 0,
        recipients: vec![crate_ids(1), crate_ids(2)],
    };
    s.put("group_manifest", "edge-max-fields", &m.encode());
    let mut b = m.encode();
    b.push(0);
    s.put("group_manifest", "hostile-trailing", &b);
    b[40] = 0x80;
    s.put("group_manifest", "hostile-flags", &b);
    b.truncate(40);
    s.put("group_manifest", "hostile-short", &b);
    m.recipients = vec![crate_ids(2), crate_ids(1)];
    s.put("group_manifest", "hostile-unsorted", &m.encode());

    // ---- tape_t3sl: every record kind + hostile mutations ----
    s.put("tape_t3sl", "valid-sample-10-events", &encode_log(&sample_log()));
    s.put("tape_t3sl", "valid-empty-header", &[b'T', b'3', b'S', b'L', 1]);
    let mut long = Vec::new();
    for i in 0..100u64 {
        long.push(ev(i + 1, EventKind::Issued { range: ByteRange::new(i * 8, 8) }));
    }
    s.put("tape_t3sl", "valid-100-issued", &encode_log(&long));
    // Hostile: u64::MAX byte range (overflow candidate for replay arithmetic).
    s.put(
        "tape_t3sl",
        "hostile-max-byte-range",
        &encode_log(&[ev(1, EventKind::Issued { range: ByteRange::new(u64::MAX, 1) })]),
    );
    s.put(
        "tape_t3sl",
        "hostile-overlapping-max",
        &encode_log(&[
            ev(1, EventKind::Issued { range: ByteRange::new(0, u64::MAX) }),
            ev(2, EventKind::Issued { range: ByteRange::new(1, 8) }),
        ]),
    );
    let mut bytes = encode_log(&sample_log());
    bytes[4] = 9;
    s.put("tape_t3sl", "hostile-version", &bytes);
    bytes = encode_log(&sample_log());
    bytes[0] = b'X';
    s.put("tape_t3sl", "hostile-magic", &bytes);
    bytes = encode_log(&sample_log());
    bytes.truncate(bytes.len() / 2);
    s.put("tape_t3sl", "hostile-half-truncated", &bytes);

    // ---- dispersal_recover: harness-format seeds from real encodes ----
    let key = AffineKey { a: FieldElem(1), b: FieldElem(0) };
    let providers = vec![
        ProviderRef { id: [1; 8], jurisdiction: Jurisdiction([7, 7]) },
        ProviderRef { id: [2; 8], jurisdiction: Jurisdiction([9, 9]) },
        ProviderRef { id: [3; 8], jurisdiction: Jurisdiction([7, 7]) },
    ];
    let client = DispersalClient::new(providers);
    let secret: Vec<u8> = (0..256u32).map(|i| (i as u8) ^ 0xC3).collect();
    let object_id = [0x42u8; 16];
    let codecs: [(u8, CodecKind, usize); 3] = [
        (1, CodecKind::Yamamoto { recover: 8, privacy: 4, shares: 10 }, 8),
        (0, CodecKind::Ida { threshold: 3, shares: 10 }, 3),
        (2, CodecKind::Direct { recover_width: 4, privacy: 2, shares: 8 }, 6),
    ];
    for (sel, codec, provide) in codecs {
        let mask_len = match codec {
            CodecKind::Yamamoto { privacy, .. } | CodecKind::Direct { privacy, .. } => privacy as usize,
            CodecKind::Ida { .. } => 0,
        };
        let _ = mask_len;
        let mut pads = PadStream::new(STREAM, vec![0u8; 16 * 16].into_boxed_slice());
        let (manifest, shares) = client
            .disperse(
                object_id,
                &codec,
                &secret,
                &mut |needed| vec![0x77u8; needed],
                key,
                &mut pads,
            )
            .expect("disperse seeds");
        let mut file = vec![sel, 8, 4, 10, provide as u8, 16];
        file.extend(manifest.placement.iter().take(provide).map(|p| p.share_index as u8));
        for share in shares.iter().take(provide) {
            file.extend_from_slice(share);
        }
        s.put("dispersal_recover", &format!("valid-codec-{sel}"), &file);
        // Hostile: cut 4 bytes off the tail so every chunk misses the
        // expected length (the release-checked length-mismatch path).
        let mut short = file.clone();
        short.truncate(short.len() - 4);
        s.put("dispersal_recover", &format!("hostile-short-shares-{sel}"), &short);
        // Hostile: duplicate indices (ramp: DuplicateShareIndex).
        let mut dup = file.clone();
        for b in dup[6..6 + provide].iter_mut() {
            *b = 3;
        }
        s.put("dispersal_recover", &format!("hostile-dup-index-{sel}"), &dup);
        // Hostile: hostile manifest secret_len regime (bit 7 set).
        let mut hostile = file.clone();
        hostile[0] |= 0x80;
        s.put("dispersal_recover", &format!("hostile-secret-len-{sel}"), &hostile);
    }
    // Pure IDA codec seed (sel 0, params 3/4/10).
    let ida_file = {
        let mut file = vec![0u8, 3, 0, 10, 3, 16];
        file.extend([0u8, 1, 2]);
        let codec = CodecKind::Ida { threshold: 3, shares: 10 };
        let shares = IdaCodec { threshold: 3, shares: 10 }.encode(&secret).expect("ida encode");
        for share in shares.iter().take(3) {
            file.extend_from_slice(share);
        }
        let _ = codec;
        file
    };
    s.put("dispersal_recover", "valid-ida-direct-encode", &ida_file);

    // ---- resync_handle: valid frames (responder-signed) + state blocks ----
    let mut responder = session(Side::Responder);
    let req = encode_resync_req(&mut responder, 1).expect("resync req");
    s.put("resync_handle", "valid-resync-req", &req);
    // Wire frame ‖ in-sync state block (24 bytes).
    let mut combined = req.clone();
    combined.extend_from_slice(&ledger_block(3, 480, 2, 320));
    s.put("resync_handle", "valid-req-plus-state", &combined);
    let mut combined = req.clone();
    combined.extend_from_slice(&ledger_block(u32::MAX, u64::MAX, u32::MAX, u64::MAX));
    s.put("resync_handle", "hostile-max-state", &combined);
    let mut combined = req.clone();
    combined.extend_from_slice(&ledger_block(0xFFFF, 0, 0, 0));
    s.put("resync_handle", "hostile-tagpad-exhaust", &combined);
    s.put("resync_handle", "state-in-sync", &ledger_block(3, 480, 2, 320));
    s.put("resync_handle", "state-behind", &ledger_block(10, 1024, 0, 0));

    // ---- transcripts as negative seeds ----
    ingest_transcripts(&mut s, std::env::args().skip(1));

    eprintln!("seedgen: {} seeds written under {}", s.n, s.root.join("corpus").display());
}

fn crate_ids(i: u32) -> t3s_groups::MemberId {
    t3s_groups::MemberId(i.to_le_bytes())
}

/// The 24-byte peer-state block the resync target reads from the input tail.
fn ledger_block(send_total: u32, send_otp: u64, recv_total: u32, recv_otp: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(24);
    b.extend_from_slice(&send_total.to_le_bytes());
    b.extend_from_slice(&send_otp.to_le_bytes());
    b.extend_from_slice(&recv_total.to_le_bytes());
    b.extend_from_slice(&recv_otp.to_le_bytes());
    let _ = message_blocks; // keep the import used (tags ride the valid frames)
    b
}
