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

//! Fuzz target: resync message handling (`t3s-transport::resync`).
//!
//! Input layout: `[wire bytes][24-byte peer LedgerState]` — the tail is
//! `send_total u32 LE ‖ send_otp_offset u64 LE ‖ recv_total u32 LE ‖
//! recv_otp_offset u64 LE`.
//!
//! Two paths per input, both on a fresh deterministic session:
//! 1. the wire path (`handle_resync`): strict parse, audit verify, then
//!    alignment — any error is fine, a panic is a bug;
//! 2. the in-process alignment path (`resync_to_peer_counts`) with a
//!    hostile peer ledger state: must burn forward or fail cleanly —
//!    never panic, never rewind.
//!
//! Seed frames are signed by the RESPONDER half of the same deterministic
//! carve, so the harness's initiator session verifies them and reaches the
//! alignment code under MAC-valid conditions.

#![no_main]
use libfuzzer_sys::fuzz_target;
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_transport::resync::resync_to_peer_counts;
use t3s_transport::session::{Session, Side};
use t3s_transport::wire::TIER_FEDERATED;
use t3s_transport::{handle_resync, LedgerState};

const MSGS_PER_EPOCH: u32 = 4;
const EPOCHS: usize = 4;
const STREAM: StreamId = StreamId([7; 16]);

fn layout() -> CarveLayout {
    let tagpad = 32 + (MSGS_PER_EPOCH as usize) * EPOCHS * 16;
    CarveLayout { tagpad_send: tagpad, tagpad_recv: tagpad, otp_allowance: 4096, prep: 0, audit_pad: 64 }
}

fn delivered_pad() -> PadStream {
    let bytes: Vec<u8> =
        (0..layout().total()).map(|i| (i as u8).wrapping_mul(11).wrapping_add(11 ^ 0x5a)).collect();
    PadStream::new(STREAM, bytes.into_boxed_slice())
}

fn fresh_session() -> Session {
    Session::from_carve(
        SessionCarve::carve(delivered_pad(), layout()).expect("carve"),
        MSGS_PER_EPOCH,
        TIER_FEDERATED,
        Side::Initiator,
    )
    .expect("session")
}

fuzz_target!(|data: &[u8]| {
    let (wire, state) = if data.len() >= 24 { data.split_at(data.len() - 24) } else { (data, &[][..]) };

    let mut session = fresh_session();
    let _ = handle_resync(&mut session, wire);

    if state.len() == 24 {
        let peer = LedgerState {
            send_total: u32::from_le_bytes(state[0..4].try_into().expect("4")),
            send_otp_offset: u64::from_le_bytes(state[4..12].try_into().expect("8")),
            recv_total: u32::from_le_bytes(state[12..16].try_into().expect("4")),
            recv_otp_offset: u64::from_le_bytes(state[16..24].try_into().expect("8")),
        };
        let mut session = fresh_session();
        let _ = resync_to_peer_counts(&mut session, peer);
    }
});
