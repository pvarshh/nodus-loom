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

//! t3s-transport — the t3s session wire (15 §4/§7).
//!
//! The record format is 15 §7's, made concrete as wire format v0:
//! `{stream_id, epoch_idx, seq, tier, payload|otp_ciphertext, wc_tag}`. The
//! pad offset is NOT a field: it is derived positionally from
//! `(epoch, seq)` — the epoch-coupled send guard (the TLC-verified pin,
//! `PadTapeRatchet` invariant 1.9) is what makes that derivation sound:
//!
//! > **The send guard must be epoch-coupled** — a sender may never consume
//! > next-epoch material under a lagging epoch label. TLC caught the
//! > silent-skips hole in a first encoding (`EpochLabelMatchesPointers`):
//! > out-of-ledger consumption is exactly where reuse lives.
//!
//! This crate encodes that invariant as a runtime guard ([`session::SendGuard`])
//! plus property tests (`tests/invariants.rs`) mirroring the TLC invariants:
//!
//! | TLC invariant | Meaning | Test |
//! |---|---|---|
//! | 1.2/1.3 `NoPadReuse`/`NoCarveOverlap` | NO-REUSE | `no_reuse_under_random_sending` |
//! | 1.4/1.5/1.6 `NoDoubleAccept`/`OneTimePrep`/`AcceptPrefix` | REPLAY-IMPOSSIBLE | `replay_and_reorder_are_rejected` |
//! | 1.7 `SendPrefix` | send-side prefix discipline | `no_reuse_under_random_sending` |
//! | 1.8 `EpochContiguous` | monotone epoch advance | `epoch_advance_requires_full_consumption` |
//! | 1.9 `EpochLabelMatchesPointers` | the epoch-coupled guard | `sender_cannot_race_into_next_epoch` |
//! | 1.10 `PunctualTape` | deliveries land at the expected pointer | `replay_and_reorder_are_rejected` |
//!
//! Resync (15 §4, 09 §3) delegates to `t3s-tape`: desync is repaired by
//! aligning the holder forward and burning the gap — never by rewinding,
//! never by re-delivering (`ResyncConverges`' safety form,
//! `CustodyLedger.ResyncRestamps`).
//!
//! Over the wire, desync is repaired by the [`resync`] protocol
//! (audit-pad-MAC'd `ResyncReq`/`ResyncAck` carrying ledger-state blocks),
//! driven by [`conn`]'s connection layer: DoS budgets, inbound dispatch,
//! the per-direction epoch-advance policy, and the reconnect flow that
//! re-syncs from ledger state before any data flows. The DD-23
//! trace-replay conformance harness lives in `tests/traces.rs`.
#![forbid(unsafe_code)]

extern crate alloc;

pub mod conn;
pub mod link;
pub mod resync;
pub mod session;
pub mod wire;

pub use conn::{
    dispatch_buffer, reconnect, recv_event, send_data, send_tier_announce, Budgets, ConnError,
    ConnEvent, LinkGuard,
};
pub use resync::{
    answer_resync_req, encode_resync_ack, encode_resync_req, handle_resync, handle_resync_frame,
    LedgerState, ResyncFrame, ResyncReport, STATE_BLOCK_LEN,
};
pub use session::{
    GuardError, Protection, RecvGuard, RecvOutcome, SendGuard, Session, SessionError, Side,
    TAG_BYTES_PER_MESSAGE,
};
pub use t3s_tape::{resync_holder_to_issuer, ResyncOutcome};
pub use wire::{decode_frame, encode_frame, Frame, FrameType, HEADER_LEN, TAG_LEN, WIRE_VERSION};
