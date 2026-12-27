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

//! Fuzz target: the T3SL v1 event-log codec and the ledger replay it feeds
//! (`t3s-tape::store` + `t3s-tape::ledger`) — the persistence /
//! replay / corruption surface.
//!
//! Oracles:
//! 1. Canonical bytes: the format is fixed-width and injective, so a log
//!    that decodes must re-encode to the very bytes it came from.
//! 2. Replay: both ledger views (issuer, holder) must consume the decoded
//!    log with a clean result or a clean error — never a panic.

#![no_main]
use libfuzzer_sys::fuzz_target;
use t3s_core::StreamId;
use t3s_tape::{decode_log, encode_log, EventLogStore};

fuzz_target!(|data: &[u8]| {
    let Ok(events) = decode_log(data) else { return };
    assert_eq!(
        encode_log(&events),
        data,
        "T3SL decode→encode must be byte-identical (canonical format)"
    );
    let store = EventLogStore::from_bytes(data).expect("from_bytes must agree with decode_log");
    let stream = StreamId([7; 16]);
    let _ = store.load_issuer(stream);
    let _ = store.load_holder(stream);
});
