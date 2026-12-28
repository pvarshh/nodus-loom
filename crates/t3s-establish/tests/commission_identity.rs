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

//! Round-2 regression: a commission mints its OWN stream id. The former
//! pair-derived identity made every re-commission re-issue the same stream
//! id, and the same-stream-id re-issue had three concrete consequences on
//! the endpoint side (the persisted re-delivery check fired on legitimate
//! re-commissions, a coordinator retry drove fresh deliveries into the
//! previous attempt's tape positions, and a recorded delivery from a
//! previous commission was indistinguishable from the current commission's
//! recovery replay). Two commissions to one endpoint are two distinct
//! tapes; this test pins that.

use t3s_establish::kdc::{KdcId, KdcNode, TAPE_KEY_BYTES, TAPE_MIN_BYTES};
use t3s_establish::source::DeterministicSource;
use t3s_tape::EndpointTag;

fn node(seed: u64) -> KdcNode {
    KdcNode::new(KdcId([7; 8]), Box::new(DeterministicSource::seeded(seed)))
}

#[test]
fn two_commissions_to_one_endpoint_mint_distinct_stream_ids() {
    let mut kdc = node(7);
    let endpoint = EndpointTag([9; 8]);
    let (tape_one, _) = kdc
        .commission_tape(endpoint, TAPE_MIN_BYTES)
        .expect("first commission");
    let (tape_two, _) = kdc
        .commission_tape(endpoint, TAPE_MIN_BYTES)
        .expect("second commission");
    assert_ne!(
        tape_one.stream, tape_two.stream,
        "a re-commission must not re-issue the same stream id"
    );
    // The head stays the KDC's id (the demo's replay routing reads it).
    assert_eq!(tape_one.stream.0[..8], [7u8; 8]);
    assert_eq!(tape_two.stream.0[..8], [7u8; 8]);
}

#[test]
fn deterministic_sources_keep_the_demo_transcript_reproducible() {
    // The same seed must mint the same id sequence (the demo's --seed
    // reproducibility contract survives the per-commission identity).
    let mut kdc_a = node(11);
    let mut kdc_b = node(11);
    let endpoint = EndpointTag([5; 8]);
    let (a_one, _) = kdc_a
        .commission_tape(endpoint, TAPE_KEY_BYTES + 512)
        .expect("a one");
    let (a_two, _) = kdc_a
        .commission_tape(endpoint, TAPE_KEY_BYTES + 512)
        .expect("a two");
    let (b_one, _) = kdc_b
        .commission_tape(endpoint, TAPE_KEY_BYTES + 512)
        .expect("b one");
    let (b_two, _) = kdc_b
        .commission_tape(endpoint, TAPE_KEY_BYTES + 512)
        .expect("b two");
    assert_eq!(a_one.stream, b_one.stream, "same seed, same first id");
    assert_eq!(a_two.stream, b_two.stream, "same seed, same second id");
    assert_ne!(a_one.stream, a_two.stream, "distinct commissions");
}
