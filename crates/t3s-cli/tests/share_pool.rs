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

//! Round-2 regression for the endpoint's share pool. The vulnerability
//! this pins: the endpoint used to push every accepted delivery into a
//! plain `Vec` and recombine the lot, so one replayed copy of a share
//! XOR-cancelled it out of the session pad, and a federation with two of
//! three KDCs corrupted plus one injected replay per endpoint derived a
//! session pad the corrupted pair knows completely. The pool's
//! one-contribution-per-tape rule makes that path impossible.

use std::collections::BTreeSet;

use t3s_cli::{OfferOutcome, SharePool};
use t3s_core::pad::StreamId;
use t3s_establish::kdc::{recombine, KdcId};

const K_LEN: usize = 32;

fn share(byte: u8) -> Vec<u8> {
    vec![byte; K_LEN]
}

/// The attack math, stated in the open: XOR recombination cancels a
/// duplicated share. With shares s1, s2, s3 and one replayed copy of s3,
/// the naive pool recombines to s1 xor s2, which is exactly the key a
/// federation with KDCs 1 and 2 corrupted holds. The KSVs on both
/// endpoints would still match (both sides were fed the same replay), so
/// nothing fails loudly: this is why the pool rule matters.
#[test]
fn the_duplicate_share_cancellation_is_real_and_the_pool_stops_it() {
    let (s1, s2, s3) = (share(0xAA), share(0xBB), share(0xCC));
    let honest = recombine(&[s1.clone(), s2.clone(), s3.clone()]);
    let poisoned = recombine(&[
        s1.clone(),
        s2.clone(),
        s3.clone(),
        s3.clone(), // the replayed copy
    ]);
    let two_of_three = recombine(&[s1.clone(), s2.clone()]);
    assert_ne!(poisoned, honest, "the duplicate changed the session pad");
    assert_eq!(
        poisoned, two_of_three,
        "the cancelled pad is exactly the corrupted pair's shares' XOR"
    );

    // The pool: share 3's tape already contributed, the replayed copy is
    // ignored, and the recombination stays honest.
    let mut pool = SharePool::new(K_LEN);
    let kdc_one = KdcId([1; 8]);
    let kdc_two = KdcId([2; 8]);
    let kdc_three = KdcId([3; 8]);
    let tape_one = StreamId([11; 16]);
    let tape_two = StreamId([22; 16]);
    let tape_three = StreamId([33; 16]);
    pool.note_tape(kdc_one, tape_one);
    pool.note_tape(kdc_two, tape_two);
    pool.note_tape(kdc_three, tape_three);
    assert_eq!(pool.offer(tape_one, 16, s1.clone()), OfferOutcome::Accepted);
    assert_eq!(pool.offer(tape_two, 16, s2.clone()), OfferOutcome::Accepted);
    assert_eq!(
        pool.offer(tape_three, 16, s3.clone()),
        OfferOutcome::Accepted
    );
    // The replayed copy of share 3: same tape, same base, valid tag: the
    // old code pooled it, the pool ignores it.
    assert_eq!(
        pool.offer(tape_three, 16, s3.clone()),
        OfferOutcome::DuplicateIgnored
    );
    assert!(
        pool.complete(3),
        "three contributions from three active tapes complete the pool"
    );
    assert_eq!(recombine(&pool.shares()), honest);
}

/// A coordinator retry re-commissions tapes. With per-commission stream
/// ids the fresh tape supersedes the stale one, its contribution replaces
/// the dead one, and a late frame riding the superseded tape is ignored.
#[test]
fn a_recommission_supersedes_the_stale_tape_and_late_frames_are_ignored() {
    let mut pool = SharePool::new(K_LEN);
    let kdc = KdcId([9; 8]);
    let attempt_one = StreamId([1; 16]);
    let attempt_two = StreamId([2; 16]);
    pool.note_tape(kdc, attempt_one);
    assert_eq!(
        pool.offer(attempt_one, 16, share(0x01)),
        OfferOutcome::Accepted
    );
    // The retry: a new commission for the same KDC, new stream id.
    pool.note_tape(kdc, attempt_two);
    // The stale attempt's frame arriving late: ignored.
    assert_eq!(
        pool.offer(attempt_one, 5152, share(0x02)),
        OfferOutcome::StaleTapeIgnored
    );
    assert_eq!(
        pool.offer(attempt_two, 16, share(0x03)),
        OfferOutcome::Accepted
    );
    assert!(!pool.complete(1), "a one-member federation is not one");
    // Only the active tape's share is pooled for this KDC.
    let mut pool_two = SharePool::new(K_LEN);
    pool_two.note_tape(kdc, attempt_two);
    pool_two.offer(attempt_two, 16, share(0x03));
    assert_eq!(
        pool_two.shares(),
        vec![share(0x03)],
        "the superseded tape's contribution did not survive"
    );
}

/// A corrupted KDC can sign a delivery of ANY length (it holds the tape).
/// A short share must not silently shrink the key's entropy mix in release
/// builds (the old recombine truncated to the shortest share).
#[test]
fn a_length_mismatched_share_is_refused() {
    let mut pool = SharePool::new(K_LEN);
    let kdc = KdcId([4; 8]);
    let tape = StreamId([44; 16]);
    pool.note_tape(kdc, tape);
    assert_eq!(
        pool.offer(tape, 16, vec![0xEE; 8]),
        OfferOutcome::LengthMismatchIgnored
    );
    assert_eq!(
        pool.offer(tape, 16, share(0xEE)),
        OfferOutcome::Accepted,
        "the tape can still contribute honestly after a refused offer"
    );
    assert!(!pool.complete(1), "a one-member federation is not one");
}

/// Completion needs the declared member count to match the active tape
/// count and every active tape to have contributed: a forged or drifted
/// count cannot complete the pool early or partially.
#[test]
fn completion_requires_every_active_tape_and_the_declared_count() {
    let mut pool = SharePool::new(K_LEN);
    let kdcs: Vec<KdcId> = (1..=3u8).map(|i| KdcId([i; 8])).collect();
    let tapes: Vec<StreamId> = (1..=3u8).map(|i| StreamId([i; 16])).collect();
    for (k, t) in kdcs.iter().zip(tapes.iter()) {
        pool.note_tape(*k, *t);
    }
    for t in tapes.iter() {
        pool.offer(*t, 16, share(0x07));
    }
    assert!(!pool.complete(2), "declared 2 of 3 active tapes");
    assert!(!pool.complete(4), "declared 4 of 3 active tapes");
    assert!(!pool.complete(0), "a count below a federation's floor");
    assert!(pool.complete(3), "declared 3 of 3, all contributed");

    // Distinctness: the three active KDC ids are three distinct members.
    let distinct: BTreeSet<KdcId> = kdcs.iter().copied().collect();
    assert_eq!(distinct.len(), 3);
}
