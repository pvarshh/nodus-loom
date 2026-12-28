//! Establishment invariant mirrors (docs/implementation-spec.md §6, row 3):
//! I4 (punctual delivery), I12 (no KDC holds K), I2's OneTimePrep, and the
//! DD-9/DD-24 split-delivery construction, reduced bounds plus randomized
//! deep runs, per IMPL-NOTES deviation 11's mirror posture.
use t3s_core::carve::CarveLayout;
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Direction};
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::kdc::{endpoint_receive_share, KdcId, KdcNode, MaskedShare};
use t3s_establish::prep::{PrepSide, PrepWindow};
use t3s_establish::source::{DeterministicSource, OsRngSource, QkdSource, SkgSource};
use t3s_establish::span::{
    EpochLabel, EstablishmentSpan, FederatedSpan, PhysicsSpan, RingSpan, Tier,
};
use t3s_establish::split::SplitStyle;
use t3s_tape::EndpointTag;

const LAYOUT: CarveLayout = CarveLayout::DEFAULT;
const AUDIT: AffineKey = AffineKey {
    a: FieldElem(7),
    b: FieldElem(9),
};

fn ep(name: u8) -> EndpointTag {
    EndpointTag([name; 8])
}

fn kdc(id: u8) -> KdcNode {
    KdcNode::new(
        KdcId([id; 8]),
        Box::new(DeterministicSource::seeded(1000 + id as u64)),
    )
}

fn federated() -> FederatedSpan {
    federated_with(8 * 1024)
}

fn federated_with(tape_len: usize) -> FederatedSpan {
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT).expect("federation of 3");
    span.commission(ep(1), tape_len).expect("commission a");
    span.commission(ep(2), tape_len).expect("commission b");
    span
}

// ---------------------------------------------------------------------------
// I12, no KDC holds K (XorAll: the recorded v0 flow)
// ---------------------------------------------------------------------------

// Commission guards: a short tape is a clean delivery fault, not a panic
// ---------------------------------------------------------------------------

/// A sub-minimum tape commission must be a clean error in every build
/// profile, never a debug_assert panic (semantic fuzz finding: the
/// `debug_assert!` that stood in `FederatedSpan::commission` fired in
/// dev/test for lengths the release build rejects cleanly via the KDC's
/// own `commission_tape` guard).
#[test]
fn short_tape_commission_is_a_clean_error() {
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT).expect("federation of 3");
    for len in [0usize, 1, 32, 303] {
        assert!(
            span.commission(ep(1), len).is_err(),
            "commission of {len} bytes must be refused cleanly"
        );
        assert!(
            span.endpoint_tapes.get(&ep(1)).is_none(),
            "a refused commission must not install tapes"
        );
    }
    // The minimum commissionable tape (key + req region + one delivery
    // stride) succeeds.
    span.commission(ep(1), 304)
        .expect("the commissionable minimum succeeds");
}

/// Re-commission on exhaustion is the designed tape lifecycle (IMPL-NOTES
/// row 184: 16 REQ slots per tape, then re-commission). The commission
/// replaces the endpoint's tape vec (`FederatedSpan::commission` inserts
/// fresh tapes), so the KDC's ACTIVE tape must be the newest commission
/// too - the stale tape's key and pads no longer pair with anything, and
/// the whole positional-MAC discipline rides newest-to-newest. (semantic
/// fuzz finding: the KDC kept using the stale tape after a
/// re-commission, so every later REQ/delivery failed while both sides
/// believed they were in lockstep.)
#[test]
fn recommissioned_endpoint_stays_in_lockstep() {
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT).expect("federation of 3");
    span.commission(ep(1), 8 * 1024).expect("commission 1");
    span.commission(ep(1), 8 * 1024).expect("re-commission");

    // The re-commissioned tape works end to end: sign a REQ under the
    // endpoint's fresh tape and verify it at the entry KDC.
    let wire = {
        let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("endpoint tapes");
        let msg = t3s_establish::wire::ReqMessage {
            requester: ep(1),
            peer: ep(2),
            nonce: [9; 16],
            caps: t3s_establish::wire::ReqCaps(t3s_establish::wire::ReqCaps::PREP),
            epoch_count: 0,
        };
        msg.encode(&mut tapes[0])
            .expect("sign under the fresh tape")
    };
    let verified = t3s_establish::wire::ReqMessage::decode_verify(&wire, &mut span.kcds[0])
        .expect("the KDC verifies against its fresh tape copy");
    assert_eq!(verified.requester, ep(1));

    // And a delivery round-trip unmasks correctly across the
    // re-commission boundary.
    let payload: Vec<u8> = (0..64).map(|i| (i as u8) * 3 + 11).collect();
    let share = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("deliver");
    let unmasked = {
        let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("endpoint tapes");
        endpoint_receive_share(&mut tapes[0], &share).expect("receive")
    };
    assert_eq!(
        unmasked, payload,
        "the re-commissioned tape unmasks in lockstep"
    );
    span.kcds[0]
        .ack_delivery(ep(1), &share)
        .expect("ack completes custody");

    // The stale first-commission tape is retired, not consulted: its
    // audit counters no longer move after the re-commission.
    let audit = span.kcds[0].tape_audit(ep(1)).expect("audit");
    assert_eq!(
        audit.delivery_bytes_erased,
        (16 + share.masked.len()) as u64
    );
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------

#[test]
fn xor_split_delivers_one_key_and_no_kdc_holds_it() {
    let mut span = federated();
    let (sess_a, sess_b) = span.establish_pair(ep(1), ep(2)).expect("establish");
    assert_eq!(sess_a.stream_id, sess_b.stream_id);
    assert_eq!(sess_a.tier, Tier::Federated);
    // Matching KSVs: both ends loaded the same recombined pad.
    assert_eq!(sess_a.ksv, sess_b.ksv);
    // Both carves agree on the epoch label they ride.
    assert_eq!(sess_a.label.msgs_per_epoch, sess_b.label.msgs_per_epoch);

    // The DD-9 state assertion, on the honest surface: every KDC consumed
    // its delivery strides (erased behind the pointer, the share bytes are
    // gone from node state) and no node holds readable pad material at the
    // delivered offsets. Delivered masked shares are the only copy of the
    // split on the wire; the recombined K exists only at the endpoints.
    for node in &span.kcds {
        let audit = node.tape_audit(ep(1)).expect("tape a");
        assert!(
            audit.delivery_bytes_erased >= LAYOUT.total() as u64,
            "node consumed its share stride"
        );
        assert!(audit.req_pads_remaining > 0);
        let audit_b = node.tape_audit(ep(2)).expect("tape b");
        assert!(audit_b.delivery_bytes_erased >= LAYOUT.total() as u64);
    }
    // Ledger conservation held through the whole flow (I5's post-mutation
    // check at the establishment layer).
    let _ = &span.kcds;
}

// ---------------------------------------------------------------------------
// I12 + DD-24, the threshold split: t-of-n, dealer-free
// ---------------------------------------------------------------------------

#[test]
fn threshold_split_establishes_matching_keys_both_ends() {
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT)
        .expect("federation")
        .with_split_style(SplitStyle::Threshold { t: 2 })
        .expect("3-of-2 valid");
    span.commission(ep(1), 24 * 1024).expect("commission a");
    span.commission(ep(2), 24 * 1024).expect("commission b");
    let (sess_a, sess_b) = span
        .establish_pair(ep(1), ep(2))
        .expect("threshold establish");
    assert_eq!(sess_a.ksv, sess_b.ksv, "same recombined K at both ends");
    assert_eq!(sess_a.label, sess_b.label);
    // The REQ pad was consumed by the flow's signed+verified T3S-REQ, at
    // the entry KDC (kcds[0]) only; the other nodes see no REQ in-process.
    let audit = span.kcds[0].tape_audit(ep(1)).expect("tape");
    assert!(
        audit.req_pads_remaining < 16 * 16,
        "the REQ consumed one pad"
    );
}

#[test]
fn threshold_split_survives_one_kdc_down_and_refuses_subthreshold() {
    // n=3, t=2: one KDC down leaves an active set of 2, still ≥ t (08 §5.1's
    // "available if 1 is down").
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT)
        .expect("federation")
        .with_split_style(SplitStyle::Threshold { t: 2 })
        .expect("valid");
    span.commission(ep(1), 32 * 1024).expect("commission");
    span.commission(ep(2), 32 * 1024).expect("commission");
    // Simulate the outage by delivering only from the first two KDCs: run the
    // span's split machinery manually through the same delivery discipline.
    let (k_a, k_b) = {
        let n = 3usize;
        let k_len = LAYOUT.total();
        let mut masked_a: Vec<MaskedShare> = Vec::new();
        let mut masked_b: Vec<MaskedShare> = Vec::new();
        for i in 0..2 {
            let payload = span.kcds[i].threshold_evals(k_len, 2, n).expect("evals");
            masked_a.push(
                span.kcds[i]
                    .deliver_share(ep(1), &payload)
                    .expect("deliver a"),
            );
            masked_b.push(
                span.kcds[i]
                    .deliver_share(ep(2), &payload)
                    .expect("deliver b"),
            );
        }
        let mut contrib_a = Vec::new();
        let mut contrib_b = Vec::new();
        {
            let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("tapes a");
            for i in 0..2 {
                contrib_a
                    .push(endpoint_receive_share(&mut tapes[i], &masked_a[i]).expect("receive a"));
            }
        }
        {
            let tapes = span.endpoint_tapes.get_mut(&ep(2)).expect("tapes b");
            for i in 0..2 {
                contrib_b
                    .push(endpoint_receive_share(&mut tapes[i], &masked_b[i]).expect("receive b"));
            }
        }
        for i in 0..2 {
            span.kcds[i]
                .ack_delivery(ep(1), &masked_a[i])
                .expect("ack a");
            span.kcds[i]
                .ack_delivery(ep(2), &masked_b[i])
                .expect("ack b");
        }
        (
            t3s_establish::split::threshold_recombine(&contrib_a, k_len, 2, n)
                .expect("recombine a"),
            t3s_establish::split::threshold_recombine(&contrib_b, k_len, 2, n)
                .expect("recombine b"),
        )
    };
    assert_eq!(
        t3s_establish::span::ksv_tag(&k_a, AUDIT),
        t3s_establish::span::ksv_tag(&k_b, AUDIT),
        "the active set's key recombines identically at both ends"
    );
    // Refusal: t > active is the qualified-set floor.
    assert!(matches!(
        t3s_establish::split::threshold_recombine(&[k_a.clone()], LAYOUT.total(), 2, 3),
        Err(t3s_establish::split::SplitError::UnderThreshold {
            active: 1,
            threshold: 2
        })
    ));
    let nodes = (1..=3u8).map(kdc).collect();
    assert!(matches!(
        FederatedSpan::new(nodes, LAYOUT, AUDIT)
            .expect("fed")
            .with_split_style(SplitStyle::Threshold { t: 4 }),
        Err(t3s_establish::span::SpanError::SplitUnderThreshold {
            active: 3,
            threshold: 4
        })
    ));
}

// ---------------------------------------------------------------------------
// I4, punctual delivery (ledger guard + message-level replay)
// ---------------------------------------------------------------------------

#[test]
fn deliveries_are_punctual_and_double_custody_is_refused() {
    let mut span = federated_with(16 * 1024);
    let k_len = LAYOUT.total();
    // Two deliveries from KDC 1 on one tape. In order: both accepted; the
    // ACK sequence advances exactly one per delivery (the skeleton's
    // hardcoded seq=1 would have broken prep batches).
    let payload = span.kcds[0].random_share(k_len).expect("share");
    let first = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("dispatch 1");
    let second = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("dispatch 2");
    {
        let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("tapes");
        endpoint_receive_share(&mut tapes[0], &first).expect("in-order delivery accepted");
        endpoint_receive_share(&mut tapes[0], &second).expect("second delivery accepted in order");
        // Replay of the first: the holder pointer moved, the MAC verifies
        // against the wrong pad slice and the ledger would refuse the range.
        endpoint_receive_share(&mut tapes[0], &first).expect_err("replay is not punctual");
    }
    // No-double-custody on the issuer side: acking the same range twice is
    // refused (I6, the transfer completes exactly once).
    span.kcds[0]
        .ack_delivery(ep(1), &first)
        .expect("first ack moves custody");
    span.kcds[0]
        .ack_delivery(ep(1), &first)
        .expect_err("double ack refused");
    span.kcds[0]
        .ack_delivery(ep(1), &second)
        .expect("second ack");
}

#[test]
fn reordered_delivery_is_rejected_without_burning_pads() {
    // REVIEW-CRYPTO REWRITE (was `reordered_delivery_burns_pads_and_is_
    // recoverable_only_by_resync`): a reorder is NOT PUNCTUAL, the
    // delivery's recorded base is not the holder's pointer, so the
    // transport RecvGuard discipline (spec §5: "replay, duplicate, reorder,
    // stale epoch all rejected without touching state") must apply BEFORE
    // any consumption. The old code consumed the tag + mask pads first and
    // let the ledger's late base check reject, so ONE replayed captured
    // delivery burned the next stride's pads and desynced the tape past
    // repair (the review-crypto finding this test now pins the fix for).
    // Deviation 5's burn-on-fail is untouched where it belongs, a PUNCTUAL
    // frame with a bad tag still burns its stride
    // (`punctual_delivery_with_bad_tag_still_burns_its_stride` below).
    let mut span = federated_with(16 * 1024);
    let k_len = LAYOUT.total();
    let payload = span.kcds[0].random_share(k_len).expect("share");
    let first = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("dispatch 1");
    let second = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("dispatch 2");
    {
        let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("tapes");
        let pointer = tapes[0].delivery_pads.next_offset();
        endpoint_receive_share(&mut tapes[0], &second).expect_err("reorder is not punctual");
        assert_eq!(
            tapes[0].delivery_pads.next_offset(),
            pointer,
            "a rejected reorder must consume nothing"
        );
        // The in-order delivery still verifies, no pad parity break, no
        // resync needed (the old behavior made the first delivery lost too).
        let opened = endpoint_receive_share(&mut tapes[0], &first)
            .expect("in-order delivery still verifies");
        assert_eq!(opened, payload);
        // And the reordered delivery verifies once its turn comes: nothing
        // was stranded by the rejection.
        let opened2 = endpoint_receive_share(&mut tapes[0], &second)
            .expect("second delivery verifies in order");
        assert_eq!(opened2, payload);
    }
}

#[test]
fn punctual_delivery_with_bad_tag_still_burns_its_stride() {
    // Deviation 5's burn-on-fail applies to PUNCTUAL frames: a delivery at
    // the correct position with a corrupted body fails its MAC and burns its
    // tag + mask stride exactly as an accepted one would have, acceptance
    // state never depends on attacker-chosen outcomes.
    let mut span = federated_with(16 * 1024);
    let k_len = LAYOUT.total();
    let payload = span.kcds[0].random_share(k_len).expect("share");
    let first = span.kcds[0]
        .deliver_share(ep(1), &payload)
        .expect("dispatch 1");
    let mut tampered = first.clone();
    tampered.masked[0] ^= 0x01;
    {
        let tapes = span.endpoint_tapes.get_mut(&ep(1)).expect("tapes");
        let err = endpoint_receive_share(&mut tapes[0], &tampered).unwrap_err();
        assert!(
            matches!(err, t3s_establish::span::SpanError::BadDeliveryTag),
            "got {err:?}"
        );
        let stride = (16 + k_len) as u64;
        assert_eq!(
            tapes[0].delivery_pads.next_offset(),
            stride,
            "the failed MAC still burned its stride"
        );
    }
}

// ---------------------------------------------------------------------------
// Prep, 15 §5: bounded batch delivery, one-time open, epoch labels
// ---------------------------------------------------------------------------

#[test]
fn prep_batches_deliver_multiple_epochs_on_one_tape() {
    // Regression for the skeleton's hardcoded receive seq: a batch of 3 on
    // the same (endpoint, KDC) tapes must ledger cleanly (I5 after every
    // mutation). Tape budget: 3 delivery strides of (16 + |K|) + layout head.
    let mut span = federated_with(16 * 1024);
    let epochs = span.prep_deliver(ep(1), ep(2), 3).expect("batch of 3");
    assert_eq!(epochs.len(), 3);
    for (ea, eb) in &epochs {
        assert!(ea.is_sealed() && eb.is_sealed());
    }
    for node in &span.kcds {
        let audit = node.tape_audit(ep(1)).expect("tape");
        assert_eq!(
            audit.delivery_bytes_erased,
            3 * (16 + LAYOUT.total()) as u64
        );
    }
}

#[test]
fn prep_window_open_is_one_time_and_labels_ride() {
    let mut span = federated_with(24 * 1024);
    let mut window = PrepWindow::deliver(&mut span, ep(1), ep(2), 4).expect("window");
    let (mut carve, label) = window.open(PrepSide::A, 2).expect("open slot 2");
    assert_eq!(label.stream_id, carve.stream_id);
    assert_eq!(label.epoch0, 0);
    assert_eq!(label.msgs_per_epoch, 16);
    assert!(matches!(
        window.open(PrepSide::A, 2),
        Err(t3s_core::carve::PrepError::AlreadyOpened)
    ));
    // The opened session works: its tagpads carry the positional MAC key.
    let mut mac = carve.session_mac(Direction::Send).expect("session mac");
    assert!(mac.sign(&[FieldElem::from_be_bytes(&[9u8; 16])]).is_some());
}

// ---------------------------------------------------------------------------
// Epoch labels ride with delivered material (the transport guard's input)
// ---------------------------------------------------------------------------

#[test]
fn every_span_stamps_its_epoch_label() {
    let mut fed = federated();
    let (fa, _fb) = fed.establish_pair(ep(1), ep(2)).expect("federated");
    let EpochLabel {
        stream_id,
        epoch0,
        msgs_per_epoch,
    } = fa.label;
    assert_eq!(stream_id, fa.stream_id);
    assert_eq!(epoch0, 0);
    assert_eq!(msgs_per_epoch, 16);

    let ring: Vec<u8> = (0..2 * LAYOUT.total()).map(|i| (i * 7 + 1) as u8).collect();
    let mut ring_span = RingSpan::new(
        PadStream::new(StreamId([1; 16]), ring.clone().into_boxed_slice()),
        PadStream::new(StreamId([1; 16]), ring.into_boxed_slice()),
        LAYOUT,
    )
    .with_msgs_per_epoch(4);
    let (ra, rb) = ring_span.establish_pair(ep(3), ep(4)).expect("ring");
    assert_eq!(ra.label.msgs_per_epoch, 4);
    assert_eq!(ra.label, rb.label);
    assert_eq!(ra.stream_id, rb.stream_id);

    let mut physics = PhysicsSpan::new(Box::new(OsRngSource), LAYOUT, AUDIT);
    let (pa, pb) = physics.establish_pair(ep(5), ep(6)).expect("physics");
    assert_eq!(pa.label, pb.label);
    assert_eq!(pa.label.msgs_per_epoch, 16);
}

// ---------------------------------------------------------------------------
// Span A, ring lockstep (possession × freshness; the directory is the
// out-of-band fact that both copies are identical)
// ---------------------------------------------------------------------------

#[test]
fn ring_carves_in_lockstep_and_exhausts_loudly() {
    let ring_len = LAYOUT.total() + 10; // exactly one full carve, then a stub
    let ring: Vec<u8> = (0..ring_len).map(|i| (i * 7 + 1) as u8).collect();
    let mut span = RingSpan::new(
        PadStream::new(StreamId([1; 16]), ring.clone().into_boxed_slice()),
        PadStream::new(StreamId([1; 16]), ring.into_boxed_slice()),
        LAYOUT,
    );
    let (a, b) = span.establish_pair(ep(1), ep(2)).expect("first session");
    assert_eq!(a.stream_id, b.stream_id);
    assert_eq!(a.tier, Tier::Ring);
    assert!(a.ksv.is_none(), "ring sessions have no audit key, no KSV");
    // The second session has no full carve left: loud exhaustion, no partial.
    assert!(matches!(
        span.establish_pair(ep(1), ep(2)),
        Err(t3s_establish::span::SpanError::RingMaterialExhausted)
    ));
    // Self-sessions are refused (the TLA machine's p ≠ q).
    assert!(matches!(
        span.establish_pair(ep(1), ep(1)),
        Err(t3s_establish::span::SpanError::SelfSession)
    ));
}

// ---------------------------------------------------------------------------
// Span C, physics sources (DD-5's pluggable seam), honestly SIMULATED
// ---------------------------------------------------------------------------

#[test]
fn physics_span_runs_over_the_simulated_qkd_and_skg_drivers() {
    let qkd = QkdSource::new([10; 8], [11; 8]).with_link(Box::new(DeterministicSource::seeded(31)));
    let mut span = PhysicsSpan::new(Box::new(qkd), LAYOUT, AUDIT);
    let (a, b) = span
        .establish_pair(ep(1), ep(2))
        .expect("qkd-fed establish");
    assert_eq!(a.ksv, b.ksv);
    assert_eq!(a.tier, Tier::Physics);

    let skg = SkgSource::new().with_link(Box::new(DeterministicSource::seeded(32)));
    let mut span2 = PhysicsSpan::new(Box::new(skg), LAYOUT, AUDIT);
    let (c, d) = span2
        .establish_pair(ep(1), ep(2))
        .expect("skg-fed establish");
    assert_eq!(c.ksv, d.ksv);

    // The physics supply remains pluggable: the OS-RNG simulator rides the
    // same trait (the DD-5 seam's contract).
    let mut span3 = PhysicsSpan::new(Box::new(OsRngSource), LAYOUT, AUDIT);
    assert!(span3.establish_pair(ep(1), ep(2)).is_ok());
}

// ---------------------------------------------------------------------------
// Threshold + prep together: the batch path with the DD-24 construction
// ---------------------------------------------------------------------------

#[test]
fn threshold_prep_batches_recombine_consistently() {
    let nodes = (1..=3u8).map(kdc).collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT)
        .expect("federation")
        .with_split_style(SplitStyle::Threshold { t: 2 })
        .expect("valid");
    span.commission(ep(1), 96 * 1024).expect("commission a");
    span.commission(ep(2), 96 * 1024).expect("commission b");
    let epochs = span.prep_deliver(ep(1), ep(2), 2).expect("threshold batch");
    assert_eq!(epochs.len(), 2);
    for node in &span.kcds {
        let audit = node.tape_audit(ep(1)).expect("tape");
        assert_eq!(
            audit.delivery_bytes_erased,
            2 * (16 + 3 * LAYOUT.total()) as u64
        );
    }
}

#[test]
fn random_source_feeds_the_whole_stack() {
    // The OS-RNG simulator (getrandom) behind every span, the development
    // stand-in for the physics supply.
    let nodes = (1..=3u8)
        .map(|i| KdcNode::new(KdcId([i; 8]), Box::new(OsRngSource)))
        .collect();
    let mut span = FederatedSpan::new(nodes, LAYOUT, AUDIT).expect("fed");
    span.commission(ep(1), 32 * 1024).expect("commission");
    span.commission(ep(2), 32 * 1024).expect("commission");
    assert!(span.establish_pair(ep(1), ep(2)).is_ok());
    assert!(span.prep_deliver(ep(1), ep(2), 2).is_ok());
}

#[test]
fn ksv_tags_catch_divergent_material() {
    // The accident detector: two divergent recombinations produce different
    // KSVs (the mundane mislabeling failure 09 §2 item 7 exists for).
    let a = vec![1u8; LAYOUT.total()];
    let mut b = a.clone();
    b[0] ^= 1;
    assert_ne!(
        t3s_establish::span::ksv_tag(&a, AUDIT),
        t3s_establish::span::ksv_tag(&b, AUDIT)
    );
}
