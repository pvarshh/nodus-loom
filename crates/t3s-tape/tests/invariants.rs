//! The tape crate's invariant mirrors (docs/implementation-spec.md §6):
//! every test here is a named invariant's runtime mirror, sized to CI.
//! Reduced bounds + randomized deep runs; the full-scale TLC bounds remain
//! the proof cluster's job (CustodyLedger: 418,652 states).
//!
//! | Invariant | Test |
//! |---|---|
//! | I5 LEDGER CONSERVATION after every mutation (F-05, runtime) | `conservation_holds_after_every_mutation` |
//! | 09 §1.1 volume-bounded, countable compromise | `stolen_ledger_reveals_bounded_countable_compromise` |
//! | Send-guard ledger mirror: epoch stamps + watermark rejection | `watermark_rejects_replayed_skipped_and_lagging_consumption` |
//! | Supersession lifecycle (09 §3) | `supersession_freezes_the_lifecycle` |
//! | Destruction-certificate chain of custody (IT-authenticated) | `cert_chain_is_tamper_evident` |
//! | I8 FORK-FREEDOM (holder side) + load-time corruption refusal | `holder_replay_is_fork_free_and_refuses_corruption` |
//! | Persistence roundtrip through the byte codec | `event_log_store_roundtrips_and_loads` |
use t3s_core::field::FieldElem;
use t3s_core::mac::AffineKey;
use t3s_core::pad::{PadStream, StreamId};
use t3s_tape::ledger::{
    ByteRange, ConservationError, ConsumeWatermark, ConsumptionStamp, DestructionCert, EventKind,
    HolderLedger, IssuerLedger, WriteOffReason,
};
use t3s_tape::{
    audit_report, resync_holder_to_issuer, CertChain, EndpointTag, EventLogStore, LedgerEvent,
    WitnessId,
};

fn stream() -> StreamId {
    StreamId([9; 16])
}

fn successor_stream() -> StreamId {
    StreamId([10; 16])
}

fn endpoint() -> EndpointTag {
    EndpointTag([1; 8])
}

fn audit_key() -> AffineKey {
    AffineKey {
        a: FieldElem(11),
        b: FieldElem(22),
    }
}

/// Deterministic xorshift (the mirrors must be reproducible; no external
/// rng dependency, the dep list is the thesis).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One full double-entry delivery: issue → dispatch → receive → ack. The
/// issuer counts DISPATCHES (`dispatch_seq`), the holder counts RECEIVES
/// (`ack_seq`), the two counters advance independently, exactly like the
/// wire's two directions.
fn deliver(
    issuer: &mut IssuerLedger,
    holder: &mut HolderLedger,
    range: ByteRange,
    dispatch_seq: u64,
    ack_seq: u64,
) {
    issuer.issue(range).expect("issue");
    issuer
        .dispatch(range, endpoint(), dispatch_seq, 0)
        .expect("dispatch");
    holder.receive(range, endpoint(), ack_seq).expect("receive");
    issuer.ack(range, endpoint(), ack_seq).expect("ack");
}

/// I5 (F-05) as a RUNTIME invariant: after EVERY mutation on either ledger,
/// the conservation identity holds against both the counters and the range
/// sets, and the ledger never poisons under honest operation.
#[test]
fn conservation_holds_after_every_mutation() {
    let mut rng = Rng::new(0xD0_0D_F0_0D);
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());
    let mut next_base = 0u64;
    let mut next_dispatch = 1u64;
    let mut next_ack = 1u64;

    for round in 0..200 {
        match rng.below(6) {
            // Full double entry: custody completes (after a resync if an
            // earlier in-flight loss left the holder behind, the punctual
            // receive guard refuses skips, exactly as the wire does).
            0 | 4 => {
                if holder.next_offset() < next_base {
                    resync_holder_to_issuer(&mut holder, &mut issuer).expect("resync");
                }
                let range = ByteRange::new(next_base, 8 + rng.below(56));
                next_base += range.len;
                deliver(&mut issuer, &mut holder, range, next_dispatch, next_ack);
                next_dispatch += 1;
                next_ack += 1;
            }
            // In-flight: dispatched, not acked (the gap the next delivery resyncs over).
            1 => {
                let range = ByteRange::new(next_base, 8 + rng.below(56));
                next_base += range.len;
                issuer.issue(range).expect("issue");
                issuer
                    .dispatch(range, endpoint(), next_dispatch, 0)
                    .expect("dispatch");
                next_dispatch += 1;
            }
            // The holder spends one reserved range (generic consumption).
            2 => {
                let reserved = holder.received_ranges();
                if !reserved.is_empty() {
                    let range = reserved[rng.below(reserved.len() as u64) as usize];
                    holder.consume(range).expect("consume");
                }
            }
            // The issuer burns one outstanding range (lost in flight).
            3 => {
                let outstanding = issuer.outstanding_ranges();
                if !outstanding.is_empty() {
                    let range = outstanding[rng.below(outstanding.len() as u64) as usize];
                    let reason = if rng.below(2) == 0 {
                        WriteOffReason::LostInFlight
                    } else {
                        WriteOffReason::BurnedOnSignal
                    };
                    issuer.write_off(range, reason).expect("write off");
                }
            }
            // Explicit halt-and-resync: burns the gap (and with it every
            // outstanding range below the issuer pointer).
            _ => {
                resync_holder_to_issuer(&mut holder, &mut issuer).expect("resync");
            }
        }
        issuer
            .check_conservation()
            .unwrap_or_else(|e| panic!("issuer conservation broke at round {}: {}", round, e));
        holder
            .check_conservation()
            .unwrap_or_else(|e| panic!("holder conservation broke at round {}: {}", round, e));
        assert!(!issuer.is_poisoned(), "issuer poisoned at round {}", round);
        assert!(!holder.is_poisoned(), "holder poisoned at round {}", round);
    }
    // The identity closes exactly, at the end and at every step above.
    let ic = issuer.counters;
    assert_eq!(ic.issued, ic.acked + ic.outstanding + ic.written_off);
    let hc = holder.counters;
    assert_eq!(hc.received, hc.consumed + hc.reserved + hc.destroyed);
}

/// The 09 property (§1.1): a stolen ledger reveals bounded, countable
/// compromise. The thief holds the event log and nothing else; from it
/// alone, the compromise enumerates exactly which pad bytes fell and (for
/// epoch-stamped consumption) exactly which traffic they protected, the
/// sum equals the consumed counter and never exceeds the issued budget.
#[test]
fn stolen_ledger_reveals_bounded_countable_compromise() {
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());
    let mut wm = ConsumeWatermark::new(0);

    // Three delivered chunks; the holder consumes parts, two via the send
    // guard's mirror (epoch-stamped), one generic.
    let mut ack = 1u64;
    for len in [64u64, 128, 256] {
        let base = issuer.next_offset();
        deliver(
            &mut issuer,
            &mut holder,
            ByteRange::new(base, len),
            ack,
            ack,
        );
        ack += 1;
    }
    // Send-guard slots take 16-byte tag slices out of the first chunk; a
    // generic consume takes 32 bytes of the third ([192..448)).
    wm.record(&mut holder, ByteRange::new(0, 16), 0, 0)
        .expect("slot 0");
    wm.record(&mut holder, ByteRange::new(16, 16), 0, 1)
        .expect("slot 1");
    holder
        .consume(ByteRange::new(192, 32))
        .expect("generic consume");

    // , ,  The theft: the attacker walks away with the event log. ,
    let stolen_log: Vec<LedgerEvent> = holder.events().to_vec();

    // From the stolen log ALONE, replay reproduces the exact state, so the
    // enumeration IS the state, not a caller-side summary.
    let reconstructed = HolderLedger::replay(stream(), &stolen_log).expect("replay from theft");
    assert_eq!(reconstructed.counters, holder.counters);

    // Countable: the enumeration exists, in order, and its sum is exact.
    let records = reconstructed.consumption_records();
    assert_eq!(
        records.len(),
        3,
        "every consumed byte is on the log, nothing hidden"
    );
    let counted: u64 = records.iter().map(|r| r.range.len).sum();
    assert_eq!(
        counted, reconstructed.counters.consumed,
        "enumeration == consumed counter"
    );
    assert_eq!(counted, 16 + 16 + 32);
    // The two send-guard slots carry their frames; the generic one is still countable.
    assert_eq!(
        records[0].stamp,
        ConsumptionStamp::Frame { epoch: 0, seq: 0 }
    );
    assert_eq!(
        records[1].stamp,
        ConsumptionStamp::Frame { epoch: 0, seq: 1 }
    );
    assert_eq!(records[2].stamp, ConsumptionStamp::Unstamped);

    // Bounded: every compromised range sits inside the issued budget.
    let issued_budget: u64 = issuer.counters.issued;
    for r in &records {
        assert!(
            r.range.end() <= issued_budget,
            "compromise {} exceeds the issued budget",
            r.range
        );
    }
    // And conservation closes on the stolen state: consumed + reserved +
    // destroyed == received, no unaccounted material the thief could claim.
    let hc = reconstructed.counters;
    assert_eq!(hc.received, hc.consumed + hc.reserved + hc.destroyed);
}

/// The send guard's ledger mirror: strictly monotone (epoch, seq), replay-
/// and skip-proof, label-lag-proof, with nothing half-applied on refusal.
#[test]
fn watermark_rejects_replayed_skipped_and_lagging_consumption() {
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());
    deliver(&mut issuer, &mut holder, ByteRange::new(0, 256), 1, 1);
    let mut wm = ConsumeWatermark::new(0);

    // Slots advance punctually.
    wm.record(&mut holder, ByteRange::new(0, 16), 0, 0)
        .expect("slot (0,0)");
    wm.record(&mut holder, ByteRange::new(16, 16), 0, 1)
        .expect("slot (0,1)");
    wm.record(&mut holder, ByteRange::new(32, 16), 1, 2)
        .expect("slot (1,2)");
    assert_eq!(wm.watermark(), Some((1, 2)));

    // Replay of a recorded slot: refused, nothing applied.
    let consumed_before = holder.counters.consumed;
    let events_before = holder.events().len();
    assert!(matches!(
        wm.record(&mut holder, ByteRange::new(16, 16), 0, 1),
        Err(ConservationError::ConsumptionBehindWatermark {
            got: (0, 1),
            watermark: (1, 2)
        })
    ));
    assert_eq!(
        holder.counters.consumed, consumed_before,
        "refused replay consumed nothing"
    );
    assert_eq!(holder.events().len(), events_before);

    // A skip: out-of-ledger consumption (the silent-skips hazard's ledger form).
    assert!(matches!(
        wm.record(&mut holder, ByteRange::new(64, 16), 1, 4),
        Err(ConservationError::ConsumptionNotPunctual {
            got: (1, 4),
            expected_seq: 3
        })
    ));
    assert_eq!(holder.counters.consumed, consumed_before);

    // A lagging epoch label under an advancing sequence: refused.
    assert!(matches!(
        wm.record(&mut holder, ByteRange::new(64, 16), 0, 3),
        Err(ConservationError::ConsumptionBehindWatermark {
            got: (0, 3),
            watermark: (1, 2)
        })
    ));
    assert_eq!(holder.counters.consumed, consumed_before);
    assert!(holder.check_conservation().is_ok());

    // The exact next slot is still accepted after all those refusals.
    wm.record(&mut holder, ByteRange::new(48, 16), 1, 3)
        .expect("slot (1,3)");
    assert_eq!(wm.watermark(), Some((1, 3)));

    // record_frame is atomic on the pre-check: an invalid OTP slice refuses
    // BOTH slices, the tag slice is not burned by a frame that never flew.
    let before = holder.counters.consumed;
    assert!(holder.can_consume(ByteRange::new(999, 16)).is_err());
    let mut wm2 = ConsumeWatermark::new(64);
    assert!(wm2
        .record_frame(
            &mut holder,
            ByteRange::new(64, 16),
            Some(ByteRange::new(999, 16)),
            1,
            4
        )
        .is_err());
    assert_eq!(
        holder.counters.consumed, before,
        "failed frame consumed nothing"
    );
    assert_eq!(
        wm2.watermark(),
        None,
        "the watermark only advances on success"
    );

    // A valid frame consumes both slices under one slot identity.
    wm2.record_frame(
        &mut holder,
        ByteRange::new(64, 16),
        Some(ByteRange::new(80, 48)),
        1,
        4,
    )
    .expect("frame (1,4)");
    assert_eq!(wm2.watermark(), Some((1, 4)));
    assert_eq!(holder.counters.consumed, before + 16 + 48);

    // Windows are independent: a second watermark (another session carved
    // further along the tape) starts its own slot numbering without
    // colliding with the first series.
    let mut issuer2 = IssuerLedger::new(successor_stream());
    let mut holder2 = HolderLedger::new(successor_stream());
    deliver(&mut issuer2, &mut holder2, ByteRange::new(0, 64), 1, 1);
    let mut wm_a = ConsumeWatermark::new(0);
    let mut wm_b = ConsumeWatermark::new(32);
    wm_a.record(&mut holder2, ByteRange::new(0, 16), 0, 0)
        .expect("series A slot 0");
    wm_b.record(&mut holder2, ByteRange::new(32, 16), 0, 0)
        .expect("series B slot 0");
    assert_eq!(wm_a.watermark(), Some((0, 0)));
    assert_eq!(wm_b.watermark(), Some((0, 0)));
}

/// Supersession lifecycle (09 §3): the announcement retires the stream
/// in-flight material is assume-lost (drained as `Superseded`), new use is
/// refused on both sides, and destruction under two-person certificate
/// remains the close path. Conservation holds through the whole lifecycle,
/// and replay restores it.
#[test]
fn supersession_freezes_the_lifecycle() {
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());
    // Delivered+acked: [0..64). In flight: [64..128).
    deliver(&mut issuer, &mut holder, ByteRange::new(0, 64), 1, 1);
    issuer.issue(ByteRange::new(64, 64)).expect("issue");
    issuer
        .dispatch(ByteRange::new(64, 64), endpoint(), 2, 0)
        .expect("dispatch");

    let drained = issuer
        .supersede(Some(successor_stream()))
        .expect("supersede");
    assert_eq!(
        drained, 64,
        "outstanding in-flight material drains as assume-lost"
    );
    assert!(issuer.superseded());
    assert_eq!(
        issuer
            .events()
            .iter()
            .filter(|e| matches!(
                e.kind,
                EventKind::WrittenOff {
                    reason: WriteOffReason::Superseded,
                    ..
                }
            ))
            .count(),
        1
    );
    issuer
        .check_conservation()
        .expect("issuer conservation through supersede");

    // The retired stream refuses new use.
    assert!(matches!(
        issuer.issue(ByteRange::new(128, 8)),
        Err(ConservationError::LedgerSuperseded)
    ));
    assert!(matches!(
        issuer.dispatch(ByteRange::new(0, 8), endpoint(), 9, 0),
        Err(ConservationError::LedgerSuperseded)
    ));
    assert!(matches!(
        issuer.supersede(None),
        Err(ConservationError::AlreadySuperseded)
    ));

    // The holder freezes too, once ITS OWN supersession lands (the
    // announcement rides the 07 identity layer; the ledger enforces the
    // artifact, not the announcement's transport): no more receives, no
    // more consumption.
    holder
        .supersede(Some(successor_stream()))
        .expect("holder supersede");
    assert!(matches!(
        holder.receive(ByteRange::new(64, 64), endpoint(), 2),
        Err(ConservationError::LedgerSuperseded)
    ));
    assert!(matches!(
        holder.consume(ByteRange::new(0, 16)),
        Err(ConservationError::LedgerSuperseded)
    ));
    assert!(matches!(
        resync_holder_to_issuer(&mut holder, &mut issuer),
        Err(ConservationError::LedgerSuperseded)
    ));

    // The close path stays open: the issuer writes off its acked copy as the
    // holder's two-person ceremony destroys the reserved material.
    let cert = DestructionCert::seal(
        1,
        stream(),
        ByteRange::new(0, 64),
        WitnessId([1; 8]),
        WitnessId([2; 8]),
        audit_key(),
        t3s_core::mac::Tag([5; 16]),
    )
    .expect("cert");
    issuer
        .write_off(ByteRange::new(0, 64), WriteOffReason::Superseded)
        .expect("issuer write-off");
    issuer
        .destroy(ByteRange::new(0, 64), &cert)
        .expect("issuer destroy");
    holder
        .destroy(ByteRange::new(0, 64), &cert)
        .expect("holder destroy");
    issuer
        .check_conservation()
        .expect("issuer conservation after the close");
    holder
        .check_conservation()
        .expect("holder conservation after the close");
    assert_eq!(holder.counters.destroyed, 64);

    // Fork-freedom through the lifecycle: replay restores flags, counters,
    // and lifecycle state exactly.
    let issuer_log: Vec<LedgerEvent> = issuer.events().to_vec();
    let holder_log: Vec<LedgerEvent> = holder.events().to_vec();
    let iss2 = IssuerLedger::replay(stream(), &issuer_log).expect("issuer replay");
    let hold2 = HolderLedger::replay(stream(), &holder_log).expect("holder replay");
    assert!(iss2.superseded() && hold2.superseded());
    assert_eq!(iss2.counters, issuer.counters);
    assert_eq!(hold2.counters, holder.counters);
    assert!(iss2
        .events()
        .iter()
        .any(|e| matches!(e.kind, EventKind::Superseded { successor } if successor == Some(successor_stream()))));
    // And the replayed pair refuses the same things.
    let mut iss2 = iss2;
    let mut hold2 = hold2;
    assert!(matches!(
        resync_holder_to_issuer(&mut hold2, &mut iss2),
        Err(ConservationError::LedgerSuperseded)
    ));
}

/// The destruction-certificate chain of custody: IT-authenticated links
/// (each cert's MAC covers its predecessor's tag; genesis = stream head),
/// one-time audit-pad slices per link, tamper-evident end to end.
#[test]
fn cert_chain_is_tamper_evident() {
    let audit_pad_bytes: Vec<u8> = (0..64).map(|i| (i * 31 + 7) as u8).collect();
    let key = audit_key();
    let mut chain = CertChain::new(
        stream(),
        key,
        PadStream::new(stream(), audit_pad_bytes.clone().into_boxed_slice()),
        100,
    );

    let cert0 = chain
        .append(ByteRange::new(0, 16), WitnessId([1; 8]), WitnessId([2; 8]))
        .expect("cert 0")
        .clone();
    let cert1 = chain
        .append(ByteRange::new(16, 16), WitnessId([3; 8]), WitnessId([4; 8]))
        .expect("cert 1")
        .clone();
    let cert2 = chain
        .append(ByteRange::new(32, 16), WitnessId([5; 8]), WitnessId([6; 8]))
        .expect("cert 2")
        .clone();
    assert_eq!(chain.len(), 3);
    assert!(chain.verify_chain(), "an honest chain verifies");
    // Genesis anchor + chaining.
    let mut genesis = [0u8; 16];
    genesis.copy_from_slice(&stream().0[0..16]);
    assert_eq!(
        cert0.prev_link.0, genesis,
        "the first link anchors to the stream head"
    );
    assert_eq!(cert1.prev_link, cert0.tag);
    assert_eq!(cert2.prev_link, cert1.tag);
    // One-time audit pads, positionally distinct.
    assert_ne!(cert0.pad, cert1.pad);
    assert_ne!(cert1.pad, cert2.pad);
    // Each cert also verifies standalone under the auditor key.
    assert!(cert1.verify(key));

    // Two-person control holds at append.
    assert!(matches!(
        chain.append(ByteRange::new(48, 16), WitnessId([7; 8]), WitnessId([7; 8])),
        Err(t3s_tape::DestructionError::WitnessesNotDistinct)
    ));

    // Overlapping certification is refused: each burned byte closes
    // exactly once, so the chain's own invariant (the certified ranges
    // are pairwise disjoint) holds by construction and verify_chain can
    // never be broken through the public API (RESE-31 fuzz finding).
    assert!(matches!(
        chain.append(ByteRange::new(0, 1), WitnessId([7; 8]), WitnessId([8; 8])),
        Err(t3s_tape::DestructionError::RangeAlreadyCertified(_))
    ));
    assert!(matches!(
        chain.append(ByteRange::new(0, 16), WitnessId([7; 8]), WitnessId([8; 8])),
        Err(t3s_tape::DestructionError::RangeAlreadyCertified(_))
    ));
    assert!(matches!(
        chain.append(ByteRange::new(28, 8), WitnessId([7; 8]), WitnessId([8; 8])),
        Err(t3s_tape::DestructionError::RangeAlreadyCertified(_))
    ));
    assert!(matches!(
        chain.append(ByteRange::new(16, 48), WitnessId([7; 8]), WitnessId([8; 8])),
        Err(t3s_tape::DestructionError::RangeAlreadyCertified(_))
    ));
    assert_eq!(
        chain.len(),
        3,
        "a refused append leaves no certificate behind"
    );
    assert!(
        chain.verify_chain(),
        "the chain still verifies after refused appends"
    );

    // Tamper 1: a spliced-in re-sealed certificate (different range) breaks
    // the link walk, its predecessor's tag is not what its MAC covers.
    let forged = DestructionCert::seal(
        101,
        stream(),
        ByteRange::new(999, 16),
        WitnessId([1; 8]),
        WitnessId([2; 8]),
        key,
        t3s_core::mac::Tag([5; 16]),
    )
    .expect("forged");
    let mut spliced_certs = chain.certs().to_vec();
    spliced_certs[1] = forged;
    assert!(
        !splice_chain(spliced_certs).verify_chain(),
        "a re-sealed middle link must break the chain"
    );

    // Tamper 2: a flipped tag bit breaks verification.
    let mut flipped = chain.certs().to_vec();
    let mut bad_tag = flipped[2].tag;
    bad_tag.0[0] ^= 0x01;
    flipped[2].tag = bad_tag;
    assert!(!splice_chain(flipped).verify_chain());

    // Tamper 3: reordering breaks the links.
    let mut reordered = chain.certs().to_vec();
    reordered.swap(0, 1);
    assert!(!splice_chain(reordered).verify_chain());

    // Tamper 4: a dropped head breaks the genesis anchor check.
    let dropped = chain.certs()[1..].to_vec();
    assert!(!splice_chain(dropped).verify_chain());
}

/// The chain's pairwise-disjoint-ranges invariant is enforced at the
/// entry point: `append` refuses an overlapping certification (each
/// burned byte closes exactly once - the ledger's `AlreadyDestroyed`
/// guard, mirrored at the chain), so `verify_chain` can never be broken
/// through the public API. Found by the RESE-31 semantic fuzz gate:
/// `CertChain::append` accepted overlapping ranges, and a chain built
/// through it then failed `verify_chain` permanently - the audit
/// chain's tamper-evidence destroyed without any tampering.
#[test]
fn cert_chain_refuses_overlapping_certification() {
    let audit_pad_bytes: Vec<u8> = (0..64).map(|i| (i * 31 + 7) as u8).collect();
    let key = audit_key();
    let mut chain = CertChain::new(
        stream(),
        key,
        PadStream::new(stream(), audit_pad_bytes.into_boxed_slice()),
        100,
    );
    chain
        .append(ByteRange::new(0, 16), WitnessId([1; 8]), WitnessId([2; 8]))
        .expect("cert 0");
    assert!(chain.verify_chain(), "one cert verifies");

    // Exact repeat, subset, overlap extending above, tail overlap - the
    // double-certification shapes the fuzzer explores.
    for hostile in [
        ByteRange::new(0, 16),
        ByteRange::new(0, 1),
        ByteRange::new(8, 32),
        ByteRange::new(15, 1),
    ] {
        assert!(
            matches!(
                chain.append(hostile, WitnessId([7; 8]), WitnessId([8; 8])),
                Err(t3s_tape::DestructionError::RangeAlreadyCertified(_))
            ),
            "overlapping certification refused: {:?}",
            hostile
        );
    }
    assert_eq!(
        chain.len(),
        1,
        "a refused append leaves no certificate behind"
    );
    assert!(
        chain.verify_chain(),
        "the chain still verifies after refused appends"
    );

    // A disjoint range still appends and the chain still verifies.
    chain
        .append(ByteRange::new(16, 16), WitnessId([7; 8]), WitnessId([8; 8]))
        .expect("cert 1");
    assert!(
        chain.verify_chain(),
        "disjoint appends keep the chain verifiable"
    );
}

/// Verify the same link semantics `CertChain::verify_chain` enforces, over a
/// foreign certificate list (the tamper harness: the walk must judge the
/// LIST, not the builder's memory).
fn splice_chain(certs: Vec<DestructionCert>) -> ForeignChain {
    ForeignChain { certs }
}

struct ForeignChain {
    certs: Vec<DestructionCert>,
}

impl ForeignChain {
    fn verify_chain(&self) -> bool {
        let stream_id = match self.certs.first() {
            Some(c) => c.stream,
            None => return true,
        };
        let mut genesis = [0u8; 16];
        genesis.copy_from_slice(&stream_id.0[0..16]);
        for (i, cert) in self.certs.iter().enumerate() {
            if cert.stream != stream_id || !cert.verify(audit_key()) {
                return false;
            }
            let expected = if i == 0 {
                t3s_core::mac::Tag(genesis)
            } else {
                self.certs[i - 1].tag
            };
            if cert.prev_link != expected {
                return false;
            }
        }
        true
    }
}

/// I8 fork-freedom, holder side: any prefix of the log replays to a valid
/// earlier state; two honest replays converge; continuity gaps, issuer-side
/// events, and rewind-shaped resyncs are refused at load.
#[test]
fn holder_replay_is_fork_free_and_refuses_corruption() {
    let mut rng = Rng::new(0xB1_0B_1E_55);
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());
    let mut base = 0u64;
    for i in 0..12u64 {
        let range = ByteRange::new(base, 8 + rng.below(24));
        base += range.len;
        deliver(&mut issuer, &mut holder, range, i + 1, i + 1);
        if rng.below(2) == 0 {
            holder.consume(range).expect("consume");
        }
    }
    // Advance the issuer past the holder and resync: the gap burns, the
    // log gains a Resynced event, conservation survives.
    issuer.issue(ByteRange::new(base, 16)).expect("issue");
    let _ = resync_holder_to_issuer(&mut holder, &mut issuer).expect("resync");

    let log: Vec<LedgerEvent> = holder.events().to_vec();
    let full = HolderLedger::replay(stream(), &log).expect("full replay");
    assert_eq!(full.counters, holder.counters);
    assert_eq!(full.next_offset(), holder.next_offset());
    assert_eq!(
        full.events(),
        holder.events(),
        "two honest replays converge, log included"
    );

    // Every prefix is a valid earlier state (LogsArePrefixes).
    for cut in 0..=log.len() {
        let prefix = HolderLedger::replay(stream(), &log[..cut])
            .unwrap_or_else(|e| panic!("prefix replay to {} failed: {}", cut, e));
        prefix
            .check_conservation()
            .expect("prefix state is conserved");
        assert!(
            prefix.next_offset() <= holder.next_offset(),
            "prefix pointer never runs ahead"
        );
    }

    // Continuity gap: refused.
    let mut gapped = log.clone();
    gapped.push(LedgerEvent {
        kind: EventKind::Consumed {
            range: ByteRange::new(0, 1),
        },
        seq: log.len() as u64 + 2,
    });
    assert!(matches!(
        HolderLedger::replay(stream(), &gapped),
        Err(ConservationError::EventSeqGap { .. })
    ));

    // Issuer-side events in a holder log: refused.
    let mixed = vec![LedgerEvent {
        kind: EventKind::Issued {
            range: ByteRange::new(0, 8),
        },
        seq: 1,
    }];
    assert!(matches!(
        HolderLedger::replay(stream(), &mixed),
        Err(ConservationError::EventNotHolderSide(1))
    ));

    // A rewind-shaped resync event: refused (ResyncRestamps).
    let mut rewinding = log.clone();
    rewinding.push(LedgerEvent {
        kind: EventKind::Resynced {
            aligned_to: 0,
            burned: ByteRange::new(0, 0),
        },
        seq: log.len() as u64 + 1,
    });
    assert!(matches!(
        HolderLedger::replay(stream(), &rewinding),
        Err(ConservationError::ResyncRewind { .. })
    ));

    // A consumption without a covering delivery, hand-injected into a fresh
    // log: refused (the theft signal is a replay-visible property too).
    let theft = vec![LedgerEvent {
        kind: EventKind::ConsumedAt {
            range: ByteRange::new(0, 8),
            epoch: 0,
            seq: 0,
        },
        seq: 1,
    }];
    assert!(matches!(
        HolderLedger::replay(stream(), &theft),
        Err(ConservationError::ConsumeWithoutDelivery(_))
    ));
}

/// Persistence end to end: an honest lifecycle (delivery, consumption,
/// in-flight loss, two destructions, resync over the gap) through the byte
/// codec, reloaded, and continued in live operation.
#[test]
fn event_log_store_roundtrips_and_loads() {
    let mut issuer = IssuerLedger::new(stream());
    let mut holder = HolderLedger::new(stream());

    deliver(&mut issuer, &mut holder, ByteRange::new(0, 128), 1, 1);
    holder.consume(ByteRange::new(0, 48)).expect("consume");
    // In-flight loss on a fresh range, then its certified destruction.
    issuer.issue(ByteRange::new(128, 16)).expect("issue");
    issuer
        .dispatch(ByteRange::new(128, 16), endpoint(), 2, 0)
        .expect("dispatch");
    issuer
        .write_off(ByteRange::new(128, 16), WriteOffReason::LostInFlight)
        .expect("write-off");
    let issuer_cert = DestructionCert::seal(
        7,
        stream(),
        ByteRange::new(128, 16),
        WitnessId([1; 8]),
        WitnessId([2; 8]),
        audit_key(),
        t3s_core::mac::Tag([3; 16]),
    )
    .expect("issuer cert");
    issuer
        .destroy(ByteRange::new(128, 16), &issuer_cert)
        .expect("issuer destroy");
    // The holder destroys part of its reserved copy under two-person control.
    let holder_cert = DestructionCert::seal(
        8,
        stream(),
        ByteRange::new(48, 16),
        WitnessId([3; 8]),
        WitnessId([4; 8]),
        audit_key(),
        t3s_core::mac::Tag([4; 16]),
    )
    .expect("holder cert");
    holder
        .destroy(ByteRange::new(48, 16), &holder_cert)
        .expect("holder destroy");

    // Persist each side's log (logs are side-pure) and reload.
    let mut iss_store = EventLogStore::new();
    for ev in issuer.events() {
        iss_store.append(ev.kind.clone());
    }
    let mut hold_store = EventLogStore::new();
    for ev in holder.events() {
        hold_store.append(ev.kind.clone());
    }
    let iss_bytes = iss_store.to_bytes();
    let hold_bytes = hold_store.to_bytes();
    let reloaded_iss = EventLogStore::from_bytes(&iss_bytes).expect("issuer log reload");
    let reloaded_hold = EventLogStore::from_bytes(&hold_bytes).expect("holder log reload");
    assert_eq!(
        reloaded_iss.events().len(),
        issuer.events().len(),
        "byte roundtrip preserves the log one-for-one"
    );
    let mut iss = reloaded_iss.load_issuer(stream()).expect("issuer load");
    let mut hold = reloaded_hold.load_holder(stream()).expect("holder load");
    assert_eq!(iss.counters, issuer.counters);
    assert_eq!(hold.counters, holder.counters);
    assert_eq!(hold.consumption_records().len(), 1);

    // The loaded pair re-enters live operation: resync over the lost gap,
    // then a fresh delivery across both reloaded ledgers.
    resync_holder_to_issuer(&mut hold, &mut iss).expect("resync over the lost gap");
    iss.issue(ByteRange::new(144, 32)).expect("issue");
    iss.dispatch(ByteRange::new(144, 32), endpoint(), 3, 0)
        .expect("dispatch");
    hold.receive(ByteRange::new(144, 32), endpoint(), 2)
        .expect("receive");
    iss.ack(ByteRange::new(144, 32), endpoint(), 3)
        .expect("ack");
    assert!(iss.check_conservation().is_ok() && hold.check_conservation().is_ok());

    // The audit report renders the reloaded, continued state cleanly.
    let report = audit_report(&iss, &hold);
    assert!(
        report.contains("CLEAN"),
        "post-resync audit should be clean: {}",
        report
    );
    assert!(
        report.contains("compromise accounting"),
        "the report carries the compromise accounting"
    );
}
