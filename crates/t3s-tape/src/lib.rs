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

//! t3s-tape, pad accounting as double-entry bookkeeping (09 §3).
//!
//! The operational core of the pad economy. Every pad stream has **two**
//! ledgers, the issuer's (the KDC / tape plant side) and the holder's (the
//! endpoint side), and custody of a delivered range is a ledger event on
//! *both* ends, completing on the holder's acknowledgment, not on the send
//! (09 §3; the machine-checked rule of `CustodyLedger`: custody transfer is
//! the ACK). Reconciliation audits catch reuse, skips, and theft; destruction
//! certificates close burned ranges under two-person control, chained into a
//! tamper-evident custody chain; supersession retires streams by schedule or
//! compromise alert (09 §3's lifecycle).
//!
//! # The runtime invariants (each mirrored as a property test)
//!
//! * **Ledger conservation (F-05)**, for every valid ledger state:
//!   `issued = delivered(acked) + outstanding + lost` on the issuer side and
//!   `received = consumed + reserved + destroyed` on the holder side. Checked
//!   after EVERY mutating operation at runtime (not just in debug builds, and
//!   not just at audit time): a failed check poisons the ledger, further
//!   mutations are refused instead of compounding a corrupt state.
//! * **No-double-custody** (`CustodyLedger` I1), a delivery ACK completes at
//!   most once under any replay pressure; duplicate ACKs are rejected events.
//! * **Custody-implies-received** (`CustodyLedger` I2), the issuer counts a
//!   range as delivered only when the holder's ledger holds the matching ACK
//!   event (double entry), never at dispatch.
//! * **Ledger-covers-dispatches** (`CustodyLedger` I4), the holder's ledger
//!   never falls behind the issuer's dispatch sequence.
//! * **Resync restamps forward, never rewinds** (`CustodyLedger` I5;
//!   `PadTapeRatchet.ResyncConverges` safety form), desync is repaired by
//!   aligning the holder *forward* to the issuer's pointer and burning the
//!   gap in both ledgers. A retry spends fresh material; consumed or burned
//!   ranges can never be re-served.
//! * **Fork-freedom** (`NotaryZone` I5 analog), the event log is append-only
//!   by type: no API rewrites history; replaying a log prefix reconstructs a
//!   valid ledger state, and the full replay of two honest copies converges.
//! * **Every pad bit accounted exactly once** (09 §1.1's volume-bounded,
//!   countable compromise), consumption events enumerate exactly which pad
//!   bytes were spent; epoch-stamped consumption
//!   ([`ConsumeWatermark`], the send guard's ledger mirror) additionally says
//!   which frame `(epoch, seq)` each byte protected. A stolen ledger's
//!   damage is therefore finite and countable: the enumeration sums to the
//!   consumed total and is bounded by the issued total.
//!
//! # Persistence
//!
//! The event log is the ledger of record: [`store::EventLogStore`] appends
//! and byte-encodes it, and both ledgers load through `replay`, which
//! re-checks sequence continuity and conservation before handing back live
//! state, a truncated, spliced, or forked log never becomes state.
//!
//! # What this crate does NOT decide
//!
//! Two-person control is a *process* discipline; this crate enforces its
//! artifact (a destruction certificate carries two distinct witness ids and
//! a MAC) but cannot verify the humans. Key supersession policy (09 §3) is
//! the KDC layer's decision; this crate supplies `write_off` with an explicit
//! [`WriteOffReason`] (including `BurnedOnSignal`, R-03's migration rule) and
//! `supersede`, which freezes the stream and drains in-flight material as
//! assume-lost.
#![forbid(unsafe_code)]

extern crate alloc;

pub mod audit;
pub mod ledger;
pub mod reconcile;
pub mod store;

pub use audit::{audit_report, holder_audit, issuer_audit};
pub use ledger::{
    ByteRange, CertChain, ConsumeWatermark, ConsumptionRecord, ConsumptionStamp, DestructionCert,
    DestructionCertId, DestructionError, EventKind, HolderCounters, HolderLedger, IssuerCounters,
    IssuerLedger, LedgerEvent, ResyncOutcome, WriteOffReason,
};
pub use reconcile::{burn_issuer_window, reconcile, resync_holder_to_issuer, Reconciliation};
pub use store::{decode_log, encode_log, EventLogStore, LogCodecError};

/// Witness identity for two-person control (07 §6's institutional layer; a
/// stand-in type for the ceremony infrastructure specialists will bind to
/// real enrollment records).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct WitnessId(pub [u8; 8]);

/// Endpoint tag on a delivery (who the range was shipped to / acked from).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct EndpointTag(pub [u8; 8]);

// Kani bounded proofs (harness sources live in docs/kani/; see kani-report.md).
// cfg(kani): compiled only by `cargo kani` — ordinary builds/tests never see these.
#[cfg(kani)]
#[path = "../../../docs/kani/tape_proofs.rs"]
mod kani_tape_proofs;
