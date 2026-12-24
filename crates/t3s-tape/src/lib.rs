//! t3s-tape — pad accounting as double-entry bookkeeping (09 §3).
//!
//! The operational core of the pad economy. Every pad stream has **two**
//! ledgers — the issuer's (the KDC / tape plant side) and the holder's (the
//! endpoint side) — and custody of a delivered range is a ledger event on
//! *both* ends, completing on the holder's acknowledgment, not on the send
//! (09 §3; the machine-checked rule of `CustodyLedger`: custody transfer is
//! the ACK). Reconciliation audits catch reuse, skips, and theft; destruction
//! certificates close burned ranges under two-person control.
//!
//! # The runtime invariants (each mirrored as a property test)
//!
//! * **Ledger conservation (F-05)** — for every valid ledger state:
//!   `issued = delivered(acked) + outstanding + lost` on the issuer side and
//!   `received = consumed + reserved + destroyed` on the holder side. Checked
//!   after every mutating operation, not just at audit time.
//! * **No-double-custody** (`CustodyLedger` I1) — a delivery ACK completes at
//!   most once under any replay pressure; duplicate ACKs are rejected events.
//! * **Custody-implies-received** (`CustodyLedger` I2) — the issuer counts a
//!   range as delivered only when the holder's ledger holds the matching ACK
//!   event (double entry), never at dispatch.
//! * **Ledger-covers-dispatches** (`CustodyLedger` I4) — the holder's ledger
//!   never falls behind the issuer's dispatch sequence.
//! * **Resync restamps forward, never rewinds** (`CustodyLedger` I5;
//!   `PadTapeRatchet.ResyncConverges` safety form) — desync is repaired by
//!   aligning the holder *forward* to the issuer's pointer and burning the
//!   gap in both ledgers. A retry spends fresh material; consumed or burned
//!   ranges can never be re-served.
//! * **Fork-freedom** (`NotaryZone` I5 analog) — the event log is append-only
//!   by type: no API rewrites history; replaying a log prefix reconstructs a
//!   valid ledger state, and the full replay of two honest copies converges.
//!
//! # What this crate does NOT decide
//!
//! Two-person control is a *process* discipline; this crate enforces its
//! artifact (a destruction certificate carries two distinct witness ids and a
//! MAC) but cannot verify the humans. Key supersession policy (09 §3) is the
//! KDC layer's decision; this crate supplies `write_off` with an explicit
//! [`WriteOffReason`] (including `BurnedOnSignal`, R-03's migration rule).
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ledger;
pub mod reconcile;

pub use ledger::{
    ByteRange, DestructionCert, DestructionError, EventKind, HolderCounters, HolderLedger,
    IssuerCounters, IssuerLedger, LedgerEvent, ResyncOutcome, WriteOffReason,
};
pub use reconcile::{reconcile, resync_holder_to_issuer, Reconciliation};

/// Witness identity for two-person control (07 §6's institutional layer; a
/// stand-in type for the ceremony infrastructure specialists will bind to
/// real enrollment records).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct WitnessId(pub [u8; 8]);

/// Endpoint tag on a delivery (who the range was shipped to / acked from).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct EndpointTag(pub [u8; 8]);
