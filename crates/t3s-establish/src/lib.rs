//! t3s-establish — how sessions come to hold fresh entropy.
//!
//! "Keys are logistics" (DD-2): establishment is not key *exchange* (IT key
//! agreement from nothing has zero capacity), it is the delivery, carving,
//! and ledger-checked consumption of predistributed material. Three spans,
//! one rule — use the cheapest layer that spans the endpoints (08 §3) — all
//! producing the identical [`t3s_core::carve::SessionCarve`] so everything
//! downstream is span-agnostic (15 §3.1, §6):
//!
//! * **Span A — [`span::RingSpan`]**: combinatorial-locality ring material;
//!   mutual WC-MAC challenge, next ring slice carved directly. Zero
//!   infrastructure, metadata-free (15 §3.2).
//! * **Span B — [`span::FederatedSpan`]**: split delivery through a KDC
//!   federation (DD-9) — *no single KDC ever holds a session key*. This is
//!   the internet default (15 §3.3); here as an in-process state machine the
//!   transport/CLI layers can wire onto TCP.
//! * **Span C — [`span::PhysicsSpan`]**: physics-supplied pads (QKD-fed,
//!   SKG-fed, courier-carried) carved directly, KDC-free (15 §3.4).
//!
//! Entropy itself enters only behind [`source::KeySource`]. The OS-RNG
//! backend is an honestly-labeled *simulator* of the physics layer; the
//! deployment premise (certified physical sources, multi-source combination,
//! the F-11 independence premise) is a supply-chain property no test in this
//! repository can discharge — see `docs/deployment-readiness.md`.
//!
//! # Establishment invariants (mirrored as property tests)
//!
//! * Punctual delivery into ledgers (TLC `PunctualTape`): a share is accepted
//!   only at the holder's expected pointer.
//! * Split-delivery privacy (DD-9): no KDC state contains the recombined
//!   key; the endpoints' tapes are the only other custodians.
//! * One-time prep (TLC `OneTimePrep`): a prep epoch opens exactly once.
//! * Tier labels are explicit (R7): every session carries its [`span::Tier`];
//!   the fallback ladder downgrades labels loudly, never silently (15 §6).
#![forbid(unsafe_code)]

extern crate alloc;

pub mod kdc;
pub mod source;
pub mod span;

pub use span::{EstablishedSession, EstablishmentSpan, SpanError, Tier};
pub use source::{EntropyError, KeySource};
