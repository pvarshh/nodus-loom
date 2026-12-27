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

//! t3s-establish — how sessions come to hold fresh entropy.
//!
//! "Keys are logistics" (DD-2): establishment is not key *exchange* (IT key
//! agreement from nothing has zero capacity), it is the delivery, carving,
//! and ledger-checked consumption of predistributed material. Three spans,
//! one rule — use the cheapest layer that spans the endpoints (08 §3) — all
//! producing the identical [`t3s_core::carve::SessionCarve`] so everything
//! downstream is span-agnostic (15 §3.1, §6):
//!
//! * **Span A — [`span::RingSpan`]**: combinatorial ring material; mutual
//!   WC-MAC challenge, next ring slice carved directly. Zero
//!   infrastructure, metadata-free (15 §3.2).
//! * **Span B — [`span::FederatedSpan`]**: split delivery through a KDC
//!   federation (DD-9) — *no single KDC ever holds a session key*. This is
//!   the internet default (15 §3.3); here as an in-process state machine the
//!   transport/CLI layers can wire onto TCP. The share construction is the
//!   [`split::SplitStyle`] seam (DD-24): threshold t-of-n sharing (DKG-style,
//!   dealer-free) or the literal v0 XOR.
//! * **Span C — [`span::PhysicsSpan`]**: physics-supplied pads (QKD-fed,
//!   SKG-fed, courier-carried) carved directly, KDC-free (15 §3.4).
//!
//! Entropy itself enters only behind [`source::KeySource`]. The OS-RNG
//! backend is an honestly-labeled *simulator* of the physics layer; the
//! deployment premise (certified physical sources, multi-source combination,
//! the F-11 independence premise) is a supply-chain property no test in this
//! repository can discharge — see `docs/deployment-readiness.md`.
//!
//! The message-level cuts of the flows live in [`wire`]: strict
//! REQ/BRIDGE/DELIVERY/FINISH encodings with their tape-MAC discipline, so
//! transport and CLI layers can run the same bytes the in-process spans
//! drive. The 0-RTT stock is the [`prep::PrepWindow`] (15 §5): bounded,
//! one-time-open, revocable as material, epoch-labeled.
//!
//! # Establishment invariants (mirrored as property tests)
//!
//! * Punctual delivery into ledgers (TLC `PunctualTape`): a share is accepted
//!   only at the holder's expected pointer; a REQ/BRIDGE replay verifies
//!   against the wrong positional pad and is rejected.
//! * Split-delivery privacy (DD-9 / I12): no KDC state contains the
//!   recombined key; any proper subset of contributions is IT-uniform.
//! * One-time prep (TLC `OneTimePrep`): a prep epoch opens exactly once.
//! * Tier labels are explicit (R7): every session carries its [`span::Tier`]
//!   and its [`span::EpochLabel`]; the fallback ladder downgrades labels
//!   loudly, never silently (15 §6).
#![forbid(unsafe_code)]

extern crate alloc;

pub mod kdc;
pub mod prep;
pub mod source;
pub mod span;
pub mod split;
pub mod wire;

pub use source::{EntropyError, KeySource};
pub use span::{EpochLabel, EstablishedSession, EstablishmentSpan, SpanError, Tier};
pub use split::SplitStyle;
