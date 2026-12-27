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

//! t3s-dispersal — the DD-8 bulk menu, with the corrected (erratum⁴)
//! semantics (11 §1/§2, F-06).
//!
//! Three constructions over GF(2^8) (`t3s_core::field8`), all
//! information-theoretic — the sharing *is* the protection; no keys exist:
//!
//! * [`codec::YamamotoRamp`] — the **bulk default**: the Yamamoto /
//!   Blakley–Meadows (k, L, n) construction at its optimal information ratio.
//!   In the menu's (ℓ, t, n) notation: recovery at ℓ = k, perfect secrecy
//!   below t = k−L, overhead n/(ℓ−t). The menu default (8, 4, 10) costs
//!   **2.5×** with 2-share loss tolerance — the semantics the storage menu
//!   promised at its true optimal price (11 §2's ERRATUM⁴ row).
//! * [`codec::DirectRamp`] — the direct polynomial ramp Lean formalized
//!   (`ItPrimitives.Ramp`): recovers at **ℓ + t** (`ramp_reconstruct_full` —
//!   the at-ℓ claim was a checked counterexample), perfect below t, grace
//!   equivocation ≤ q^(ℓ+t−k). The formalized menu alternative (8, 4, 12)
//!   at 1.5× carries **zero loss tolerance** — dominated for transport,
//!   kept because it is the F-06 formalization's exact shape.
//! * [`codec::IdaCodec`] — Rabin information dispersal, n/t× overhead,
//!   **availability only, zero secrecy of its own** (it composes BENEATH a
//!   secrecy layer; never counted as one — 11 §6).
//!
//! Invariant mirrors (property tests, F-06 / Lean `Ramp.lean`):
//! * recovery from any `recover` (Yamamoto) / `recover+privacy` (direct)
//!   surviving shares — exhaustive over subsets at menu scale;
//! * perfect secrecy below `privacy` shares (constructive: a mask solution
//!   matching any target secret exists);
//! * grace-window equivocation dimension = `recover − m` for `privacy < m <
//!   recover` (the linear-algebra form of Yamamoto's bound) — measured by
//!   the [`codec::measured_grace_equivocation`] harness and checked against
//!   the [`codec::grace_leak_profile`] closed form (OQ-21's acceptance);
//! * the overhead identities: total share bytes = n/(ℓ−t)× (Yamamoto) and
//!   n/ℓ× (direct) the secret size — `ramp_overhead_log`;
//! * the F-06 dispersal recovery count/probability
//!   (`ramp_dispersal_recovery_count`/`_prob`): over all 2ⁿ channel-outcome
//!   patterns, recoverable outcomes number exactly
//!   `2ⁿ − Σ_{j<threshold} C(n,j)` — mirrored with an exact formula check
//!   in `tests/invariants.rs`.
//!
//! # Storage lifecycle (11 §3/§4)
//!
//! * Proactive re-sharing: [`codec::YamamotoRamp::reshare`] (and the direct
//!   ramp's) renews shares with fresh masks and no secret present; the
//!   client's per-share WC-MAC tags are period-bound, so cross-period
//!   share mixing is a loud rejection, not silent garbage.
//! * Repair, three routes (11 §4): [`codec::YamamotoRamp::repair_share_masked`]
//!   (IT-secure, masked contributions, no assembly), [`codec::YamamotoRamp::repair_by_assembly`]
//!   (hazard-window, documented), and origin re-upload (plain `encode`).
//!
//! # Entropy
//!
//! Ramp masking needs fresh randomness per sharing (the grace-window
//! guarantee is against fresh masks). Masks enter as a caller-supplied
//! generator — in the full stack that is the pad supply (Layer 0), not a
//! local RNG call; this crate stays entropy-free by construction.
#![forbid(unsafe_code)]

pub mod client;
pub mod codec;

pub use client::{
    CodecKind, DispersalClient, Jurisdiction, Manifest, ManifestSeal, ProviderRef, ShareLocator,
};
pub use codec::{
    grace_leak_profile, kernel_basis, measured_grace_equivocation, null_space_dim, DirectRamp,
    DispersalError, GraceLeak, IdaCodec, RampSolver, YamamotoRamp,
};

// The crate uses `alloc` paths throughout (Vec) while staying std-free in
// spirit; declare the alloc crate explicitly.
extern crate alloc;
