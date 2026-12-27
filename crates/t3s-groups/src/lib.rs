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

//! t3s-groups — delivery epochs + membership epochs (doc 16; DD-12/DD-13).
//!
//! This crate is a faithful port of the TLC-verified `GroupEpochs` machine
//! (`proofs/tla-protocol/GroupEpochs.tla`, 53,567 states / 14,066 distinct —
//! PASS). The semantics it pins, now as a Rust API:
//!
//! * **Delivery epochs are delivery events, not derivations** (DD-12): epoch
//!   `e`'s material is fresh pad *delivered* to the members of the membership
//!   version the epoch was bound to at init. Members carve it positionally.
//! * **Membership epochs are the ACL**: `ep_bound[e]` fixes the recipient
//!   set at epoch init; join/remove take effect at the NEXT epoch. Removal
//!   is enforced by the mail stopping — a removed member reads history up to
//!   the boundary and nothing after (unconditional FS at the boundary; no
//!   rekey math exists or is needed).
//! * **Removal closes stale epochs for composition** (the model's
//!   `composeFloor` rule, diagnostic 2.D2): when a member is removed, no
//!   straggler may compose under a still-open epoch the removed member holds
//!   — the composition floor jumps to the next epoch.
//! * **Prep must not bridge a membership change** (diagnostic 2.D1): prep
//!   material for a future epoch delivered to the *current* member set hands
//!   a member who is about to be removed the future's pad. The corrected
//!   rule — encoded by this API's *shape* — is that a membership change
//!   forces the next epoch to be delivered fresh to the post-change
//!   recipient set; there is deliberately NO prep-bridge action here (the
//!   naive design is the machine's diagnostic, not an API).
//! * **Erasure at epoch open** (machine's `held' = {y ∈ held[m] : y ≥ e}`):
//!   opening an epoch erases older held epochs — FS by erasure. Removed
//!   members are exempt (they keep what they received), which is exactly why
//!   the delivery gate is the enforcement point.
//!
//! # Sender authentication (DD-13)
//!
//! Group MACs authenticate *membership*, not the sender. Defaults and price
//! tags live in [`SenderAuth`]: membership-MAC with claimed identity is the
//! default (deniable, 1 tag/message); per-sender attribution is opt-in at n×
//! tag cost; attribution-critical flows route through committee attestation
//! (DD-10's machinery, out of this crate's scope).
//!
//! # The runtime around the model
//!
//! * [`GroupTagpads`] (`mac`) — per-sender tagpad slices carved positionally
//!   from the delivered epoch material: the first 32 bytes of each slice ARE
//!   the affine hash key `(a, b)`, one 16-byte one-time pad per message
//!   after it. Bit-compatible with `t3s-core`'s `AffineMac` (same GF(2^128),
//!   same fold) — see `field`.
//! * [`AttributionPads`] (`attribution`) — the per-sender opt-in: an n² pad
//!   grid, sender-major/recipient-minor; a verified tag IS an attribution.
//! * [`GroupChannel`] (`channel`) — drives the model end to end: send
//!   composes through the model's pinned gates then tags; receive is
//!   punctual (exact expected counter, replay/gaps untouched, failed
//!   verifies burn-and-advance exactly as successes).
//! * [`EpochManifest`] (`manifest`) — the GROUP-EPOCH frame's payload (wire
//!   v0): group id, epoch, the bound membership version, material length,
//!   flags, the sorted recipient list.
//! * [`DeliveryTree`] (`tree`) — OQ-26's bookkeeping: the fanout-ary plan
//!   any multicast topology must satisfy (deterministic slots, exact
//!   coverage, removed members routeless, possession-indexed edge masks).
//!
//! # The model-check mirror
//!
//! `tests/model_check.rs` runs an exhaustive bounded-state exploration of
//! this state machine — the TLC config's bounds (3 persons, MaxEpochs 2,
//! MaxMsgs 1) — asserting [`GroupState::fs_invariants_hold`] on every
//! reachable state: both FS invariants plus the stale-epoch close
//! (diagnostic 2.D2 as a state property). The extended run adds the
//! CORRECTED prep action (bridge + burn-on-membership-change) and the two
//! diagnostic replays (naive prep-bridge, permissive compose) that must
//! FAIL — mirroring `GroupEpochsDiagPrepBridge.cfg` and
//! `GroupEpochsDiagPermissiveCompose.cfg`. The full-scale bounds remain the
//! TLC cluster's job; the Rust mirror exists so an API change that breaks
//! the verified semantics fails CI immediately (DD-23: the implementation
//! replays the machine's semantics).
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt;

/// The crate's erasure primitive (the shape of `t3s-core::pad::erase_bytes`,
/// inlined: this crate is deliberately dependency-free). The trailing
/// `black_box` makes the zeroing stores observable to the optimizer —
/// without it LLVM legally deletes them wherever the buffer is dead
/// afterward (the CT audit's CT-1 finding, review-systems R-6).
pub(crate) fn erase_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
}

mod attribution;
mod channel;
mod field;
mod mac;
mod manifest;
mod tree;

pub use attribution::{AttributionPads, ATTR_BLOCK_MIN};
pub use channel::{GroupChannel, GroupWireMessage};
pub use field::{fold_at_key, message_blocks, Field2_128, TAG_LEN};
pub use mac::{CommitteeAttestor, GroupTagpads};
pub use manifest::{EpochManifest, ManifestError, MANIFEST_FLAG_PREP};
pub use tree::{DeliverySource, DeliveryTree};

/// A group member (a person's identity reference).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct MemberId(pub [u8; 4]);

/// A composed group message: bound to the epoch it was composed under.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct GroupMessage {
    pub epoch: u64,
    pub from: MemberId,
    pub id: u64,
    /// Composition tick (the msgCt at composition) — removal timestamps are
    /// ticks, so "composed after the removal event" is a comparison here.
    pub tick: u64,
}

/// How many MAC tags a message carries under each sender-auth choice
/// (DD-13's price table, 16 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAuth {
    /// One group tagpad tag; identity is *claimed*; deniable by
    /// construction. The default.
    MembershipClaimed,
    /// True attribution: a tag under a pad shared with each recipient
    /// (recipients hold per-sender verification pads distributed at join).
    /// n× tag bytes per message.
    PerSenderAttribution,
    /// Attribution-critical statements attested by the officers committee /
    /// notary ring (DD-10; B6 flows, not chat).
    CommitteeAttested,
}

impl SenderAuth {
    /// Tags per message at group size `n` (committees are small by
    /// delivery-cost design, 07 §2.1).
    pub fn tags_per_message(&self, n: usize, committee: usize) -> usize {
        match self {
            SenderAuth::MembershipClaimed => 1,
            SenderAuth::PerSenderAttribution => n,
            SenderAuth::CommitteeAttested => committee,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// The epoch index is outside the initialized range.
    EpochNotInitialized(u64),
    /// The epoch's recipients have not all received (open guard).
    DeliveryIncomplete(u64),
    /// The epoch was already opened.
    AlreadyOpen(u64),
    /// The member is not in the epoch's bound recipient set.
    NotRecipient { member: MemberId, epoch: u64 },
    /// The member already received this epoch's material.
    AlreadyDelivered { member: MemberId, epoch: u64 },
    /// The member does not hold the epoch's material (cannot compose/read).
    NotHeld { member: MemberId, epoch: u64 },
    /// The member was removed — not in the current member list.
    NotMember(MemberId),
    /// Composition below the floor a removal set (stale-epoch close).
    BelowComposeFloor { epoch: u64, floor: u64 },
    /// The message budget of the model run is exhausted.
    MaxMessages,
    /// The epoch budget of the model run is exhausted.
    MaxEpochs,
    /// Membership version budget exhausted (model bound).
    MaxMembershipVersions,
    /// The member is already in the list (join) or not in it (remove).
    MembershipState(MemberId),
    // -- runtime (delivery-layer) errors: the model semantics above are
    //    untouched; these gate the tag/manifest plumbing around it ----------
    /// The epoch is initialized but its pad material was never installed.
    EpochMaterialMissing(u64),
    /// The epoch's material was installed twice (a pad replacement would
    /// break pad parity — refused, resync instead).
    EpochMaterialAlreadyInstalled(u64),
    /// The member's tagpad slice for the epoch is exhausted (halt-and-resync
    /// condition, never a reuse).
    TagpadExhausted { member: MemberId, epoch: u64 },
    /// The message's counter is behind the receiver's expected pointer
    /// (replay). Rejected without burning anything.
    Replayed { member: MemberId, counter: u64 },
    /// The message's counter is ahead of the receiver's expected pointer (a
    /// gap — records were lost). Rejected without burning; resync.
    CounterGap {
        member: MemberId,
        expected: u64,
        got: u64,
    },
    /// The tag did not verify. The receiver's pad slice is burned and its
    /// expected counter advanced exactly as on success (pad parity across
    /// endpoints is an invariant — IMPL-NOTES deviation 5); the record is
    /// treated as lost; recovery is resync/retransmit.
    TagMismatch { member: MemberId, counter: u64 },
    /// `SenderAuth::CommitteeAttested` flow with no committee hook wired.
    NoCommitteeInstalled,
    /// The committee hook declined to attest (quorum absent, policy).
    CommitteeDeclined,
    /// A structurally malformed message (wrong tag count, missing
    /// attestation). Rejected WITHOUT burning — it never engaged the pad
    /// discipline.
    MalformedMessage(&'static str),
    /// The delivered material does not fit the deterministic carve layout
    /// (wrong size, not divisible, empty list).
    MaterialLayout(&'static str),
}

impl fmt::Display for GroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupError::EpochNotInitialized(e) => write!(f, "epoch {} not initialized", e),
            GroupError::DeliveryIncomplete(e) => write!(f, "epoch {} not fully delivered", e),
            GroupError::AlreadyOpen(e) => write!(f, "epoch {} already open", e),
            GroupError::NotRecipient { member, epoch } => {
                write!(f, "{:?} not a recipient of epoch {}", member.0, epoch)
            }
            GroupError::AlreadyDelivered { member, epoch } => {
                write!(f, "{:?} already holds epoch {}", member.0, epoch)
            }
            GroupError::NotHeld { member, epoch } => {
                write!(f, "{:?} does not hold epoch {}", member.0, epoch)
            }
            GroupError::NotMember(m) => write!(f, "{:?} is not a current member", m.0),
            GroupError::BelowComposeFloor { epoch, floor } => {
                write!(
                    f,
                    "epoch {} below composition floor {} (removal closed it)",
                    epoch, floor
                )
            }
            GroupError::MaxMessages => write!(f, "message budget exhausted"),
            GroupError::MaxEpochs => write!(f, "epoch budget exhausted"),
            GroupError::MaxMembershipVersions => write!(f, "membership version budget exhausted"),
            GroupError::MembershipState(m) => write!(f, "membership state error for {:?}", m.0),
            GroupError::EpochMaterialMissing(e) => {
                write!(f, "epoch {} has no installed material", e)
            }
            GroupError::EpochMaterialAlreadyInstalled(e) => {
                write!(f, "epoch {} material already installed", e)
            }
            GroupError::TagpadExhausted { member, epoch } => {
                write!(f, "{:?} tagpad exhausted for epoch {}", member.0, epoch)
            }
            GroupError::Replayed { member, counter } => {
                write!(f, "replayed message {:?} counter {}", member.0, counter)
            }
            GroupError::CounterGap {
                member,
                expected,
                got,
            } => {
                write!(
                    f,
                    "{:?} counter gap: expected {}, got {}",
                    member.0, expected, got
                )
            }
            GroupError::TagMismatch { member, counter } => {
                write!(
                    f,
                    "{:?} tag mismatch at counter {} (slice burned, record lost)",
                    member.0, counter
                )
            }
            GroupError::NoCommitteeInstalled => write!(f, "no committee attestation hook wired"),
            GroupError::CommitteeDeclined => write!(f, "the committee declined to attest"),
            GroupError::MalformedMessage(why) => write!(f, "malformed group message: {}", why),
            GroupError::MaterialLayout(why) => {
                write!(f, "material does not fit the carve layout: {}", why)
            }
        }
    }
}

/// The group state machine. Possession-indexed: `held` records which epoch
/// indexes a member holds *material for*; the actual bytes flow through
/// `t3s-core` carves at the delivery layer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupState {
    /// Everyone: current, past, and future members (the model's `Persons`).
    pub persons: BTreeSet<MemberId>,
    /// Model bounds (the .cfg's MaxEpochs / MaxMsgs).
    pub max_epochs: u64,
    pub max_msgs: u64,

    mem_list: BTreeSet<MemberId>,
    mem_ver: u64,
    list_hist: BTreeMap<u64, BTreeSet<MemberId>>,
    ep_init: u64,
    ep_bound: BTreeMap<u64, u64>,
    delivered: BTreeMap<u64, BTreeSet<MemberId>>,
    opened: BTreeSet<u64>,
    compose_floor: u64,
    held: BTreeMap<MemberId, BTreeSet<u64>>,
    removal: BTreeMap<MemberId, u64>,
    removal_tick: BTreeMap<MemberId, u64>,
    composed: BTreeSet<GroupMessage>,
    msg_ct: u64,
    reads: BTreeMap<MemberId, BTreeSet<u64>>,
    /// DIAGNOSTIC switch (the machine's `PrepBridges`): when set, membership
    /// changes stop burning bridged prep — the naive 0-RTT design
    /// `GroupEpochsDiagPrepBridge.cfg` shows violates `HeldWithinMembership`.
    /// Never set in protocol flows; exists so the model-check mirror can
    /// replay the diagnostic's counterexample on the real port.
    diag_prep_bridges: bool,
    /// DIAGNOSTIC switch (the machine's `PermissiveCompose`): when set,
    /// compose skips the removal floor — the naive design
    /// `GroupEpochsDiagPermissiveCompose.cfg` shows violates
    /// `NoPostRemovalReads`. Never set in protocol flows.
    diag_permissive_compose: bool,
}

impl GroupState {
    pub fn new(
        persons: impl IntoIterator<Item = MemberId>,
        initial: impl IntoIterator<Item = MemberId>,
        max_epochs: u64,
        max_msgs: u64,
    ) -> GroupState {
        let persons: BTreeSet<MemberId> = persons.into_iter().collect();
        let mem_list: BTreeSet<MemberId> = initial.into_iter().collect();
        debug_assert!(
            mem_list.iter().all(|m| persons.contains(m)),
            "initial members must be persons"
        );
        let mut list_hist = BTreeMap::new();
        list_hist.insert(0, mem_list.clone());
        let mut removal = BTreeMap::new();
        let mut removal_tick = BTreeMap::new();
        for m in &persons {
            removal.insert(*m, max_epochs);
            removal_tick.insert(*m, max_msgs + 1);
        }
        GroupState {
            persons: persons.clone(),
            max_epochs,
            max_msgs,
            mem_list,
            mem_ver: 0,
            list_hist,
            ep_init: 0,
            ep_bound: BTreeMap::new(),
            delivered: BTreeMap::new(),
            opened: BTreeSet::new(),
            compose_floor: 0,
            held: persons.into_iter().map(|m| (m, BTreeSet::new())).collect(),
            removal,
            removal_tick,
            composed: BTreeSet::new(),
            msg_ct: 0,
            reads: BTreeMap::new(),
            diag_prep_bridges: false,
            diag_permissive_compose: false,
        }
    }

    /// `RecipientsOf(e)`: the member list of the membership version the
    /// epoch was bound to at init.
    pub fn recipients_of(&self, e: u64) -> Option<&BTreeSet<MemberId>> {
        self.ep_bound.get(&e).and_then(|v| self.list_hist.get(v))
    }

    /// Authority: initialize the next epoch, binding it to the CURRENT
    /// membership version. This is the corrected prep rule's anchor: the
    /// recipient set is fixed at init; a membership change after init
    /// affects only later epochs.
    pub fn init_epoch(&mut self) -> Result<u64, GroupError> {
        if self.ep_init >= self.max_epochs {
            return Err(GroupError::MaxEpochs);
        }
        let e = self.ep_init;
        self.ep_bound.insert(e, self.mem_ver);
        self.delivered.insert(e, BTreeSet::new());
        self.ep_init += 1;
        Ok(e)
    }

    /// Authority: open epoch `e` once every bound recipient has received.
    /// Opening erases older held epochs (`{y ∈ held[m] : y ≥ e}`) — FS by
    /// erasure; removed members are exempt (they keep what they received).
    pub fn open_epoch(&mut self, e: u64) -> Result<(), GroupError> {
        let recipients = match self.recipients_of(e) {
            Some(r) => r.clone(),
            None => return Err(GroupError::EpochNotInitialized(e)),
        };
        if self.opened.contains(&e) {
            return Err(GroupError::AlreadyOpen(e));
        }
        if self
            .delivered
            .get(&e)
            .map(|d| d != &recipients)
            .unwrap_or(true)
        {
            return Err(GroupError::DeliveryIncomplete(e));
        }
        self.opened.insert(e);
        for m in &self.persons {
            if recipients.contains(m) {
                if let Some(h) = self.held.get_mut(m) {
                    let kept: BTreeSet<u64> = h.iter().copied().filter(|&y| y >= e).collect();
                    *h = kept;
                }
            }
        }
        Ok(())
    }

    /// Authority: remove a member. The NEXT epoch simply excludes them
    /// (`list_hist` versioning); their last usable material is epoch e−1;
    /// the composition floor jumps to the next epoch (stale epochs close —
    /// diagnostic 2.D2's rule).
    pub fn remove_member(&mut self, m: MemberId) -> Result<(), GroupError> {
        if self.mem_ver >= self.max_epochs {
            return Err(GroupError::MaxMembershipVersions);
        }
        if !self.mem_list.contains(&m) {
            return Err(GroupError::MembershipState(m));
        }
        // The corrected prep rule (diagnostic 2.D1): ANY membership change
        // burns the material bridged for the not-yet-initialized epoch — the
        // next epoch will be bound fresh to the post-change recipient set, so
        // pre-delivered material for it is dead and must be erased (FS by
        // erasure). Held sets can only contain `ep_init` via [`prep_epoch`];
        // delivered material is always < `ep_init`, so this never touches it.
        if !self.diag_prep_bridges {
            self.burn_bridged_prep();
        }
        let next_list = self.list_hist[&self.mem_ver].clone();
        let next_list = {
            let mut l = next_list;
            l.remove(&m);
            l
        };
        self.list_hist.insert(self.mem_ver + 1, next_list);
        self.mem_ver += 1;
        self.mem_list.remove(&m);
        self.removal.insert(m, self.ep_init);
        self.removal_tick.insert(m, self.msg_ct);
        if self.ep_init > self.compose_floor {
            self.compose_floor = self.ep_init;
        }
        Ok(())
    }

    /// Authority: add a member. The next epoch's material is delivered to
    /// them (join = delivery, not credential math).
    pub fn add_member(&mut self, m: MemberId) -> Result<(), GroupError> {
        if self.mem_ver >= self.max_epochs {
            return Err(GroupError::MaxMembershipVersions);
        }
        if !self.persons.contains(&m) || self.mem_list.contains(&m) {
            return Err(GroupError::MembershipState(m));
        }
        // Same burn as removal: a join changes the recipient set the next
        // epoch is bound to, so bridged prep dies with the change (the
        // joiner holds none of it — the epoch is delivered fresh to all).
        if !self.diag_prep_bridges {
            self.burn_bridged_prep();
        }
        let next_list = {
            let mut l = self.list_hist[&self.mem_ver].clone();
            l.insert(m);
            l
        };
        self.list_hist.insert(self.mem_ver + 1, next_list);
        self.mem_ver += 1;
        self.mem_list.insert(m);
        self.removal.insert(m, self.max_epochs);
        self.removal_tick.insert(m, self.max_msgs + 1);
        Ok(())
    }

    /// Authority: bridge the NEXT epoch's material (`ep_init`, not yet
    /// initialized) to the current member set — 16 §3.2's 0-RTT group opens.
    ///
    /// The bridge is guarded by construction: any later membership change
    /// (add or remove) burns it, because the epoch will be bound fresh to the
    /// post-change recipient set and the pre-delivered bytes are dead to
    /// everyone ([`GroupEpochsDiagPrepBridge.cfg`]'s corrected rule). With no
    /// intervening change, the prepped index survives the current epoch's
    /// open-erasure (`y ≥ e` keeps it) and the members already hold the
    /// epoch's material when it initializes.
    ///
    /// Model semantics, stated honestly: prep puts material in members'
    /// HANDS (`held`); the epoch-level receipt events (`deliver`) still fill
    /// the authority's ledger when the epoch initializes — the open guard
    /// tracks the ledger, not the bytes, exactly as the TLC machine pins it.
    /// Repeated prep for the same not-yet-initialized epoch is idempotent.
    pub fn prep_epoch(&mut self) -> Result<(), GroupError> {
        if self.ep_init >= self.max_epochs {
            return Err(GroupError::MaxEpochs);
        }
        let e = self.ep_init;
        for m in &self.mem_list {
            self.held.entry(*m).or_default().insert(e);
        }
        Ok(())
    }

    /// Erase the bridged prep for the not-yet-initialized epoch from every
    /// holder. Delivered material always has index < `ep_init`, so this can
    /// only ever erase prep-bridged bytes.
    fn burn_bridged_prep(&mut self) {
        let e = self.ep_init;
        for h in self.held.values_mut() {
            h.remove(&e);
        }
    }

    /// DIAGNOSTIC ONLY — mirrors `GroupEpochsDiagPrepBridge.cfg`
    /// (`PrepBridges = TRUE`): membership changes stop burning bridged prep.
    /// The model-check mirror replays the diagnostic's expected violation on
    /// this switch; protocol flows must never call it.
    #[doc(hidden)]
    pub fn diagnostic_prep_bridges(&mut self) {
        self.diag_prep_bridges = true;
    }

    /// DIAGNOSTIC ONLY — mirrors `GroupEpochsDiagPermissiveCompose.cfg`
    /// (`PermissiveCompose = TRUE`): compose skips the removal floor. The
    /// model-check mirror replays the diagnostic's expected violation on
    /// this switch; protocol flows must never call it.
    #[doc(hidden)]
    pub fn diagnostic_permissive_compose(&mut self) {
        self.diag_permissive_compose = true;
    }

    /// Delivery: member `m` receives epoch `e`'s material. Guarded by the
    /// bound recipient set (the delivery gate IS the enforcement point for
    /// removal — the mail stops).
    pub fn deliver(&mut self, e: u64, m: MemberId) -> Result<(), GroupError> {
        let recipients = match self.recipients_of(e) {
            Some(r) => r.clone(),
            None => return Err(GroupError::EpochNotInitialized(e)),
        };
        if !recipients.contains(&m) {
            return Err(GroupError::NotRecipient {
                member: m,
                epoch: e,
            });
        }
        let d = self
            .delivered
            .get_mut(&e)
            .ok_or(GroupError::EpochNotInitialized(e))?;
        if !d.insert(m) {
            return Err(GroupError::AlreadyDelivered {
                member: m,
                epoch: e,
            });
        }
        self.held.entry(m).or_default().insert(e);
        Ok(())
    }

    /// Composition (16 §3.2 + the strict removal close): the member composes
    /// under an OPENED epoch whose material they hold, at or after the
    /// composition floor.
    pub fn compose(&mut self, m: MemberId, e: u64) -> Result<GroupMessage, GroupError> {
        if self.msg_ct >= self.max_msgs {
            return Err(GroupError::MaxMessages);
        }
        if !self.opened.contains(&e) {
            return Err(GroupError::EpochNotInitialized(e));
        }
        if !self.held.get(&m).map(|h| h.contains(&e)).unwrap_or(false) {
            return Err(GroupError::NotHeld {
                member: m,
                epoch: e,
            });
        }
        if !self.mem_list.contains(&m) {
            return Err(GroupError::NotMember(m));
        }
        if !self.diag_permissive_compose && e < self.compose_floor {
            return Err(GroupError::BelowComposeFloor {
                epoch: e,
                floor: self.compose_floor,
            });
        }
        let msg = GroupMessage {
            epoch: e,
            from: m,
            id: self.msg_ct,
            tick: self.msg_ct,
        };
        self.composed.insert(msg);
        self.msg_ct += 1;
        Ok(msg)
    }

    /// Read: readable iff the reader holds the message's epoch's material —
    /// possession is the only gate; there is nothing to cryptanalyze.
    pub fn read(&mut self, m: MemberId, msg: &GroupMessage) -> Result<(), GroupError> {
        if !self
            .held
            .get(&m)
            .map(|h| h.contains(&msg.epoch))
            .unwrap_or(false)
        {
            return Err(GroupError::NotHeld {
                member: m,
                epoch: msg.epoch,
            });
        }
        self.reads.entry(m).or_default().insert(msg.id);
        Ok(())
    }

    // -- invariants (the machine's checked claims) --------------------------

    /// `HeldWithinMembership`: a member never HOLDS material of an epoch at
    /// or after their removal epoch.
    pub fn held_within_membership(&self) -> bool {
        self.persons.iter().all(|m| {
            let removal_at = self.removal.get(m).copied().unwrap_or(self.max_epochs);
            self.held
                .get(m)
                .map(|h| h.iter().all(|&e| e < removal_at))
                .unwrap_or(true)
        })
    }

    /// `NoPostRemovalReads`: no message composed at/after a member's removal
    /// tick is readable by them.
    pub fn no_post_removal_reads(&self) -> bool {
        self.persons.iter().all(|m| {
            let removal_at = self.removal.get(m).copied().unwrap_or(self.max_epochs);
            if removal_at >= self.max_epochs {
                return true; // never removed
            }
            let tick = self
                .removal_tick
                .get(m)
                .copied()
                .unwrap_or(self.max_msgs + 1);
            self.reads
                .get(m)
                .map(|r| {
                    r.iter().all(|id| {
                        self.composed
                            .iter()
                            .find(|msg| msg.id == *id)
                            .map(|msg| msg.tick < tick)
                            .unwrap_or(true)
                    })
                })
                .unwrap_or(true)
        })
    }

    /// `NoCompositionUnderRemovedMaterial` — diagnostic 2.D2's rule as a
    /// state property: a message composed under an epoch a removed member
    /// still holds must predate that member's removal event. The composition
    /// floor (jumped to `ep_init` at every removal) is what forces this; the
    /// permissive diagnostic machine violates it on the same trace TLC found.
    pub fn no_composition_under_removed_material(&self) -> bool {
        self.composed.iter().all(|msg| {
            self.persons.iter().all(|p| {
                if self.mem_list.contains(p) {
                    return true;
                }
                let holds = self
                    .held
                    .get(p)
                    .map(|h| h.contains(&msg.epoch))
                    .unwrap_or(false);
                if !holds {
                    return true;
                }
                let tick = self
                    .removal_tick
                    .get(p)
                    .copied()
                    .unwrap_or(self.max_msgs + 1);
                msg.tick < tick
            })
        })
    }

    /// Both FS invariants at once, plus the stale-epoch close (diagnostic
    /// 2.D2's rule as a state property) — the model-check mirror's per-state
    /// check.
    pub fn fs_invariants_hold(&self) -> bool {
        self.held_within_membership()
            && self.no_post_removal_reads()
            && self.no_composition_under_removed_material()
    }

    // -- read-only accessors for tests and the delivery layer ---------------

    pub fn members(&self) -> &BTreeSet<MemberId> {
        &self.mem_list
    }

    pub fn membership_version(&self) -> u64 {
        self.mem_ver
    }

    pub fn epochs_initialized(&self) -> u64 {
        self.ep_init
    }

    pub fn is_open(&self, e: u64) -> bool {
        self.opened.contains(&e)
    }

    pub fn held_epochs(&self, m: MemberId) -> Option<&BTreeSet<u64>> {
        self.held.get(&m)
    }

    /// The membership version epoch `e` was bound to at init (`ep_bound`).
    pub fn bound_version(&self, e: u64) -> Option<u64> {
        self.ep_bound.get(&e).copied()
    }

    /// The composition floor a removal set (stale-epoch close, 2.D2).
    pub fn compose_floor(&self) -> u64 {
        self.compose_floor
    }

    /// The epoch index a member was removed at (`max_epochs` = never removed).
    pub fn removal_epoch_of(&self, m: MemberId) -> u64 {
        self.removal.get(&m).copied().unwrap_or(self.max_epochs)
    }

    /// The message tick a member was removed at (`max_msgs + 1` = never).
    pub fn removal_tick_of(&self, m: MemberId) -> u64 {
        self.removal_tick
            .get(&m)
            .copied()
            .unwrap_or(self.max_msgs + 1)
    }

    /// The message ids a member has read (the FS observability surface).
    /// `None` when the member has read nothing.
    pub fn reads_of(&self, m: MemberId) -> Option<&BTreeSet<u64>> {
        self.reads.get(&m)
    }

    /// Whether the next epoch's material is currently prep-bridged to the
    /// member set (the outstanding bridge a membership change would burn).
    pub fn prep_bridged(&self) -> bool {
        self.ep_init < self.max_epochs
            && self.mem_list.iter().any(|m| {
                self.held
                    .get(m)
                    .map(|h| h.contains(&self.ep_init))
                    .unwrap_or(false)
            })
    }

    pub fn composed_messages(&self) -> impl Iterator<Item = &GroupMessage> {
        self.composed.iter()
    }
}
