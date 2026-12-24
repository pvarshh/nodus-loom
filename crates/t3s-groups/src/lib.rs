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
//! # The model-check mirror
//!
//! `tests/model_check.rs` runs an exhaustive bounded-state exploration of
//! this state machine — the same action set and bounds as the TLC config
//! (3 persons, 2 initial, MaxEpochs 2, MaxMsgs 1) — asserting
//! [`GroupState::held_within_membership`] and
//! [`GroupState::no_post_removal_reads`] on every reachable state. The
//! full-scale bounds remain the TLC cluster's job; the Rust mirror exists so
//! an API change that breaks the verified semantics fails CI immediately
//! (DD-23: the implementation replays the machine's semantics).
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt;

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
            GroupError::NotHeld { member, epoch } => write!(f, "{:?} does not hold epoch {}", member.0, epoch),
            GroupError::NotMember(m) => write!(f, "{:?} is not a current member", m.0),
            GroupError::BelowComposeFloor { epoch, floor } => {
                write!(f, "epoch {} below composition floor {} (removal closed it)", epoch, floor)
            }
            GroupError::MaxMessages => write!(f, "message budget exhausted"),
            GroupError::MaxEpochs => write!(f, "epoch budget exhausted"),
            GroupError::MaxMembershipVersions => write!(f, "membership version budget exhausted"),
            GroupError::MembershipState(m) => write!(f, "membership state error for {:?}", m.0),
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
}

impl GroupState {
    pub fn new(persons: impl IntoIterator<Item = MemberId>, initial: impl IntoIterator<Item = MemberId>, max_epochs: u64, max_msgs: u64) -> GroupState {
        let persons: BTreeSet<MemberId> = persons.into_iter().collect();
        let mem_list: BTreeSet<MemberId> = initial.into_iter().collect();
        debug_assert!(mem_list.iter().all(|m| persons.contains(m)), "initial members must be persons");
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
        if self.delivered.get(&e).map(|d| d != &recipients).unwrap_or(true) {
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
        let next_list = self.list_hist[&self.mem_ver].clone();
        let next_list = { let mut l = next_list; l.remove(&m); l };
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
        let next_list = { let mut l = self.list_hist[&self.mem_ver].clone(); l.insert(m); l };
        self.list_hist.insert(self.mem_ver + 1, next_list);
        self.mem_ver += 1;
        self.mem_list.insert(m);
        self.removal.insert(m, self.max_epochs);
        self.removal_tick.insert(m, self.max_msgs + 1);
        Ok(())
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
            return Err(GroupError::NotRecipient { member: m, epoch: e });
        }
        let d = self.delivered.get_mut(&e).ok_or(GroupError::EpochNotInitialized(e))?;
        if !d.insert(m) {
            return Err(GroupError::AlreadyDelivered { member: m, epoch: e });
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
            return Err(GroupError::NotHeld { member: m, epoch: e });
        }
        if !self.mem_list.contains(&m) {
            return Err(GroupError::NotMember(m));
        }
        if e < self.compose_floor {
            return Err(GroupError::BelowComposeFloor { epoch: e, floor: self.compose_floor });
        }
        let msg = GroupMessage { epoch: e, from: m, id: self.msg_ct, tick: self.msg_ct };
        self.composed.insert(msg);
        self.msg_ct += 1;
        Ok(msg)
    }

    /// Read: readable iff the reader holds the message's epoch's material —
    /// possession is the only gate; there is nothing to cryptanalyze.
    pub fn read(&mut self, m: MemberId, msg: &GroupMessage) -> Result<(), GroupError> {
        if !self.held.get(&m).map(|h| h.contains(&msg.epoch)).unwrap_or(false) {
            return Err(GroupError::NotHeld { member: m, epoch: msg.epoch });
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
            self.held.get(m).map(|h| h.iter().all(|&e| e < removal_at)).unwrap_or(true)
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
            let tick = self.removal_tick.get(m).copied().unwrap_or(self.max_msgs + 1);
            self.reads.get(m).map(|r| {
                r.iter().all(|id| {
                    self.composed.iter().find(|msg| msg.id == *id).map(|msg| msg.tick < tick).unwrap_or(true)
                })
            }).unwrap_or(true)
        })
    }

    /// Both FS invariants at once (the model-check mirror's per-state check).
    pub fn fs_invariants_hold(&self) -> bool {
        self.held_within_membership() && self.no_post_removal_reads()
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

    pub fn composed_messages(&self) -> impl Iterator<Item = &GroupMessage> {
        self.composed.iter()
    }
}
