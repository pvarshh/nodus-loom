//! The group channel, the runtime that drives the TLC-verified
//! [`GroupState`] semantics end to end: epoch material in, membership-MAC
//! tags out, punctual acceptance on the way back.
//!
//! # Shape
//!
//! [`GroupChannel`] owns a [`GroupState`] (the model contract, its action
//! guards are NOT re-implemented here, only delegated to) and the per-epoch
//! pad bookkeeping the delivery layer installs:
//!
//! * [`GroupTagpads`], the membership-MAC slices (DD-13's default row);
//! * [`AttributionPads`], the opt-in per-sender grid (n× tag cost);
//! * a [`CommitteeAttestor`] hook, DD-10's committee, wired for governance
//!   flows (adopt-not-build; the runtime refuses rather than downgrades).
//!
//! # What the runtime adds over the model
//!
//! The model is possession-indexed; the runtime binds the possession to
//! bytes and pointers:
//!
//! * **Send** composes through the model (member + held + opened + floor
//!   so a removed member's honest send path is refused at composition, the
//!   mail stopping before any tag is produced), then tags under the
//!   sender's own slice at a monotone per-`(epoch, sender)` counter.
//! * **Receive** is punctual: only the exact expected counter is accepted
//!   (replay and gaps are rejected WITHOUT touching state, the same
//!   discipline `t3s-transport` pins for pairwise frames); a failed verify
//!   burns its pad slice and advances the pointer exactly as a success does
//!   (pad parity across endpoints is an invariant, IMPL-NOTES deviation 5);
//!   the record is treated as lost, recovery is resync/retransmit.
//! * **The FS envelope, honestly stated:** removal's enforcement is the
//!   delivery gate plus erasure, not sender exclusion. A removed member
//!   keeps the pads of epochs they received (exempt from the protocol's
//!   erasure) and could hand-craft tags under them; but every current
//!   member erases those epochs at the next open, so such messages die at
//!   the receiver's `held` gate. Their last USABLE material is the boundary
//!   epoch, reading history up to the boundary, nothing after. The
//!   composition floor closes the HONEST compose path, and it is a
//!   sender-side gate only: a byzantine removed member holding the
//!   boundary epoch's material can still hand-craft VALID wire messages
//!   under it (their own slice, correct counters) and current members
//!   accept them, because the receive path's gates are possession,
//!   punctuality and the tag, none of which binds the composer's current
//!   membership. The send-stop for a removed member is therefore bounded by
//!   the epoch boundary, not eliminated. Per-sender attribution narrows the
//!   window to the same epoch boundary; committee attestation excludes
//!   post-removal statements outright (the committee simply does not attest
//!   a non-member), that is DD-13's governance tier doing the work
//!   MACs cannot.
#![allow(dead_code)]

use crate::attribution::AttributionPads;
use crate::field::TAG_LEN;
use crate::mac::{CommitteeAttestor, GroupTagpads};
use crate::{GroupError, GroupMessage, GroupState, MemberId, SenderAuth};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// A group message as it crosses the wire (the payload of a `Data`/group
/// record under the epoch's tag discipline, the GROUP-EPOCH manifest is the
/// delivery-side counterpart, [`crate::EpochManifest`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupWireMessage {
    /// The delivery epoch the message was composed (and tagged) under.
    pub epoch: u64,
    /// The CLAIMED sender (membership-MAC: deniable by construction).
    pub from: MemberId,
    /// The sender's positional slot in this epoch (pad derivation input).
    pub counter: u64,
    /// The composing order (the model's message id; dedup/ack on the wire).
    pub ref_id: u64,
    pub payload: Vec<u8>,
    /// MAC tags: 1 under membership-MAC; one per bound recipient (sorted,
    /// the carve order) under per-sender attribution; empty in committee
    /// mode (the attestation rides in `attestation`).
    pub tags: Vec<[u8; TAG_LEN]>,
    /// The committee's attestation blob (CommitteeAttested mode only).
    pub attestation: Option<Vec<u8>>,
}

impl GroupWireMessage {
    /// The canonical bytes an attestation covers (injective in the
    /// message's binding fields).
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 + 8 + 8 + self.payload.len());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.from.0);
        out.extend_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(&self.ref_id.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// The runtime around one group's model state.
pub struct GroupChannel {
    state: GroupState,
    auth: SenderAuth,
    pads: BTreeMap<u64, GroupTagpads>,
    attribution: BTreeMap<u64, AttributionPads>,
    committee: Option<Box<dyn CommitteeAttestor>>,
    /// Next send counter per (epoch, sender), each sender's slice advances
    /// positionally; two senders never share a pad position.
    send_next: BTreeMap<(u64, MemberId), u64>,
    /// Expected receive counter per (epoch, receiver, sender), each
    /// member's punctual pointer into the claimed sender's slice; the
    /// god-view runs every member's receive against one map.
    recv_next: BTreeMap<(u64, MemberId, MemberId), u64>,
}

impl GroupChannel {
    pub fn new(state: GroupState, auth: SenderAuth) -> Self {
        GroupChannel {
            state,
            auth,
            pads: BTreeMap::new(),
            attribution: BTreeMap::new(),
            committee: None,
            send_next: BTreeMap::new(),
            recv_next: BTreeMap::new(),
        }
    }

    pub fn state(&self) -> &GroupState {
        &self.state
    }

    /// Direct access for the delivery/membership flow, the model's pinned
    /// methods are the only way state changes; the runtime adds no actions.
    pub fn state_mut(&mut self) -> &mut GroupState {
        &mut self.state
    }

    pub fn auth(&self) -> &SenderAuth {
        &self.auth
    }

    /// Install the epoch's delivered material (the membership-MAC slices).
    /// The epoch must be initialized (its bound recipient set is the carve
    /// order) and not already installed.
    pub fn install_material(&mut self, epoch: u64, material: &[u8]) -> Result<(), GroupError> {
        if self.pads.contains_key(&epoch) {
            return Err(GroupError::EpochMaterialAlreadyInstalled(epoch));
        }
        let recipients: Vec<MemberId> = self
            .state
            .recipients_of(epoch)
            .ok_or(GroupError::EpochNotInitialized(epoch))?
            .iter()
            .copied()
            .collect();
        let pads = GroupTagpads::carve(epoch, material, &recipients)?;
        self.pads.insert(epoch, pads);
        Ok(())
    }

    /// Install the epoch's per-sender attribution grid (the opt-in mode's
    /// n² pad layout).
    pub fn install_attribution_material(
        &mut self,
        epoch: u64,
        material: &[u8],
    ) -> Result<(), GroupError> {
        if self.attribution.contains_key(&epoch) {
            return Err(GroupError::EpochMaterialAlreadyInstalled(epoch));
        }
        let recipients: Vec<MemberId> = self
            .state
            .recipients_of(epoch)
            .ok_or(GroupError::EpochNotInitialized(epoch))?
            .iter()
            .copied()
            .collect();
        let pads = AttributionPads::carve(epoch, material, &recipients)?;
        self.attribution.insert(epoch, pads);
        Ok(())
    }

    /// Wire the committee attestation hook (DD-10's machinery, caller-owned).
    pub fn set_committee(&mut self, committee: Box<dyn CommitteeAttestor>) {
        self.committee = Some(committee);
    }

    /// Retire an epoch's installed material: erase every byte this channel
    /// still holds for `epoch` and drop the entries. The model erases held
    /// epochs at the NEXT open ("FS by erasure"); the runtime's material
    /// copies previously lived in `pads`/`attribution` for the channel's
    /// whole life with no erasure point, so a memory-disclosure adversary
    /// could recover epochs the model counted as erased (review-systems
    /// R-6). Returns whether anything was retired. In deployment each
    /// member's own copy is erased behind its own pointer; this retires the
    /// bytes THIS object owns.
    pub fn retire_epoch(&mut self, epoch: u64) -> bool {
        let mut retired = false;
        if let Some(mut pads) = self.pads.remove(&epoch) {
            pads.erase_material();
            retired = true;
        }
        if let Some(mut attr) = self.attribution.remove(&epoch) {
            attr.erase_material();
            retired = true;
        }
        retired
    }

    // -- flow delegates (the model's pinned semantics, one object) ----------

    pub fn init_epoch(&mut self) -> Result<u64, GroupError> {
        self.state.init_epoch()
    }

    pub fn prep_epoch(&mut self) -> Result<(), GroupError> {
        self.state.prep_epoch()
    }

    pub fn deliver(&mut self, epoch: u64, member: MemberId) -> Result<(), GroupError> {
        self.state.deliver(epoch, member)
    }

    pub fn open_epoch(&mut self, epoch: u64) -> Result<(), GroupError> {
        self.state.open_epoch(epoch)
    }

    pub fn add_member(&mut self, member: MemberId) -> Result<(), GroupError> {
        self.state.add_member(member)
    }

    pub fn remove_member(&mut self, member: MemberId) -> Result<(), GroupError> {
        self.state.remove_member(member)
    }

    /// The receiver's expected counter for `(epoch, receiver, sender)`
    /// (audit/tests).
    pub fn recv_expected(&self, epoch: u64, receiver: MemberId, from: MemberId) -> u64 {
        self.recv_next
            .get(&(epoch, receiver, from))
            .copied()
            .unwrap_or(0)
    }

    /// The sender's next counter for `(epoch, sender)` (audit/tests).
    pub fn send_expected(&self, epoch: u64, from: MemberId) -> u64 {
        self.send_next.get(&(epoch, from)).copied().unwrap_or(0)
    }

    // -- the MAC'd message path --------------------------------------------

    /// Compose + tag. The model's composition gates run FIRST (membership,
    /// possession, floor), the mail stops at composition for anyone the
    /// member list already excludes.
    pub fn send(
        &mut self,
        from: MemberId,
        epoch: u64,
        payload: &[u8],
    ) -> Result<GroupWireMessage, GroupError> {
        let msg = self.state.compose(from, epoch)?;
        let counter = self.send_next.entry((epoch, from)).or_insert(0);
        let counter = *counter;
        let mut wire = GroupWireMessage {
            epoch,
            from,
            counter,
            ref_id: msg.id,
            payload: payload.to_vec(),
            tags: Vec::new(),
            attestation: None,
        };
        match self.auth {
            SenderAuth::MembershipClaimed => {
                let pads = self
                    .pads
                    .get_mut(&epoch)
                    .ok_or(GroupError::EpochMaterialMissing(epoch))?;
                let tag = pads.tag(from, counter, payload)?;
                wire.tags.push(tag);
            }
            SenderAuth::PerSenderAttribution => {
                let recipients = self
                    .state
                    .recipients_of(epoch)
                    .ok_or(GroupError::EpochNotInitialized(epoch))?;
                let attr = self
                    .attribution
                    .get_mut(&epoch)
                    .ok_or(GroupError::EpochMaterialMissing(epoch))?;
                for r in recipients {
                    wire.tags.push(attr.tag(from, *r, counter, payload)?);
                }
            }
            SenderAuth::CommitteeAttested => {
                let committee = self
                    .committee
                    .as_ref()
                    .ok_or(GroupError::NoCommitteeInstalled)?;
                let canonical = wire.canonical();
                let attestation = committee
                    .attest(&canonical)
                    .ok_or(GroupError::CommitteeDeclined)?;
                wire.attestation = Some(attestation);
            }
        }
        *self
            .send_next
            .get_mut(&(epoch, from))
            .expect("entry inserted above") += 1;
        Ok(wire)
    }

    /// Verify + read as `as_member`. Punctual: only the exact expected
    /// counter is accepted; a mismatched tag burns its slice and advances
    /// the pointer (the record is lost; resync/retransmit recovers).
    pub fn receive(
        &mut self,
        as_member: MemberId,
        wire: &GroupWireMessage,
    ) -> Result<(), GroupError> {
        // Possession is the only read gate (nothing to cryptanalyze): the
        // reader must hold the message's epoch's material. This is what
        // stops a removed member (and any late joiner, the default is no
        // history) from reading epochs they do not hold.
        let holds = self
            .state
            .held_epochs(as_member)
            .map(|h| h.contains(&wire.epoch))
            .unwrap_or(false);
        if !holds {
            return Err(GroupError::NotHeld {
                member: as_member,
                epoch: wire.epoch,
            });
        }
        let expected = self
            .recv_next
            .entry((wire.epoch, as_member, wire.from))
            .or_insert(0);
        let expected = *expected;
        if wire.counter < expected {
            return Err(GroupError::Replayed {
                member: wire.from,
                counter: wire.counter,
            });
        }
        if wire.counter > expected {
            return Err(GroupError::CounterGap {
                member: wire.from,
                expected,
                got: wire.counter,
            });
        }
        let verified = match self.auth {
            SenderAuth::MembershipClaimed => {
                let pads = self
                    .pads
                    .get_mut(&wire.epoch)
                    .ok_or(GroupError::EpochMaterialMissing(wire.epoch))?;
                let tag = *wire
                    .tags
                    .first()
                    .ok_or(GroupError::MalformedMessage("missing tag"))?;
                pads.verify(wire.from, expected, &wire.payload, &tag)?
            }
            SenderAuth::PerSenderAttribution => {
                let my_index = self
                    .state
                    .recipients_of(wire.epoch)
                    .ok_or(GroupError::EpochNotInitialized(wire.epoch))?
                    .iter()
                    .position(|m| *m == as_member)
                    .ok_or(GroupError::NotRecipient {
                        member: as_member,
                        epoch: wire.epoch,
                    })?;
                let attr = self
                    .attribution
                    .get_mut(&wire.epoch)
                    .ok_or(GroupError::EpochMaterialMissing(wire.epoch))?;
                let tag = wire.tags.get(my_index).ok_or(GroupError::MalformedMessage(
                    "tag count does not match the recipient set",
                ))?;
                attr.verify(wire.from, as_member, expected, &wire.payload, tag)?
            }
            SenderAuth::CommitteeAttested => {
                let attestation = wire
                    .attestation
                    .as_ref()
                    .ok_or(GroupError::MalformedMessage(
                        "committee mode requires an attestation",
                    ))?;
                let committee = self
                    .committee
                    .as_ref()
                    .ok_or(GroupError::NoCommitteeInstalled)?;
                committee.verify(&wire.canonical(), attestation)
            }
        };
        // Pad parity across endpoints is an invariant: the receiver's
        // expected counter advances on EVERY engaged verification, success
        // or failure.
        *self
            .recv_next
            .get_mut(&(wire.epoch, as_member, wire.from))
            .expect("entry inserted above") += 1;
        if !verified {
            return Err(GroupError::TagMismatch {
                member: wire.from,
                counter: wire.counter,
            });
        }
        // The model-level read (FS observability): possession already gated.
        let model_msg = GroupMessage {
            epoch: wire.epoch,
            from: wire.from,
            id: wire.ref_id,
            tick: 0,
        };
        self.state.read(as_member, &model_msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeliverySource, DeliveryTree, EpochManifest};

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    fn material(len: usize) -> Vec<u8> {
        // Deterministic test material, never a production entropy claim.
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(11))
            .collect()
    }

    fn membership_channel(n: u8, slice: usize) -> GroupChannel {
        let persons: Vec<MemberId> = (1..=n).map(m).collect();
        let mut ch = GroupChannel::new(
            GroupState::new(persons.iter().copied(), persons.iter().copied(), 8, 8),
            SenderAuth::MembershipClaimed,
        );
        let e = ch.init_epoch().unwrap();
        for p in &persons {
            ch.deliver(e, *p).unwrap();
        }
        ch.open_epoch(e).unwrap();
        ch.install_material(e, &material(persons.len() as usize * slice))
            .unwrap();
        ch
    }

    struct AlwaysAttest;
    impl CommitteeAttestor for AlwaysAttest {
        fn attest(&self, canonical: &[u8]) -> Option<Vec<u8>> {
            Some(canonical.to_vec())
        }
        fn verify(&self, canonical: &[u8], attestation: &[u8]) -> bool {
            canonical == attestation
        }
    }

    #[test]
    fn send_verify_roundtrip_over_the_model() {
        let mut ch = membership_channel(3, 64);
        let wire = ch.send(m(1), 0, b"epoch zero traffic").unwrap();
        assert_eq!(wire.tags.len(), 1, "membership-MAC default: one tag");
        assert_eq!(wire.from, m(1));
        ch.receive(m(2), &wire).unwrap();
        ch.receive(m(3), &wire).unwrap();
        // The model recorded both reads (the FS observability surface).
        assert_eq!(ch.state().reads_of(m(2)).map(|r| r.len()), Some(1));
        assert_eq!(ch.state().reads_of(m(3)).map(|r| r.len()), Some(1));
        // Sender counters advance per sender; every receiver stays punctual
        // on its OWN pointer into the claimed sender's slice.
        assert_eq!(ch.send_expected(0, m(1)), 1);
        assert_eq!(ch.recv_expected(0, m(2), m(1)), 1);
        assert_eq!(ch.recv_expected(0, m(3), m(1)), 1);
    }

    #[test]
    fn removed_member_cannot_send_or_receive_past_the_boundary() {
        let mut ch = membership_channel(3, 64);
        // Pre-removal history: one message m2 receives now, one composed
        // pre-removal that m2 has not received yet (late delivery).
        let history0 = ch.send(m(1), 0, b"pre-removal history").unwrap();
        let history1 = ch.send(m(1), 0, b"pre-removal, not yet delivered").unwrap();
        ch.receive(m(2), &history0).unwrap();
        ch.remove_member(m(2)).unwrap();
        // Honest send path: composition refuses (mail stops before tags).
        assert!(matches!(
            ch.send(m(2), 0, b"stale"),
            Err(GroupError::NotMember(_))
        ));
        // The next epoch excludes the removed member structurally.
        let e1 = ch.init_epoch().unwrap();
        assert!(!ch.state().recipients_of(e1).unwrap().contains(&m(2)));
        assert!(matches!(
            ch.deliver(e1, m(2)),
            Err(GroupError::NotRecipient { .. })
        ));
        for p in [m(1), m(3)] {
            ch.deliver(e1, p).unwrap();
        }
        ch.open_epoch(e1).unwrap();
        ch.install_material(e1, &material(2 * 64)).unwrap();
        let wire = ch.send(m(1), e1, b"after the boundary").unwrap();
        // The removed member never holds the new epoch: the delivery gate is
        // the enforcement point, and the receiver's held check is the last
        // line.
        assert!(matches!(
            ch.receive(m(2), &wire),
            Err(GroupError::NotHeld { member, epoch: 1 }) if member == m(2)
        ));
        // History up to the boundary stays readable: a pre-removal message
        // that arrives late still verifies, they keep what the epoch's
        // delivery covered, and this one predates their removal tick.
        ch.receive(m(2), &history1).unwrap();
        // A REPLAY of the already-received history message is rejected
        // (replay-impossible, I2) without touching state.
        assert!(matches!(
            ch.receive(m(2), &history0),
            Err(GroupError::Replayed { .. })
        ));
        // A CURRENT member cannot send under the old epoch either, they
        // erased its material at the open of e1 (FS by erasure).
        assert!(matches!(
            ch.send(m(1), 0, b"too late"),
            Err(GroupError::NotHeld { member, epoch: 0 }) if member == m(1)
        ));
        assert!(ch.state().fs_invariants_hold());
    }

    #[test]
    fn replay_and_gap_are_rejected_without_burning() {
        let mut ch = membership_channel(2, 96); // 3 tags per sender
        let w0 = ch.send(m(1), 0, b"first").unwrap();
        let w1 = ch.send(m(1), 0, b"second").unwrap();
        ch.receive(m(2), &w0).unwrap();
        // Replay of the first message: behind m2's expected pointer.
        assert!(matches!(
            ch.receive(m(2), &w0),
            Err(GroupError::Replayed { member, counter: 0 }) if member == m(1)
        ));
        // In-order next message verifies.
        ch.receive(m(2), &w1).unwrap();
        // A fabricated FUTURE counter is a gap: rejected untouched.
        let mut future = w1.clone();
        future.counter = 5;
        assert!(matches!(
            ch.receive(m(2), &future),
            Err(GroupError::CounterGap { member, expected: 2, got: 5 }) if member == m(1)
        ));
        // Nothing was consumed by the rejected attempts: counter 2 (the
        // sender's next honest slot) still verifies when it arrives.
        let w2 = ch.send(m(1), 0, b"third").unwrap();
        ch.receive(m(2), &w2).unwrap();
    }

    #[test]
    fn tag_mismatch_burns_and_advances_parity() {
        let mut ch = membership_channel(2, 96);
        let mut forged = ch.send(m(1), 0, b"real").unwrap();
        forged.payload = b"fake".to_vec(); // tampered AFTER tagging
        assert!(matches!(
            ch.receive(m(2), &forged),
            Err(GroupError::TagMismatch { member, counter: 0 }) if member == m(1)
        ));
        // Pad parity: m2's pointer advanced past the burned slice, exactly
        // as the sender's did. The sender's next honest message (counter 1)
        // verifies in lockstep, no rewind, no drift.
        assert_eq!(ch.recv_expected(0, m(2), m(1)), 1);
        let honest = ch.send(m(1), 0, b"retransmit under the next pad").unwrap();
        ch.receive(m(2), &honest).unwrap();
        assert_eq!(ch.recv_expected(0, m(2), m(1)), 2);
    }

    #[test]
    fn per_sender_attribution_mode_n_tags() {
        let persons: Vec<MemberId> = (1..=3).map(m).collect();
        let mut ch = GroupChannel::new(
            GroupState::new(persons.iter().copied(), persons.iter().copied(), 8, 8),
            SenderAuth::PerSenderAttribution,
        );
        let e = ch.init_epoch().unwrap();
        for p in &persons {
            ch.deliver(e, *p).unwrap();
        }
        ch.open_epoch(e).unwrap();
        ch.install_attribution_material(e, &material(3 * 3 * 48))
            .unwrap();
        let wire = ch.send(m(2), e, b"attributed").unwrap();
        assert_eq!(
            wire.tags.len(),
            3,
            "n tags per message (the DD-13 price row)"
        );
        // Every recipient verifies their own slot.
        for p in &persons {
            ch.receive(*p, &wire).unwrap();
        }
        // The tags are pair-bound: relabeling the claimed sender fails
        // the receiver recomputes under (m3→m1)'s pad, not (m2→m1)'s.
        let mut swapped = wire.clone();
        swapped.from = m(3);
        assert!(matches!(
            ch.receive(m(1), &swapped),
            Err(GroupError::TagMismatch { member, counter: 0 }) if member == m(3)
        ));
    }

    #[test]
    fn committee_hook_routes_and_refuses_without_wiring() {
        // No committee wired: refuse loudly rather than downgrade the label.
        let mut ch = GroupChannel::new(
            GroupState::new([m(1), m(2)], [m(1), m(2)], 8, 8),
            SenderAuth::CommitteeAttested,
        );
        assert!(matches!(
            ch.send(m(1), 0, b"attest me"),
            Err(GroupError::EpochNotInitialized(0))
        ));
        let e = ch.init_epoch().unwrap();
        ch.deliver(e, m(1)).unwrap();
        ch.deliver(e, m(2)).unwrap();
        ch.open_epoch(e).unwrap();
        assert!(matches!(
            ch.send(m(1), e, b"attest me"),
            Err(GroupError::NoCommitteeInstalled)
        ));
        // Wire it: the hook attests; the receiver verifies.
        ch.set_committee(Box::new(AlwaysAttest));
        let wire = ch.send(m(1), e, b"attest me").unwrap();
        assert!(wire.attestation.is_some() && wire.tags.is_empty());
        ch.receive(m(2), &wire).unwrap();
        // A tampered body at the NEXT slot fails the attestation check and
        // burns the punctual slot exactly as any failed engagement does.
        let mut bad = ch.send(m(1), e, b"attest me too").unwrap();
        bad.payload = b"tampered".to_vec();
        assert!(matches!(
            ch.receive(m(2), &bad),
            Err(GroupError::TagMismatch { member, counter: 1 }) if member == m(1)
        ));
        assert_eq!(ch.recv_expected(e, m(2), m(1)), 2);
    }

    #[test]
    fn manifest_and_tree_flow_through_the_channel_view() {
        let ch = membership_channel(4, 64);
        let man = crate::EpochManifest::for_epoch([5u8; 16], ch.state(), 0, 256, 0).unwrap();
        assert_eq!(man.recipients.len(), 4);
        assert_eq!(EpochManifest::decode(&man.encode()).unwrap(), man);
        // The delivery plan for this epoch's CURRENT member list.
        let current: Vec<MemberId> = ch.state().members().iter().copied().collect();
        let tree = DeliveryTree::plan(&current, 2).unwrap();
        assert_eq!(tree.edges().len(), 4);
        assert_eq!(
            tree.delivered_by(current[2]).unwrap(),
            DeliverySource::Leader(current[0])
        );
    }
}

#[cfg(test)]
mod review_systems_tests {
    use super::*;
    use crate::{GroupState, SenderAuth};

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    fn material(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(11))
            .collect()
    }

    fn channel2() -> GroupChannel {
        let persons: Vec<MemberId> = (1..=2).map(m).collect();
        let mut ch = GroupChannel::new(
            GroupState::new(persons.iter().copied(), persons.iter().copied(), 8, 8),
            SenderAuth::MembershipClaimed,
        );
        let e = ch.init_epoch().unwrap();
        for p in &persons {
            ch.deliver(e, *p).unwrap();
        }
        ch.open_epoch(e).unwrap();
        ch.install_material(e, &material(2 * 64)).unwrap();
        ch
    }

    #[test]
    fn retire_epoch_erases_and_frees_the_material() {
        let mut ch = channel2();
        assert!(ch.retire_epoch(0), "installed material retires");
        assert!(!ch.retire_epoch(0), "second retirement is a no-op");
        // The send path refuses: the material is GONE, not access-gated.
        let err = ch.send(m(1), 0, b"x").unwrap_err();
        assert!(matches!(err, GroupError::EpochMaterialMissing(0)));
        // The slot is free again: reinstalling the same epoch is legal.
        assert!(ch.install_material(0, &material(2 * 64)).is_ok());
    }
}
