//! Delivery trees (OQ-26) — the fan-out bookkeeping any multicast topology
//! for group epochs must satisfy.
//!
//! Doc 16 §3.2: for large groups the federation delivers epoch material via
//! a multicast tree — the root masks material per subtree, and subtree
//! leaders relay by **mask re-combination in place** (each hop computes
//! child-mask = parent-mask ⊕ own-mask and swaps masks without ever
//! observing unmasked material — no relay node ever holds the epoch key;
//! the erratum-corrected mechanism, I-D §5.2 IM1). The topology OPTIMIZATION
//! (fanout, depth, leader placement) is the
//! open question OQ-26; this type pins the part that is not open:
//!
//! * **Determinism:** members in sorted `MemberId` order occupy the BFS
//!   slots of a `fanout`-ary tree rooted at the delivery authority — every
//!   endpoint derives the same plan from the same member list (the manifest's
//!   order).
//! * **Coverage:** every current member is delivered to exactly once (each
//!   non-root node has exactly one parent; the edge set is the plan).
//! * **FS exclusion is structural:** the plan is built from the CURRENT
//!   member list, so a removed member is in no subtree — the mail stops
//!   because there is no route, not because a route was filtered.
//! * **Mask accounting is possession-indexed:** edge `c` (child slot,
//!   1-based, BFS) uses the relay-mask slice at byte range
//!   `[16(c−1), 16c)` of the epoch's relay-mask region — a leader holds its
//!   incoming mask plus its children's outgoing masks (prep-delivered with
//!   its epoch material) and re-masks without any key surgery.
//!
//! The interactive-group scale target (16 §5): O(n × |K|) total tape volume
//! per epoch is inherent (every member receives the material); the tree
//! amortizes the AUTHORITY's direct load to `fanout` sends and bounds latency
//! by depth ⌊log_fanout n⌋ — the numbers the fan-out bench reports.
#![allow(dead_code)]

use crate::{GroupError, MemberId};
use alloc::vec::Vec;

/// Who hands a node its delivery: the authority (root's children) or the
/// member acting as subtree leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliverySource {
    Authority,
    Leader(MemberId),
}

/// A fanout-ary delivery plan over one epoch's member list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryTree {
    fanout: usize,
    /// Slot j (1-based) = `members[j − 1]`; slot 0 is the authority.
    members: Vec<MemberId>,
}

impl DeliveryTree {
    /// Build the plan for the CURRENT member list (sorted internally). The
    /// authority is the root; members fill the BFS slots in order.
    pub fn plan(members: &[MemberId], fanout: usize) -> Result<Self, GroupError> {
        if fanout < 2 {
            return Err(GroupError::MaterialLayout(
                "delivery fanout must be at least 2",
            ));
        }
        let mut members = members.to_vec();
        members.sort();
        members.dedup();
        Ok(DeliveryTree { fanout, members })
    }

    pub fn fanout(&self) -> usize {
        self.fanout
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    fn slot_of(&self, member: MemberId) -> Result<usize, GroupError> {
        self.members
            .binary_search(&member)
            .map(|i| i + 1)
            .map_err(|_| GroupError::NotMember(member))
    }

    /// The member's parent: the authority for the first `fanout` slots, else
    /// the member at slot `(slot − 1) / fanout` acting as subtree leader.
    pub fn delivered_by(&self, member: MemberId) -> Result<DeliverySource, GroupError> {
        let slot = self.slot_of(member)?;
        if slot <= self.fanout {
            Ok(DeliverySource::Authority)
        } else {
            let parent_slot = (slot - 1) / self.fanout;
            Ok(DeliverySource::Leader(self.members[parent_slot - 1]))
        }
    }

    /// The member's tree depth (1 for the authority's direct children).
    pub fn depth_of(&self, member: MemberId) -> Result<u64, GroupError> {
        let mut slot = self.slot_of(member)? as u64;
        let mut depth = 0u64;
        while slot > 0 {
            depth += 1;
            slot = (slot - 1) / self.fanout as u64;
        }
        Ok(depth)
    }

    /// The edge's relay-mask slice index (0-based, into the epoch's
    /// relay-mask region — 16 bytes per edge, BFS edge order).
    pub fn mask_index(&self, member: MemberId) -> Result<u64, GroupError> {
        Ok(self.slot_of(member)? as u64 - 1)
    }

    /// The full edge set: `(source, recipient)` for every member — the
    /// coverage enumeration (exactly `n` edges, each member once).
    pub fn edges(&self) -> Vec<(DeliverySource, MemberId)> {
        self.members
            .iter()
            .filter_map(|&m| self.delivered_by(m).ok().map(|src| (src, m)))
            .collect()
    }

    /// Members acting as subtree leaders (they receive, then relay to their
    /// children).
    pub fn leaders(&self) -> Vec<MemberId> {
        let n = self.members.len();
        self.members
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                let slot = i + 1;
                let first_child = slot * self.fanout + 1;
                first_child <= n
            })
            .map(|(_, &m)| m)
            .collect()
    }
    /// The authority's direct sends (the amortization: `fanout`, not `n`).
    pub fn authority_direct(&self) -> usize {
        self.fanout.min(self.members.len())
    }

    /// The deepest member (⌈log_fanout(n+1)⌉ for this embedding).
    pub fn max_depth(&self) -> u64 {
        self.members
            .iter()
            .filter_map(|&m| self.depth_of(m).ok())
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(i: u64) -> MemberId {
        MemberId([i as u8, (i >> 8) as u8, 0, 1])
    }

    fn members(n: u64) -> Vec<MemberId> {
        (1..=n).map(m).collect()
    }

    #[test]
    fn plan_covers_every_member_exactly_once() {
        for n in [1u64, 2, 5, 16, 100, 1000] {
            for f in [2usize, 3, 16, 64] {
                let tree = DeliveryTree::plan(&members(n), f).unwrap();
                let edges = tree.edges();
                assert_eq!(edges.len() as u64, n, "n={n} f={f}");
                let mut seen: Vec<MemberId> = edges.iter().map(|(_, m)| *m).collect();
                seen.sort();
                seen.dedup();
                assert_eq!(seen.len() as u64, n, "coverage n={n} f={f}");
                // No self-delivery, no cycles (parent slot < child slot).
                for (src, to) in &edges {
                    match src {
                        DeliverySource::Authority => {}
                        DeliverySource::Leader(l) => assert_ne!(l, to, "self-loop n={n} f={f}"),
                    }
                }
            }
        }
    }

    #[test]
    fn authority_load_is_amortized_to_the_fanout() {
        let tree = DeliveryTree::plan(&members(1000), 16).unwrap();
        assert_eq!(tree.authority_direct(), 16);
        assert_eq!(tree.max_depth(), 3, "⌈log_16 1001⌉ = 3");
        // Leader slots j satisfy 16·j + 1 ≤ 1000 ⟹ j ≤ 62.
        assert_eq!(tree.leaders().len(), (1000 - 1) / 16);
        // Every leader's subtree slots stay in range; edges form a forest
        // rooted at the authority (no member delivers to itself).
        for (src, to) in tree.edges() {
            if let DeliverySource::Leader(l) = src {
                assert_ne!(l, to);
                assert!(tree.mask_index(to).is_ok());
            }
        }
        // Small group: the authority may as well deliver directly.
        let tiny = DeliveryTree::plan(&members(5), 16).unwrap();
        assert_eq!(tiny.authority_direct(), 5);
        assert_eq!(tiny.max_depth(), 1);
        assert!(tiny.leaders().is_empty());
    }

    #[test]
    fn removed_members_have_no_route_built_from_the_current_list() {
        // The plan is built from state.members() — the FS exclusion is that
        // the removed member is simply not in the input list.
        let mut g = crate::GroupState::new(members(3), members(3), 4, 4);
        g.remove_member(m(2)).unwrap();
        let current: Vec<MemberId> = g.members().iter().copied().collect();
        let tree = DeliveryTree::plan(&current, 2).unwrap();
        assert_eq!(tree.len(), 2);
        assert!(
            tree.slot_of(m(2)).is_err(),
            "removed member has no slot — no route exists"
        );
    }

    #[test]
    fn mask_indices_are_dense_and_distinct() {
        let tree = DeliveryTree::plan(&members(100), 8).unwrap();
        let mut idx: Vec<u64> = tree
            .members
            .iter()
            .filter_map(|&m| tree.mask_index(m).ok())
            .collect();
        idx.sort_unstable();
        assert_eq!(
            idx,
            (0..100).collect::<Vec<u64>>(),
            "one mask slice per edge, densely indexed"
        );
    }

    #[test]
    fn fanout_bounds_are_enforced() {
        assert!(matches!(
            DeliveryTree::plan(&members(3), 1),
            Err(GroupError::MaterialLayout(
                "delivery fanout must be at least 2"
            ))
        ));
    }
}
