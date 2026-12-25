//! Per-sender attribution pads (DD-13's opt-in row) — the n× price made
//! material.
//!
//! A sender appends a tag under a pad shared with *each* recipient
//! (equivalently: recipients hold per-sender verification pads distributed at
//! join — 16 §4's table). Only the sender and that one recipient hold the
//! pad, so a verified tag IS an attribution: no third member could have
//! produced it. Cost: `n` tags per message — the price table's "fine for
//! small groups, prohibitive for large ones" made concrete here as the n²
//! pad layout the epoch material must carry.
//!
//! # Construction
//!
//! The epoch material divides into an `n × n` grid of blocks, sender-major
//! and recipient-minor, both in sorted `MemberId` order (the deterministic
//! carve order the manifest commits to). Block `(s, r)` holds one-time tag
//! pads consumed positionally by sender `s`'s counter:
//!
//! ```text
//! tag_c = fold(epoch, s, counter, payload) ⊕ P_{s,r}[c]
//! ```
//!
//! The fold is PUBLIC (no key bytes — the compression is fixed field
//! arithmetic); secrecy and authenticity ride entirely on the one-time pad
//! `P_{s,r}`, which is exactly the Shannon-pair shape the whole data path
//! uses. Forgery against a fresh message requires guessing the unconsumed
//! pad: ≤ 2^-128.
//!
//! Layout honesty at scale: at `n = 10³` and 48-byte blocks the grid is
//! 48 MB per epoch — the `crates/t3s-groups/benches/fanout.rs` bench reports
//! the sizing so the "prohibitive for large ones" line stays measured rather
//! than rhetorical.
#![allow(dead_code)]

use crate::field::{ct_eq, fold_message, Field2_128, TAG_LEN};
use crate::{erase_bytes, GroupError, MemberId};
use alloc::vec::Vec;

/// The smallest useful attribution block: one tag.
pub const ATTR_BLOCK_MIN: usize = TAG_LEN;

/// The `n × n` per-sender/per-recipient pad grid for ONE delivery epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributionPads {
    epoch: u64,
    /// Sorted ascending — the carve order (sender-major, recipient-minor).
    members: Vec<MemberId>,
    block_len: usize,
    material: Vec<u8>,
}

impl AttributionPads {
    /// Carve the grid from the delivered material. Deterministic:
    /// `block_len = material.len() / n²`, requires a multiple of 16 and at
    /// least one tag's worth.
    pub fn carve(epoch: u64, material: &[u8], members: &[MemberId]) -> Result<Self, GroupError> {
        let mut members = members.to_vec();
        members.sort();
        members.dedup();
        if members.is_empty() {
            return Err(GroupError::MaterialLayout("empty member list"));
        }
        let n = members.len();
        let grid = n.checked_mul(n).ok_or(GroupError::MaterialLayout("member grid overflows"))?;
        if material.len() < grid * ATTR_BLOCK_MIN {
            return Err(GroupError::MaterialLayout("material too small for the attribution grid"));
        }
        if material.len() % grid != 0 {
            return Err(GroupError::MaterialLayout("material length not divisible by the grid size"));
        }
        let block_len = material.len() / grid;
        if block_len % TAG_LEN != 0 {
            return Err(GroupError::MaterialLayout("block length must be a multiple of the tag size"));
        }
        Ok(AttributionPads { epoch, members, block_len, material: material.to_vec() })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn members(&self) -> &[MemberId] {
        &self.members
    }

    /// Erase this copy's grid in place (see `GroupTagpads::erase_material`).
    pub fn erase_material(&mut self) {
        erase_bytes(&mut self.material);
    }

    /// Bytes of material the grid consumes at this member count (the n²
    /// price, for budget checks before a group opts in).
    pub fn required_material(n_members: usize, block_len: usize) -> Option<u64> {
        (n_members as u64)
            .checked_mul(n_members as u64)?
            .checked_mul(block_len as u64)
    }

    fn block_range(&self, sender: MemberId, recipient: MemberId) -> Option<(usize, usize)> {
        let s = self.members.binary_search(&sender).ok()?;
        let r = self.members.binary_search(&recipient).ok()?;
        let start = (s * self.members.len() + r) * self.block_len;
        Some((start, start + self.block_len))
    }

    /// Sender `s`'s one-time pad toward recipient `r` at counter `c`
    /// (16 bytes), derived positionally (pure derivation — see
    /// `GroupTagpads::pad_at` for the erasure-per-copy note).
    pub fn pad_at(
        &self,
        sender: MemberId,
        recipient: MemberId,
        counter: u64,
    ) -> Option<[u8; TAG_LEN]> {
        let (start, end) = self.block_range(sender, recipient)?;
        // Fully checked (review-systems R-8, as `GroupTagpads::pad_at`): a
        // counter near usize::MAX / TAG_LEN is an exhaustion, never an
        // overflowing add that wraps back into the grid.
        let off = start.checked_add((counter as usize).checked_mul(TAG_LEN)?)?;
        if off.checked_add(TAG_LEN)? > end {
            return None;
        }
        let mut pad = [0u8; TAG_LEN];
        pad.copy_from_slice(&self.material[off..off + TAG_LEN]);
        Some(pad)
    }

    /// The attribution tag sender→recipient at counter (public fold ⊕ pad).
    pub fn tag(
        &mut self,
        sender: MemberId,
        recipient: MemberId,
        counter: u64,
        payload: &[u8],
    ) -> Result<[u8; TAG_LEN], GroupError> {
        let pad = self
            .pad_at(sender, recipient, counter)
            .ok_or(GroupError::TagpadExhausted { member: sender, epoch: self.epoch })?;
        let folded = fold_message(self.epoch, sender, counter, payload);
        Ok(folded.xor(Field2_128::from_be_bytes(&pad)).to_be_bytes())
    }

    /// Verify as recipient `r`: recompute and compare in constant time
    /// (`ct_eq`, matching `GroupTagpads::verify` — the doc previously
    /// claimed a constant-time compare while the code used plain `==`,
    /// review-systems R-9). Pad consumption is the channel's punctual
    /// pointer (`GroupChannel::receive`), not a state change here.
    pub fn verify(
        &mut self,
        sender: MemberId,
        recipient: MemberId,
        counter: u64,
        payload: &[u8],
        claimed: &[u8; TAG_LEN],
    ) -> Result<bool, GroupError> {
        let expected = self.tag(sender, recipient, counter, payload)?;
        Ok(ct_eq(&expected, claimed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    fn material(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)).collect()
    }

    #[test]
    fn attribution_tag_verifies_only_for_the_paired_recipient() {
        let members = [m(1), m(2), m(3)];
        let mut pads = AttributionPads::carve(7, &material(3 * 3 * 32), &members).unwrap();
        let mut bob = pads.clone();
        let mut eve = pads.clone();
        // m1 sends to m2: only m2's tag verifies; m3's slot (a third party
        // holding the same epoch material) CANNOT verify it — the tag under
        // (m1→m2)'s pad does not match the (m1→m3) recomputation.
        let tag_to_m2 = pads.tag(m(1), m(2), 0, b"attributed").unwrap();
        assert!(bob.verify(m(1), m(2), 0, b"attributed", &tag_to_m2).unwrap());
        assert!(!eve.verify(m(1), m(3), 0, b"attributed", &tag_to_m2).unwrap());
    }

    #[test]
    fn grid_sizing_matches_the_price_table() {
        // n tags per message; n² pad blocks per epoch.
        assert_eq!(SenderAuthLite::tags(100), 100);
        assert_eq!(AttributionPads::required_material(100, 48), Some(100 * 100 * 48));
        assert_eq!(AttributionPads::required_material(1000, 48), Some(48_000_000));
        assert_eq!(AttributionPads::required_material(u64::MAX as usize, 48), None);
    }

    #[test]
    fn exhaustion_refuses_never_wraps() {
        let members = [m(1), m(2)];
        let mut pads = AttributionPads::carve(0, &material(2 * 2 * 32), &members).unwrap();
        assert!(pads.tag(m(1), m(2), 0, b"x").is_ok());
        assert!(pads.tag(m(1), m(2), 1, b"x").is_ok());
        assert!(matches!(
            pads.tag(m(1), m(2), 2, b"x"),
            Err(GroupError::TagpadExhausted { member, epoch: 0 }) if member == m(1)
        ));
    }

    /// Local mirror of the DD-13 price row (avoids importing SenderAuth into
    /// this module's namespace twice).
    struct SenderAuthLite;
    impl SenderAuthLite {
        fn tags(n: usize) -> usize {
            n
        }
    }
}

#[cfg(test)]
mod review_systems_tests {
    use super::*;

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    fn material(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)).collect()
    }

    #[test]
    fn huge_counters_are_exhaustion_not_a_release_wrap() {
        // review-systems R-8, grid form (see GroupTagpads' twin test).
        let pads = AttributionPads::carve(0, &material(2 * 2 * 32), &[m(1), m(2)]).unwrap();
        let huge = (usize::MAX / TAG_LEN) as u64;
        assert!(pads.pad_at(m(1), m(2), huge).is_none(), "huge counter is exhaustion");
        assert!(pads.pad_at(m(1), m(2), u64::MAX).is_none());
    }
}
