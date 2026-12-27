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
//! tag_c = fold_at_key(a_{s,r}, blocks(epoch, s, counter, payload))
//!         ⊕ b_{s,r} ⊕ P_{s,r}[c]
//! ```
//!
//! The fold point is the SECRET per-pair key element carved from the block
//! head — the Lean `polyFamily` form (every block keyed; substitution
//! forgery ≤ n/q), the same positional rule `GroupTagpads` and
//! `SessionCarve::session_mac` apply to their slice heads. A one-time pad
//! authenticates only when the hash that precedes it is KEYED.
//!
//! (An earlier draft used a PUBLIC unkeyed fold, `fold(epoch, s, counter,
//! payload) ⊕ pad`. That leaked the one-time pad itself: an on-path attacker
//! who suppresses one delivered message recovers `P = tag ⊕ fold(m)` and
//! substitutes any payload at the same counter with probability 1 — and the
//! public fold's bit-flip collision pair (bit 0 of block n−2, bit 1 of
//! block n−1) forges outright without any interception. The claimed
//! "no third member could have produced it" did not hold. Review-crypto
//! finding; the regression tests below pin both attacks to `verify ==
//! false`.) The block head costs 32 bytes per (s, r) pair; at the doc's
//! 48-byte blocks that leaves exactly one tag per block, so the price story
//! ("n tags per message") is unchanged.
//!
//! Layout honesty at scale: at `n = 10³` and 48-byte blocks the grid is
//! 48 MB per epoch — the `crates/t3s-groups/benches/fanout.rs` bench reports
//! the sizing so the "prohibitive for large ones" line stays measured rather
//! than rhetorical.
#![allow(dead_code)]

use crate::field::{ct_eq, fold_at_key, message_blocks, Field2_128, TAG_LEN};
use crate::{erase_bytes, GroupError, MemberId};
use alloc::vec::Vec;

/// The per-pair hash key head at the start of every attribution block
/// (32 bytes: `a ‖ b` big-endian); the one-time tag pads begin after it.
pub const ATTR_KEY_HEAD: usize = 32;

/// The smallest useful attribution block: the 32-byte per-pair hash key head
/// plus one tag.
pub const ATTR_BLOCK_MIN: usize = ATTR_KEY_HEAD + TAG_LEN;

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
        let grid = n
            .checked_mul(n)
            .ok_or(GroupError::MaterialLayout("member grid overflows"))?;
        if material.len() < grid * ATTR_BLOCK_MIN {
            return Err(GroupError::MaterialLayout(
                "material too small for the attribution grid",
            ));
        }
        if material.len() % grid != 0 {
            return Err(GroupError::MaterialLayout(
                "material length not divisible by the grid size",
            ));
        }
        let block_len = material.len() / grid;
        if block_len % TAG_LEN != 0 {
            return Err(GroupError::MaterialLayout(
                "block length must be a multiple of the tag size",
            ));
        }
        Ok(AttributionPads {
            epoch,
            members,
            block_len,
            material: material.to_vec(),
        })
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

    /// The per-pair affine key `(a, b)` carved from the head of block
    /// `(s, r)` — the same positional rule as `GroupTagpads::key_of`.
    fn key_of(
        &self,
        sender: MemberId,
        recipient: MemberId,
    ) -> Result<(Field2_128, Field2_128), GroupError> {
        let (start, _) = self
            .block_range(sender, recipient)
            .ok_or(GroupError::NotMember(sender))?;
        let a = Field2_128::from_be_bytes(
            self.material[start..start + 16]
                .try_into()
                .expect("block_len ≥ 48"),
        );
        let b = Field2_128::from_be_bytes(
            self.material[start + 16..start + 32]
                .try_into()
                .expect("block_len ≥ 48"),
        );
        Ok((a, b))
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
        let (block_start, end) = self.block_range(sender, recipient)?;
        // The pads begin AFTER the block's per-pair key head (the crypto review's
        // 48-byte layout); the systems review's checked arithmetic below is written
        // against that base (merge resolution — the auto-merge had kept the
        // pre-keying base and the pads overlapped the key bytes).
        let base = block_start + ATTR_KEY_HEAD;
        // Fully checked (review-systems R-8, as `GroupTagpads::pad_at`): a
        // counter near usize::MAX / TAG_LEN is an exhaustion, never an
        // overflowing add that wraps back into the grid.
        let off = base.checked_add((counter as usize).checked_mul(TAG_LEN)?)?;
        if off.checked_add(TAG_LEN)? > end {
            return None;
        }
        let mut pad = [0u8; TAG_LEN];
        pad.copy_from_slice(&self.material[off..off + TAG_LEN]);
        Some(pad)
    }

    /// The attribution tag sender→recipient at counter: the keyed fold over
    /// the message blocks with the per-pair key, masked by `b` and the
    /// one-time pad (`polyFamily` at `a_{s,r}`; substitution forgery ≤ n/q).
    pub fn tag(
        &mut self,
        sender: MemberId,
        recipient: MemberId,
        counter: u64,
        payload: &[u8],
    ) -> Result<[u8; TAG_LEN], GroupError> {
        let (a, b) = self.key_of(sender, recipient)?;
        let pad = self
            .pad_at(sender, recipient, counter)
            .ok_or(GroupError::TagpadExhausted {
                member: sender,
                epoch: self.epoch,
            })?;
        let blocks = message_blocks(self.epoch, sender, counter, payload);
        let masked = fold_at_key(a, &blocks)
            .xor(b)
            .xor(Field2_128::from_be_bytes(&pad));
        Ok(masked.to_be_bytes())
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
        (0..len)
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(5))
            .collect()
    }

    #[test]
    fn attribution_tag_verifies_only_for_the_paired_recipient() {
        let members = [m(1), m(2), m(3)];
        let mut pads = AttributionPads::carve(7, &material(3 * 3 * 64), &members).unwrap();
        let mut bob = pads.clone();
        let mut eve = pads.clone();
        // m1 sends to m2: only m2's tag verifies; m3's slot (a third party
        // holding the same epoch material) CANNOT verify it — the tag under
        // (m1→m2)'s pad does not match the (m1→m3) recomputation.
        let tag_to_m2 = pads.tag(m(1), m(2), 0, b"attributed").unwrap();
        assert!(bob
            .verify(m(1), m(2), 0, b"attributed", &tag_to_m2)
            .unwrap());
        assert!(!eve
            .verify(m(1), m(3), 0, b"attributed", &tag_to_m2)
            .unwrap());
    }

    #[test]
    fn grid_sizing_matches_the_price_table() {
        // n tags per message; n² pad blocks per epoch.
        assert_eq!(SenderAuthLite::tags(100), 100);
        assert_eq!(
            AttributionPads::required_material(100, 48),
            Some(100 * 100 * 48)
        );
        assert_eq!(
            AttributionPads::required_material(1000, 48),
            Some(48_000_000)
        );
        assert_eq!(
            AttributionPads::required_material(u64::MAX as usize, 48),
            None
        );
    }

    /// Review-crypto regression (the core-audit defect class this crate inherited):
    /// under the public unkeyed fold, bit 0 of block n−2 plus bit 1 of
    /// block n−1 cancelled the fold exactly, so the observed tag verified
    /// for the substituted payload with probability 1 — no interception
    /// needed. The keyed fold must reject it deterministically.
    #[test]
    fn two_block_bit_flip_substitution_is_rejected() {
        let members = [m(1), m(2)];
        let mut pads = AttributionPads::carve(0, &material(2 * 2 * 64), &members).unwrap();
        let mut payload = alloc::vec![0u8; 32];
        payload[0] = 0xAA;
        payload[16] = 0xBB;
        let tag = pads.tag(m(1), m(2), 0, &payload).unwrap();
        assert!(
            pads.verify(m(1), m(2), 0, &payload, &tag).unwrap(),
            "untampered verifies"
        );
        let mut forged = payload.clone();
        forged[15] ^= 0x01; // bit 0 of block n−2 (second-to-last payload chunk)
        forged[31] ^= 0x02; // bit 1 of block n−1 (last payload chunk)
        assert_ne!(forged, payload);
        assert!(
            !pads.verify(m(1), m(2), 0, &forged, &tag).unwrap(),
            "public-fold substitution pair must be rejected (was a probability-1 forgery)"
        );
    }

    /// Review-crypto regression: under the public unkeyed fold,
    /// `tag(m) ⊕ tag(m') = fold(m) ⊕ fold(m')` for EVERY key and pad — an
    /// on-path attacker who suppresses one delivered message recovers the
    /// pad and substitutes any payload at the same counter with probability
    /// 1. The keyed fold makes the tag difference a polynomial in the
    /// secret per-pair key: two different materials (different keys) must
    /// produce different tag differences.
    #[test]
    fn tag_differences_are_key_dependent_not_public() {
        let members = [m(1), m(2)];
        let mut pads_a = AttributionPads::carve(0, &material(2 * 2 * 64), &members).unwrap();
        let alt: Vec<u8> = (0..2 * 2 * 64)
            .map(|i| (i as u8).wrapping_mul(41).wrapping_add(97))
            .collect();
        let mut pads_b = AttributionPads::carve(0, &alt, &members).unwrap();
        let payload_a = [0x11u8; 32];
        let payload_b = [0x22u8; 32];
        let ta1 = pads_a.tag(m(1), m(2), 0, &payload_a).unwrap();
        let ta2 = pads_a.tag(m(1), m(2), 1, &payload_b).unwrap();
        let tb1 = pads_b.tag(m(1), m(2), 0, &payload_a).unwrap();
        let tb2 = pads_b.tag(m(1), m(2), 1, &payload_b).unwrap();
        let diff_a: [u8; TAG_LEN] = core::array::from_fn(|i| ta1[i] ^ ta2[i]);
        let diff_b: [u8; TAG_LEN] = core::array::from_fn(|i| tb1[i] ^ tb2[i]);
        assert_ne!(
            diff_a, diff_b,
            "tag differences must depend on the secret per-pair key"
        );
    }

    #[test]
    fn exhaustion_refuses_never_wraps() {
        let members = [m(1), m(2)];
        let mut pads = AttributionPads::carve(0, &material(2 * 2 * 64), &members).unwrap();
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
        (0..len)
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(5))
            .collect()
    }

    #[test]
    fn huge_counters_are_exhaustion_not_a_release_wrap() {
        // review-systems R-8, grid form (see GroupTagpads' twin test).
        let pads =
            AttributionPads::carve(0, &material(2 * 2 * ATTR_BLOCK_MIN), &[m(1), m(2)]).unwrap();
        let huge = (usize::MAX / TAG_LEN) as u64;
        assert!(
            pads.pad_at(m(1), m(2), huge).is_none(),
            "huge counter is exhaustion"
        );
        assert!(pads.pad_at(m(1), m(2), u64::MAX).is_none());
    }
}
