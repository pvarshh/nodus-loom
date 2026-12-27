//! The membership-MAC runtime (DD-13's default row) — per-sender tagpad
//! slices carved positionally from the delivered epoch material.
//!
//! # The construction
//!
//! Every member holds an identical copy of the epoch's delivered pad. The
//! deterministic layout divides it into `n` equal contiguous slices, one per
//! member in **sorted `MemberId` order** (the same order the delivery
//! manifest commits to — both endpoints apply the rule identically; there is
//! no derivation, only positional carving, DD-12). Member `s`'s slice:
//!
//! ```text
//! [ a: 16B | b: 16B | tagpad: slice_len − 32 B, consumed 16 B per message ]
//! ```
//!
//! The first 32 bytes ARE the affine hash key `(a, b)` ∈ GF(2^128)² — the
//! same positional rule `t3s-core`'s `SessionCarve::session_mac` applies to
//! pairwise sessions. A group message from `s` is tagged
//! `tag = fold_at_key(a, blocks(epoch, s, counter, payload)) ⊕ b ⊕ pad` —
//! the Lean `polyFamily` form at the secret key element `a` with the affine
//! mask `b` (every block keyed, substitution forgery ≤ n/q), with `pad` the
//! next 16 bytes of `s`'s slice at the sender's monotone counter.
//!
//! # Why identity is only *claimed* (deniability, DD-13)
//!
//! Every member carves the FULL epoch pad, so every member knows every other
//! member's `(a, b)` and tagpad: any member can produce a tag under any
//! claimed identity. The tag authenticates *membership* (possession of the
//! epoch material), never the sender. Recipients verify under the CLAIMED
//! sender's slice at the claimed counter — a valid tag proves "some current
//! member sent this", which is the deniable default the design *chooses*.
//! True attribution is the opt-in [`crate::AttributionPads`] mode (n× tag
//! cost); attribution-critical statements route through the committee hook
//! ([`CommitteeAttestor`]).
//!
//! # Pad discipline (I1 at the group level)
//!
//! Consumption is positional by `(epoch, sender, counter)`: each sender's
//! slice advances one tag (16 B) per message, strictly in order; exhaustion
//! refuses (`TagpadExhausted`) — the halt-and-resync condition, never a
//! reuse. The receiver's expected counter is punctual (accept only the exact
//! expected value; replay and gaps are rejected untouched); a failed verify
//! burns its slice and advances the pointer exactly as a success does (pad
//! parity across endpoints is an invariant — IMPL-NOTES deviation 5).
//!
//! Erasure honesty: this bookkeeping type derives pads positionally from the
//! delivered material and does not own a member's physical copy; in
//! deployment each member zeroizes behind its own pointer (`t3s-core::pad`'s
//! erase-after-consume discipline, hardware-enforced per 09 §2's premise).
//! The pointer discipline here is what NO-REUSE actually rests on.
#![allow(dead_code)]

use crate::field::{ct_eq, fold_at_key, message_blocks, Field2_128, TAG_LEN};
use crate::{erase_bytes, GroupError, MemberId};
use alloc::vec::Vec;

/// The affine hash key occupies the head of every member's slice:
/// `(a, b)` ∈ GF(2^128)², big-endian.
pub const KEY_LEN: usize = 32;
/// The smallest useful slice: one hash key plus one tag.
pub const SLICE_MIN: usize = KEY_LEN + TAG_LEN;

/// Per-sender tagpad slices for ONE delivery epoch.
///
/// Clone-friendly bookkeeping: every endpoint derives the same slices from
/// identical delivered bytes. Pad reads are pure derivations — the pointer
/// discipline (not buffer zeroing) carries NO-REUSE; see [`GroupTagpads::pad_at`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupTagpads {
    epoch: u64,
    /// Sorted ascending — the carve order the manifest commits to.
    members: Vec<MemberId>,
    slice_len: usize,
    material: Vec<u8>,
}

impl GroupTagpads {
    /// Carve the epoch's per-sender slices from the delivered material.
    ///
    /// Deterministic layout: `slice_len = material.len() / n`; requires
    /// `slice_len ≥ 48`, a multiple of 16, and a non-empty member list. The
    /// member list is sorted and deduplicated internally; the SAME sorted
    /// order is the manifest's recipient order.
    pub fn carve(epoch: u64, material: &[u8], members: &[MemberId]) -> Result<Self, GroupError> {
        let mut members = members.to_vec();
        members.sort();
        members.dedup();
        if members.is_empty() {
            return Err(GroupError::MaterialLayout("empty member list"));
        }
        let n = members.len();
        if material.len() < n * SLICE_MIN {
            return Err(GroupError::MaterialLayout(
                "material too small for per-sender slices",
            ));
        }
        if material.len() % n != 0 {
            return Err(GroupError::MaterialLayout(
                "material length not divisible by the member count",
            ));
        }
        let slice_len = material.len() / n;
        if slice_len % TAG_LEN != 0 {
            return Err(GroupError::MaterialLayout(
                "slice length must be a multiple of the tag size",
            ));
        }
        Ok(GroupTagpads {
            epoch,
            members,
            slice_len,
            material: material.to_vec(),
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The carve order (sorted members) — the manifest's recipient order.
    pub fn members(&self) -> &[MemberId] {
        &self.members
    }

    /// Erase this copy's material in place — the deployment copy's erasure
    /// duty (review-systems R-6). Callers must drop the object afterwards:
    /// the pointer discipline documents NO-REUSE, but erased bytes cannot
    /// serve pads, and the model's erasure-at-open needs a byte-level hook.
    pub fn erase_material(&mut self) {
        erase_bytes(&mut self.material);
    }

    fn slice_range(&self, sender: MemberId) -> Option<(usize, usize)> {
        let idx = self.members.binary_search(&sender).ok()?;
        let start = idx * self.slice_len;
        Some((start, start + self.slice_len))
    }

    /// The affine key `(a, b)` carved from the head of the sender's slice.
    pub fn key_of(&self, sender: MemberId) -> Result<(Field2_128, Field2_128), GroupError> {
        let (start, _) = self
            .slice_range(sender)
            .ok_or(GroupError::NotMember(sender))?;
        let a = Field2_128::from_be_bytes(
            self.material[start..start + 16]
                .try_into()
                .expect("slice_len ≥ 32"),
        );
        let b = Field2_128::from_be_bytes(
            self.material[start + 16..start + KEY_LEN]
                .try_into()
                .expect("slice_len ≥ 32"),
        );
        Ok((a, b))
    }

    /// The sender's one-time pad at `counter` (16 bytes), derived
    /// positionally from this copy's region.
    ///
    /// Deliberately a pure derivation, NOT a consuming read: in deployment
    /// every member holds an identical delivered copy and zeroizes behind
    /// its OWN pointer (hardware-enforced erasure, 09 §2's premise) — this
    /// bookkeeping object serves the protocol-level view, where several
    /// readers legitimately derive the same position. NO-REUSE is enforced
    /// by the pointer discipline (monotone send counters, punctual receive
    /// counters in [`crate::GroupChannel`]), which is what pad parity across
    /// endpoints actually rests on.
    pub fn pad_at(&self, sender: MemberId, counter: u64) -> Option<[u8; TAG_LEN]> {
        let (start, end) = self.slice_range(sender)?;
        // Fully checked: a counter near usize::MAX / TAG_LEN must be an
        // exhaustion (`None`), never an overflowing add — in release builds
        // the old `start + KEY_LEN + counter*16` could wrap back into the
        // slice and serve the KEY bytes as a "pad" (review-systems R-8).
        let off = start
            .checked_add(KEY_LEN)?
            .checked_add((counter as usize).checked_mul(TAG_LEN)?)?;
        if off.checked_add(TAG_LEN)? > end {
            return None;
        }
        let mut pad = [0u8; TAG_LEN];
        pad.copy_from_slice(&self.material[off..off + TAG_LEN]);
        Some(pad)
    }

    /// The tag under the sender's slice at `counter` for `payload`.
    ///
    /// `tag = fold_at_key(a, blocks(epoch, sender, counter, payload)) ⊕ b ⊕
    /// pad` — the Lean `polyFamily` Horner form AT the secret key element
    /// `a` (every block keyed; substitution forgery ≤ n/q via
    /// `polyFamily_substitution_ratio`), with the affine mask `b` and the
    /// one-time pad. n = 3 + payload blocks; the single-block case is the
    /// exact `affineFamily` (≤ 1/q).
    ///
    /// (The first draft multiplied the PUBLIC fold by `a` once —
    /// `a·fold ⊕ b ⊕ pad` — which is a probability-1 substitution forgery
    /// for any payload spanning ≥ 2 blocks: bit 0 of block n−2 plus bit 1 of
    /// block n−1 cancel the public fold exactly. The keyed fold is the
    /// core-audit fix mirrored here; the regression test below pins it.)
    pub fn tag(
        &mut self,
        sender: MemberId,
        counter: u64,
        payload: &[u8],
    ) -> Result<[u8; TAG_LEN], GroupError> {
        let (a, b) = self.key_of(sender)?;
        let pad = self
            .pad_at(sender, counter)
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

    /// Recompute the expected tag under the claimed sender's slice at
    /// `counter` and compare in constant time. Consumes the pad exactly as
    /// [`GroupTagpads::tag`] does — a failed verify burns its slice.
    pub fn verify(
        &mut self,
        sender: MemberId,
        counter: u64,
        payload: &[u8],
        claimed: &[u8; TAG_LEN],
    ) -> Result<bool, GroupError> {
        let expected = self.tag(sender, counter, payload)?;
        Ok(ct_eq(&expected, claimed))
    }
}

/// Attribution-critical statements are attested by the officers committee /
/// notary ring (DD-10's machinery — adopt, not build; the committee's MPC
/// runs over tapes this crate does not model).
///
/// The hook is the whole first-wave deliverable on this row: a group configured
/// with [`crate::SenderAuth::CommitteeAttested`] routes its attestations
/// through this trait, and the runtime refuses to send when none is wired
/// (`NoCommitteeInstalled`) rather than silently downgrading the label.
/// TODO(SIM): the committee-side quorum flow itself is a deployment-wave
/// integration (t3s-establish's notary surface), simulated by callers.
pub trait CommitteeAttestor {
    /// Form the committee's attestation over the canonical message bytes, or
    /// `None` when the committee declines (quorum absent, policy refusal).
    fn attest(&self, canonical: &[u8]) -> Option<Vec<u8>>;
    /// Verify an attestation against the canonical message bytes.
    fn verify(&self, canonical: &[u8], attestation: &[u8]) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SenderAuth;

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    fn material(n: usize, slice_len: usize) -> Vec<u8> {
        // Deterministic test material — never a production entropy claim.
        (0..n * slice_len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect()
    }

    #[test]
    fn carve_is_deterministic_and_sorted() {
        let a = GroupTagpads::carve(0, &material(3, 64), &[m(3), m(1), m(2)]).unwrap();
        let b = GroupTagpads::carve(0, &material(3, 64), &[m(1), m(2), m(3)]).unwrap();
        assert_eq!(a, b, "carve must not depend on the input member order");
        assert_eq!(a.members(), &[m(1), m(2), m(3)]);
    }

    #[test]
    fn carve_rejects_bad_layouts() {
        assert!(matches!(
            GroupTagpads::carve(0, &material(3, 64), &[]),
            Err(GroupError::MaterialLayout("empty member list"))
        ));
        // 2 members × 48 minimum = 96 bytes needed; 80 is too small.
        assert!(matches!(
            GroupTagpads::carve(0, &material(2, 40), &[m(1), m(2)]),
            Err(GroupError::MaterialLayout(
                "material too small for per-sender slices"
            ))
        ));
        // 3 members: 145 ≥ 144 (minimum) but not divisible by 3.
        assert!(matches!(
            GroupTagpads::carve(0, &alloc::vec![0u8; 145], &[m(1), m(2), m(3)]),
            Err(GroupError::MaterialLayout(
                "material length not divisible by the member count"
            ))
        ));
    }

    #[test]
    fn tag_roundtrip_and_parity_across_copies() {
        let mut sender_copy = GroupTagpads::carve(5, &material(2, 64), &[m(1), m(2)]).unwrap();
        let mut recv_copy = sender_copy.clone();
        let tag = sender_copy.tag(m(1), 0, b"hello group").unwrap();
        assert!(recv_copy.verify(m(1), 0, b"hello group", &tag).unwrap());
        // The claimed sender's slot is position-bound: the same payload at
        // the next counter verifies under a DIFFERENT pad (fresh one-time
        // material — no reuse).
        let tag2 = sender_copy.tag(m(1), 1, b"hello group").unwrap();
        assert_ne!(tag, tag2, "fresh pad per counter");
        assert!(recv_copy.verify(m(1), 1, b"hello group", &tag2).unwrap());
        // A tampered payload fails under the same pad.
        assert!(!recv_copy.verify(m(1), 1, b"hellp group", &tag2).unwrap());
    }

    #[test]
    fn exhaustion_refuses_never_wraps() {
        // slice_len 64 → 2 tags per sender after the 32-byte key.
        let mut pads = GroupTagpads::carve(0, &material(1, 64), &[m(1)]).unwrap();
        assert!(pads.tag(m(1), 0, b"x").is_ok());
        assert!(pads.tag(m(1), 1, b"x").is_ok());
        assert!(matches!(
            pads.tag(m(1), 2, b"x"),
            Err(GroupError::TagpadExhausted { member, epoch: 0 }) if member == m(1)
        ));
    }

    #[test]
    fn any_member_can_produce_any_claimed_identity_membership_mac() {
        // DD-13's deniability, as a property: m2 can produce a tag that
        // verifies under m1's claimed identity, because every member carves
        // the full pad. This is the design's CHOICE (membership-MAC), not a
        // bug — attribution needs the opt-in mode.
        let mut m2 = GroupTagpads::carve(0, &material(3, 64), &[m(1), m(2), m(3)]).unwrap();
        let mut recv = m2.clone();
        let forged_as_m1 = m2.tag(m(1), 0, b"claimed identity").unwrap();
        assert!(recv
            .verify(m(1), 0, b"claimed identity", &forged_as_m1)
            .unwrap());
        let _ = SenderAuth::MembershipClaimed.tags_per_message(3, 5);
    }

    /// Review-crypto regression (the core-audit defect class this crate inherited):
    /// the first draft folded at the FIXED PUBLIC generator `x = 2` and
    /// applied the affine mask once. Flipping bit 0 of block n−2 and bit 1
    /// of block n−1 changed the public fold by `1·x ⊕ 2·1 = 0`, so the
    /// observed tag verified for the substituted payload with probability 1
    /// for any payload spanning ≥ 2 blocks. The keyed fold must reject it
    /// deterministically.
    #[test]
    fn two_block_bit_flip_substitution_is_rejected() {
        let mut pads = GroupTagpads::carve(0, &material(1, 128), &[m(1)]).unwrap();
        let mut payload = alloc::vec![0u8; 32];
        payload[0] = 0xAA;
        payload[16] = 0xBB;
        let tag = pads.tag(m(1), 0, &payload).unwrap();
        assert!(
            pads.verify(m(1), 0, &payload, &tag).unwrap(),
            "untampered verifies"
        );
        let mut forged = payload.clone();
        forged[15] ^= 0x01; // bit 0 of block n−2 (second-to-last payload chunk)
        forged[31] ^= 0x02; // bit 1 of block n−1 (last payload chunk)
        assert_ne!(forged, payload);
        assert!(
            !pads.verify(m(1), 0, &forged, &tag).unwrap(),
            "public-fold substitution pair must be rejected (was a probability-1 forgery)"
        );
    }

    #[test]
    fn wrong_counter_is_position_bound() {
        let mut pads = GroupTagpads::carve(0, &material(2, 64), &[m(1), m(2)]).unwrap();
        let mut recv = pads.clone();
        let tag = pads.tag(m(2), 0, b"payload").unwrap();
        // Verifying at the WRONG counter recomputes under a different pad —
        // mismatch (the pointer discipline at the channel level makes this
        // unreachable in honest flows; this pins the layout's position
        // binding).
        assert!(!recv.verify(m(2), 1, b"payload", &tag).unwrap());
        // The honest counter still verifies — derivations do not destroy
        // each other; erasure is the deployment copy's concern.
        assert!(recv.verify(m(2), 0, b"payload", &tag).unwrap());
    }

    #[test]
    fn senders_have_independent_tag_streams() {
        // Two senders at the same counter burn DIFFERENT slices — the group
        // analog of the direction-split OTP rule (IMPL-NOTES deviation 3).
        let mut pads = GroupTagpads::carve(0, &material(2, 64), &[m(1), m(2)]).unwrap();
        let t1 = pads.tag(m(1), 0, b"same").unwrap();
        let t2 = pads.tag(m(2), 0, b"same").unwrap();
        assert_ne!(t1, t2);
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
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect()
    }

    #[test]
    fn huge_counters_are_exhaustion_not_a_release_wrap() {
        // review-systems R-8: the old unchecked `start + KEY_LEN + counter*16`
        // wrapped in release builds for counters near usize::MAX / TAG_LEN,
        // mapping back INTO the slice (serving the key bytes as a "pad" and
        // bypassing exhaustion). Checked arithmetic must refuse — in BOTH
        // profiles, which this test pins (it panics on the old debug build
        // and mis-verifies on the old release build).
        let mut pads = GroupTagpads::carve(0, &material(2 * 64), &[m(1), m(2)]).unwrap();
        let huge = (usize::MAX / TAG_LEN) as u64;
        assert!(
            pads.pad_at(m(1), huge).is_none(),
            "huge counter is exhaustion"
        );
        assert!(pads.pad_at(m(1), u64::MAX).is_none());
        // tag() surfaces the same refusal as the documented exhaustion error.
        assert!(matches!(
            pads.tag(m(1), huge, b"x"),
            Err(GroupError::TagpadExhausted { member, epoch: 0 }) if member == m(1)
        ));
    }
}
