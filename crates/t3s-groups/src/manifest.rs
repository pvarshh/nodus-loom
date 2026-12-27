//! The GROUP-EPOCH delivery manifest (16 §3.2) — the payload that rides the
//! wire-v0 `GroupEpoch` frame (`t3s-transport::FrameType::GroupEpoch`).
//!
//! The manifest is the delivery authority's signed-in-fact MAC'd statement of
//! WHO receives an epoch and WHAT shape the material has:
//!
//! ```text
//! ┌──────────────┬─────────┬────────────┬──────────────┬───────┬─────────┬──────────────────────┐
//! │ group_id 16B │ epoch   │ membership │ material_len │ flags │ count   │ recipients (sorted)  │
//! │              │ u64 LE  │ ver u64 LE │ u64 LE       │ 1B    │ u16 LE  │ 4B each              │
//! └──────────────┴─────────┴────────────┴──────────────┴───────┴─────────┴──────────────────────┘
//! ```
//!
//! * `membership_version` is the ACL version the epoch is BOUND to at init —
//!   the manifest IS the wire form of `GroupState::ep_bound` (the model
//!   contract's `RecipientsOf(e) = listHist[epBound[e]]`).
//! * `material_len` fixes the deterministic carve layout (per-sender tagpad
//!   slices of `material_len / n`; the attribution grid's `n²` blocks) before
//!   any bytes are carved — the layout is a wire-level commitment.
//! * Recipients are strictly ascending; decode enforces it (duplicates and
//!   disorder would fork the carve layout).
//! * flags bit 0 (`MANIFEST_FLAG_PREP`): prep slices ride with this
//!   delivery (16 §3.2's 0-RTT group opens). Unknown bits are hard parse
//!   errors — the same forward-compatible strictness as the frame envelope.
//!
//! Parsing is strict: truncation, trailing bytes, unknown flags, member-count
//! mismatches are all hard errors (28 §4's tiny-parser rule).
#![allow(dead_code)]

use crate::{GroupError, MemberId};
use alloc::vec::Vec;
use core::fmt;

/// Flags bit 0: prep slices ride with this epoch's delivery.
pub const MANIFEST_FLAG_PREP: u8 = 0x01;
/// Flags bits 1.. are unassigned; decoders reject them.
pub const MANIFEST_FLAGS_KNOWN: u8 = MANIFEST_FLAG_PREP;

/// Hard upper bound on the recipient list (u16 count field; far above the
/// ~10³ interactive-group ceiling).
pub const MAX_RECIPIENTS: usize = u16::MAX as usize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochManifest {
    /// The group's directory row (16 bytes; notary-attested, 10 §4).
    pub group_id: [u8; 16],
    /// The delivery epoch this manifest describes.
    pub epoch: u64,
    /// The membership version the epoch is bound to (the ACL at init).
    pub membership_version: u64,
    /// Total bytes of the epoch's delivered material (carve-layout input).
    pub material_len: u64,
    /// `MANIFEST_FLAG_PREP` when prep slices ride with the delivery.
    pub flags: u8,
    /// The bound recipient set, strictly ascending (the carve order).
    pub recipients: Vec<MemberId>,
}

impl EpochManifest {
    /// Build the manifest for an initialized epoch from the model state —
    /// the wire form of `recipients_of(e)` + `bound_version(e)`.
    pub fn for_epoch(
        group_id: [u8; 16],
        state: &crate::GroupState,
        epoch: u64,
        material_len: u64,
        flags: u8,
    ) -> Result<Self, GroupError> {
        let recipients = state
            .recipients_of(epoch)
            .ok_or(GroupError::EpochNotInitialized(epoch))?
            .iter()
            .copied()
            .collect::<Vec<_>>();
        let membership_version = state
            .bound_version(epoch)
            .ok_or(GroupError::EpochNotInitialized(epoch))?;
        Ok(EpochManifest {
            group_id,
            epoch,
            membership_version,
            material_len,
            flags,
            recipients,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 8 * 3 + 1 + 2 + 4 * self.recipients.len());
        out.extend_from_slice(&self.group_id);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.membership_version.to_le_bytes());
        out.extend_from_slice(&self.material_len.to_le_bytes());
        out.push(self.flags);
        out.extend_from_slice(&(self.recipients.len() as u16).to_le_bytes());
        for r in &self.recipients {
            out.extend_from_slice(&r.0);
        }
        out
    }

    /// Strict decode. Recipients must be strictly ascending and the byte
    /// count must match exactly.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() < 43 {
            return Err(ManifestError::TooShort);
        }
        let mut group_id = [0u8; 16];
        group_id.copy_from_slice(&bytes[0..16]);
        let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let membership_version = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let material_len = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let flags = bytes[40];
        if flags & !MANIFEST_FLAGS_KNOWN != 0 {
            return Err(ManifestError::UnknownFlags(flags));
        }
        let count = u16::from_le_bytes(bytes[41..43].try_into().unwrap()) as usize;
        let list_bytes = bytes.len() - 43;
        if list_bytes != count * 4 {
            return Err(if list_bytes < count * 4 {
                ManifestError::Truncated
            } else {
                ManifestError::TrailingBytes
            });
        }
        let mut recipients = Vec::with_capacity(count);
        for i in 0..count {
            let mut id = [0u8; 4];
            id.copy_from_slice(&bytes[43 + i * 4..47 + i * 4]);
            let id = MemberId(id);
            if let Some(last) = recipients.last() {
                if *last == id {
                    return Err(ManifestError::DuplicateRecipient(id));
                }
                if *last > id {
                    return Err(ManifestError::UnsortedRecipients);
                }
            }
            recipients.push(id);
        }
        Ok(EpochManifest {
            group_id,
            epoch,
            membership_version,
            material_len,
            flags,
            recipients,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    TooShort,
    Truncated,
    TrailingBytes,
    UnknownFlags(u8),
    UnsortedRecipients,
    DuplicateRecipient(MemberId),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::TooShort => write!(f, "manifest shorter than the fixed header"),
            ManifestError::Truncated => write!(f, "recipient list truncated"),
            ManifestError::TrailingBytes => write!(f, "trailing bytes after the recipient list"),
            ManifestError::UnknownFlags(v) => write!(f, "unknown manifest flags {v:#04x}"),
            ManifestError::UnsortedRecipients => write!(f, "recipients not strictly ascending"),
            ManifestError::DuplicateRecipient(m) => write!(f, "duplicate recipient {:?}", m.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GroupState;
    use alloc::vec;

    fn m(i: u8) -> MemberId {
        MemberId([i; 4])
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let manifest = EpochManifest {
            group_id: [9u8; 16],
            epoch: 3,
            membership_version: 2,
            material_len: 4096,
            flags: MANIFEST_FLAG_PREP,
            recipients: vec![m(1), m(2), m(4)],
        };
        let bytes = manifest.encode();
        assert_eq!(EpochManifest::decode(&bytes).unwrap(), manifest);
    }

    #[test]
    fn build_from_state_matches_the_bound_recipients() {
        let mut g = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 4, 4);
        let e0 = g.init_epoch().unwrap();
        g.remove_member(m(1)).unwrap();
        let e1 = g.init_epoch().unwrap();
        let man = EpochManifest::for_epoch([7u8; 16], &g, e1, 4096, 0).unwrap();
        assert_eq!(man.epoch, e1);
        assert_eq!(man.membership_version, 1);
        assert_eq!(
            man.recipients,
            vec![m(2)],
            "epoch 1 is bound to the post-removal list"
        );
        // Epoch 0 stays bound to version 0 even after the membership change.
        let man0 = EpochManifest::for_epoch([7u8; 16], &g, e0, 4096, 0).unwrap();
        assert_eq!(man0.membership_version, 0);
        assert_eq!(man0.recipients, vec![m(1), m(2)]);
    }

    #[test]
    fn strict_parse_rejects_malformed_input() {
        let mut bytes = EpochManifest {
            group_id: [1; 16],
            epoch: 0,
            membership_version: 0,
            material_len: 64,
            flags: 0,
            recipients: vec![m(1), m(2)],
        }
        .encode();
        // Trailing byte.
        bytes.push(0);
        assert!(matches!(
            EpochManifest::decode(&bytes),
            Err(ManifestError::TrailingBytes)
        ));
        // Truncation.
        assert!(matches!(
            EpochManifest::decode(&bytes[..40]),
            Err(ManifestError::TooShort)
        ));
        // Unknown flag bit.
        bytes.truncate(bytes.len() - 1);
        bytes[40] = 0x80;
        assert!(matches!(
            EpochManifest::decode(&bytes),
            Err(ManifestError::UnknownFlags(0x80))
        ));
        bytes[40] = 0;
        // Disorder: member 2's id drops below member 1's.
        bytes[47..51].copy_from_slice(&[0u8; 4]);
        assert!(matches!(
            EpochManifest::decode(&bytes),
            Err(ManifestError::UnsortedRecipients)
        ));
        // Count mismatch.
        bytes[41] = 5;
        assert!(matches!(
            EpochManifest::decode(&bytes),
            Err(ManifestError::Truncated)
        ));
    }
}
