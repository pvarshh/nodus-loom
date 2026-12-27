//! The jurisdictional self-dispersal client (11 §5).
//!
//! Cloud at T3 = self-dispersal: the client splits objects itself across n
//! independent providers; single-provider compromise yields one share
//! (nothing below the privacy threshold; bounded in the grace window), and
//! *jurisdictional* dispersal places shares across legal regimes so legal
//! compulsion on any one provider yields ≤ one share. Every stored share
//! carries a WC-MAC tag under a caller-supplied one-time pad stream (11 §5:
//! "every stored share carries a WC-MAC"), so tampering and rollback are
//! detectable at read time.
//!
//! # Pad discipline (positional, one-time)
//!
//! Share `j`'s tag pad lives at byte offset `16·j` of the audit pad stream
//! — a positional rule both endpoints apply identically, like every other
//! offset in this stack (the offset is never carried on the wire). Signing
//! consumes the stream monotonically; verification aligns FORWARD to
//! `16·j`, burning the gap left by unavailable providers (the ledger's
//! resync discipline, I7: align forward, burn the gap, never rewind) and
//! failing once the stream is past the position — one verification pass per
//! delivered stream region; re-verification needs a fresh region. Tag pads
//! are also PERIOD-bound: the tag input binds the object id, the manifest's
//! re-sharing period, and the share bytes, so a share rolled back from an
//! earlier re-sharing period fails verification even byte-identical.
use crate::codec::{DirectRamp, DispersalError, IdaCodec, YamamotoRamp};
use alloc::vec::Vec;
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Tag};
use t3s_core::pad::{PadSlice, PadStream};

/// A legal regime (08 §5.2's jurisdictional pluralism, applied to storage).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Jurisdiction(pub [u8; 2]);

/// A storage provider reference.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProviderRef {
    pub id: [u8; 8],
    pub jurisdiction: Jurisdiction,
}

/// Which codec a manifest describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecKind {
    Yamamoto {
        recover: u8,
        privacy: u8,
        shares: u8,
    },
    Direct {
        recover_width: u8,
        privacy: u8,
        shares: u8,
    },
    Ida {
        threshold: u8,
        shares: u8,
    },
}

impl CodecKind {
    /// The least number of stored shares that can reconstitute the object.
    pub fn recovery_threshold(&self) -> usize {
        match *self {
            CodecKind::Yamamoto { recover, .. } => recover as usize,
            CodecKind::Direct {
                recover_width,
                privacy,
                ..
            } => recover_width as usize + privacy as usize,
            CodecKind::Ida { threshold, .. } => threshold as usize,
        }
    }
}

/// Where one share lives, and how to find it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareLocator {
    /// Index into the client's provider list.
    pub provider: usize,
    /// The codec share index (1-based for ramps, 0-based for IDA).
    pub share_index: usize,
}

/// The dispersal manifest — the handshake's product for dispersed bulk
/// (15 §7): which share went where, under what parameters, with what tag.
/// `period` counts proactive re-sharings (11 §3): tags bind it, so shares
/// from an earlier period cannot ride a later manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub object_id: [u8; 16],
    pub codec: CodecKind,
    pub secret_len: u64,
    /// Re-sharing period (0 = initial dispersal; +1 per [`DispersalClient::reshare`]).
    pub period: u64,
    pub placement: Vec<ShareLocator>,
    /// One WC-MAC tag per share, under the audit pad stream at positional
    /// offset 16·j.
    pub share_tags: Vec<Tag>,
}

impl Manifest {
    /// Shares hosted by providers in `jurisdiction` (the compulsion-bound
    /// arithmetic of 11 §5: a subpoena in one regime reaches at most these).
    pub fn shares_in_jurisdiction(&self, j: Jurisdiction, providers: &[ProviderRef]) -> usize {
        self.placement
            .iter()
            .filter(|p| providers.get(p.provider).map(|pr| pr.jurisdiction) == Some(j))
            .count()
    }

    /// Canonical ledger-ready encoding of the manifest, as MAC input blocks.
    /// This is the `t3s-tape` integration seam: the encoding mirrors the
    /// `DestructionCert` canonical-bytes discipline (fixed-width fields,
    /// injective by construction, length-prefixed by `message_blocks`), so a
    /// future `ManifestSealed` ledger event is a formality — seal these
    /// blocks, append, replay checks them. (This crate has no t3s-tape
    /// dependency edge; the shapes are kept aligned instead of entangled.)
    pub fn message_blocks(&self) -> Vec<FieldElem> {
        let mut bytes = Vec::new();
        bytes.push(0x01u8); // manifest encoding version
        bytes.extend_from_slice(&self.object_id);
        bytes.extend_from_slice(&self.secret_len.to_be_bytes());
        bytes.extend_from_slice(&self.period.to_be_bytes());
        match self.codec {
            CodecKind::Yamamoto {
                recover,
                privacy,
                shares,
            } => {
                bytes.push(1);
                bytes.extend_from_slice(&[recover, privacy, shares]);
            }
            CodecKind::Direct {
                recover_width,
                privacy,
                shares,
            } => {
                bytes.push(2);
                bytes.extend_from_slice(&[recover_width, privacy, shares]);
            }
            CodecKind::Ida { threshold, shares } => {
                bytes.push(3);
                bytes.extend_from_slice(&[threshold, shares, 0]);
            }
        }
        bytes.extend_from_slice(&(self.placement.len() as u64).to_be_bytes());
        for p in &self.placement {
            bytes.extend_from_slice(&(p.provider as u64).to_be_bytes());
            bytes.extend_from_slice(&(p.share_index as u64).to_be_bytes());
        }
        for tag in &self.share_tags {
            bytes.extend_from_slice(&tag.0);
        }
        message_blocks(&bytes)
    }

    /// Seal the manifest under the audit key (the [`crate::client::ManifestSeal`]
    /// rides the ledger event; the auditor verifies with the key and the
    /// recorded one-time pad — the `DestructionCert::seal`/`verify` pattern).
    pub fn seal(&self, audit_key: AffineKey, audit_pad: Tag) -> ManifestSeal {
        ManifestSeal {
            pad: audit_pad,
            tag: audit_key.sign_folded(&self.message_blocks(), audit_pad),
        }
    }
}

/// A sealed manifest: the one-time audit pad slice plus the WC tag over the
/// manifest's canonical blocks — exactly what a ledger event carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestSeal {
    pub pad: Tag,
    pub tag: Tag,
}

impl ManifestSeal {
    pub fn verify(&self, manifest: &Manifest, audit_key: AffineKey) -> bool {
        let expected = audit_key.sign_folded(&manifest.message_blocks(), self.pad);
        t3s_core::mac::ct_eq(&expected.0, &self.tag.0)
    }
}

/// The self-dispersal client.
pub struct DispersalClient {
    pub providers: Vec<ProviderRef>,
}

/// The 16-byte tag pad from a positional carve (take(16) guarantees length).
/// Consumes the slice and erases its copy before returning the tag, so the
/// pad material never lingers in freed heap (the routed core-audit fix).
fn tag_from_pad(mut pad: PadSlice) -> Tag {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&pad.bytes);
    pad.erase();
    Tag(bytes)
}

/// Share `j`'s tag pad, positionally: advance the stream to byte offset
/// `16·j`, burning any gap left by unavailable providers (align forward,
/// burn the gap, never rewind — I7's discipline applied to verification),
/// then take 16 bytes. `None` once the stream is exhausted or already past
/// the position: one verification pass per delivered stream region.
fn pad_for_share(stream: &mut PadStream, share_slot: usize) -> Option<PadSlice> {
    let target = 16 * share_slot as u64;
    while stream.next_offset() < target {
        // Burn: the gap's pads are never reused. The slice is erased before
        // it drops — `PadSlice` has no `Drop`, so a bare `map(|_| ())` left
        // burned pad material in freed heap (erasure review, same class as
        // `SessionMac::burn`).
        stream.take(16).map(|mut gap| gap.erase())?;
    }
    if stream.next_offset() != target {
        return None;
    }
    stream.take(16)
}

/// The tag input for share `j`: object id ‖ period ‖ share bytes — period
/// binding makes rollback across re-sharings detectable.
fn tag_input(object_id: &[u8; 16], period: u64, share: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(16 + 8 + share.len());
    input.extend_from_slice(object_id);
    input.extend_from_slice(&period.to_be_bytes());
    input.extend_from_slice(share);
    input
}

impl DispersalClient {
    pub fn new(providers: Vec<ProviderRef>) -> DispersalClient {
        DispersalClient { providers }
    }

    /// Disperse `secret` across providers at re-sharing period 0. Placement
    /// maximizes jurisdiction diversity greedily (round-robin over distinct
    /// jurisdictions first); when providers are fewer than shares, repeats
    /// are recorded honestly in the manifest rather than hidden. `mac_pads`
    /// is the caller's one-time pad stream for the per-share tags (16 bytes
    /// per share, consumed positionally: share `j` signs at offset `16·j`).
    pub fn disperse(
        &self,
        object_id: [u8; 16],
        codec: &CodecKind,
        secret: &[u8],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
        mac_key: AffineKey,
        mac_pads: &mut PadStream,
    ) -> Result<(Manifest, Vec<Vec<u8>>), DispersalError> {
        let (shares, secret_len) = match codec {
            CodecKind::Yamamoto {
                recover,
                privacy,
                shares: n,
            } => {
                let r = YamamotoRamp {
                    recover: *recover,
                    privacy: *privacy,
                    shares: *n,
                };
                (r.encode(secret, mask_source)?, secret.len())
            }
            CodecKind::Direct {
                recover_width,
                privacy,
                shares: n,
            } => {
                let r = DirectRamp {
                    recover_width: *recover_width,
                    privacy: *privacy,
                    shares: *n,
                };
                (r.encode(secret, mask_source)?, secret.len())
            }
            CodecKind::Ida {
                threshold,
                shares: n,
            } => {
                let c = IdaCodec {
                    threshold: *threshold,
                    shares: *n,
                };
                (c.encode(secret)?, secret.len())
            }
        };
        if self.providers.is_empty() {
            return Err(DispersalError::BadParameters);
        }
        // Greedy jurisdiction-diverse placement: providers sorted by
        // (jurisdiction, index) cycle in order, so each run of `providers`
        // shares covers every distinct jurisdiction once before repeating.
        let mut order: Vec<usize> = (0..self.providers.len()).collect();
        order.sort_by_key(|&i| (self.providers[i].jurisdiction, i));
        let mut placement = Vec::with_capacity(shares.len());
        let mut pool: Vec<usize> = Vec::new();
        let mut next_new = 0usize;
        for _ in 0..shares.len() {
            if pool.is_empty() {
                if next_new < order.len() {
                    pool.push(order[next_new]);
                    next_new += 1;
                } else {
                    pool = order.clone();
                }
            }
            let provider = pool.remove(0);
            placement.push(ShareLocator {
                provider,
                share_index: placement.len() + usize::from(!matches!(codec, CodecKind::Ida { .. })),
            });
        }
        // Per-share WC-MAC tags (one-time pads from the audit stream,
        // positional at 16·j, period 0).
        let mut share_tags = Vec::with_capacity(shares.len());
        for (j, s) in shares.iter().enumerate() {
            let pad = pad_for_share(mac_pads, j).ok_or(DispersalError::PadStreamExhausted)?;
            let tag = mac_key.sign_folded(
                &message_blocks(&tag_input(&object_id, 0, s)),
                tag_from_pad(pad),
            );
            share_tags.push(tag);
        }
        Ok((
            Manifest {
                object_id,
                codec: *codec,
                secret_len: secret_len as u64,
                period: 0,
                placement,
                share_tags,
            },
            shares,
        ))
    }

    /// Recover from the shares hosted by `available_providers` (indices into
    /// the client's provider list). Verifies every used share's tag against
    /// `mac_pads` (the verifier's copy of the same delivered pad stream,
    /// consumed positionally at 16·j with forward gap-burning) before
    /// decoding — anti-rollback and tamper detection ride the MAC, and a
    /// period mismatch fails verification even for byte-identical shares.
    pub fn recover(
        &self,
        manifest: &Manifest,
        stored_shares: &[Vec<u8>],
        available_providers: &[usize],
        mac_key: AffineKey,
        mac_pads: &mut PadStream,
    ) -> Result<Vec<u8>, DispersalError> {
        // Manifest shape check (review-systems R-4): `share_tags[share_i]`
        // below indexed placement positions without validating the tag
        // list's length — a corrupt or hostile manifest (stored bytes reach
        // this path directly, exactly like a hostile ledger log) panicked
        // the recovery path instead of refusing.
        if manifest.share_tags.len() != manifest.placement.len() {
            return Err(DispersalError::BadParameters);
        }
        let mut usable: Vec<(usize, &[u8])> = Vec::new();
        for (share_i, loc) in manifest.placement.iter().enumerate() {
            if !available_providers.contains(&loc.provider) {
                continue;
            }
            let bytes = stored_shares
                .get(share_i)
                .ok_or(DispersalError::BadParameters)?;
            let pad = pad_for_share(mac_pads, share_i).ok_or(DispersalError::PadStreamExhausted)?;
            let expected = mac_key.sign_folded(
                &message_blocks(&tag_input(&manifest.object_id, manifest.period, bytes)),
                tag_from_pad(pad),
            );
            if !t3s_core::mac::ct_eq(&expected.0, &manifest.share_tags[share_i].0) {
                return Err(DispersalError::ShareTagMismatch {
                    share_index: share_i,
                }); // tampered or rolled back
            }
            usable.push((loc.share_index, bytes.as_slice()));
        }
        let secret_len = manifest.secret_len as usize;
        match manifest.codec {
            CodecKind::Yamamoto {
                recover,
                privacy,
                shares,
            } => YamamotoRamp {
                recover,
                privacy,
                shares,
            }
            .decode(&usable, secret_len),
            CodecKind::Direct {
                recover_width,
                privacy,
                shares,
            } => DirectRamp {
                recover_width,
                privacy,
                shares,
            }
            .decode(&usable, secret_len),
            CodecKind::Ida { threshold, shares } => {
                IdaCodec { threshold, shares }.decode(&usable, secret_len)
            }
        }
    }

    /// Proactive re-sharing (11 §3): verify the surviving shares' tags under
    /// the manifest's CURRENT period, re-mint all shares with fresh masks
    /// (same secret — the codec's [`crate::codec::YamamotoRamp::reshare`]/direct
    /// counterpart), tag them under `mac_pads_new` at period+1, and return
    /// the next manifest. The mobile adversary must capture within ONE
    /// period to matter: old- and new-period shares never combine (new tags
    /// fail old-period verification and vice versa), and the cadence itself
    /// — quarterly archival, daily hot — is the operator's security
    /// parameter, not a constant here.
    ///
    /// IDA manifests are refused: re-sharing is a SECRECY-layer operation
    /// (11 §3); re-striping IDA pieces would mean reconstructing the
    /// plaintext at the client, which is the origin re-upload route.
    #[allow(clippy::too_many_arguments)]
    pub fn reshare(
        &self,
        manifest: &Manifest,
        stored_shares: &[Vec<u8>],
        available_providers: &[usize],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
        mac_key: AffineKey,
        mac_pads_current: &mut PadStream,
        mac_pads_next: &mut PadStream,
    ) -> Result<(Manifest, Vec<Vec<u8>>), DispersalError> {
        if matches!(manifest.codec, CodecKind::Ida { .. }) {
            return Err(DispersalError::BadParameters);
        }
        // Manifest shape check (review-systems R-4, as `recover`).
        if manifest.share_tags.len() != manifest.placement.len() {
            return Err(DispersalError::BadParameters);
        }
        // Verify under the current period's pads (positional, gap-burning).
        let mut usable: Vec<(usize, &[u8])> = Vec::new();
        for (share_i, loc) in manifest.placement.iter().enumerate() {
            if !available_providers.contains(&loc.provider) {
                continue;
            }
            let bytes = stored_shares
                .get(share_i)
                .ok_or(DispersalError::BadParameters)?;
            let pad = pad_for_share(mac_pads_current, share_i)
                .ok_or(DispersalError::PadStreamExhausted)?;
            let expected = mac_key.sign_folded(
                &message_blocks(&tag_input(&manifest.object_id, manifest.period, bytes)),
                tag_from_pad(pad),
            );
            if !t3s_core::mac::ct_eq(&expected.0, &manifest.share_tags[share_i].0) {
                return Err(DispersalError::ShareTagMismatch {
                    share_index: share_i,
                });
            }
            usable.push((loc.share_index, bytes.as_slice()));
        }
        if usable.len() < manifest.codec.recovery_threshold() {
            return Err(DispersalError::TooFewShares {
                have: usable.len(),
                need: manifest.codec.recovery_threshold(),
            });
        }
        // Re-mint with fresh masks; the secret coordinates stay.
        let new_shares = match manifest.codec {
            CodecKind::Yamamoto {
                recover,
                privacy,
                shares,
            } => YamamotoRamp {
                recover,
                privacy,
                shares,
            }
            .reshare(&usable, mask_source)?,
            CodecKind::Direct {
                recover_width,
                privacy,
                shares,
            } => DirectRamp {
                recover_width,
                privacy,
                shares,
            }
            .reshare(&usable, mask_source)?,
            CodecKind::Ida { .. } => unreachable!("refused above"),
        };
        // Tag the new shares under the NEXT period's stream (positional).
        let next_period = manifest.period + 1;
        let mut share_tags = Vec::with_capacity(new_shares.len());
        for (j, s) in new_shares.iter().enumerate() {
            let pad = pad_for_share(mac_pads_next, j).ok_or(DispersalError::PadStreamExhausted)?;
            let tag = mac_key.sign_folded(
                &message_blocks(&tag_input(&manifest.object_id, next_period, s)),
                tag_from_pad(pad),
            );
            share_tags.push(tag);
        }
        Ok((
            Manifest {
                object_id: manifest.object_id,
                codec: manifest.codec,
                secret_len: manifest.secret_len,
                period: next_period,
                placement: manifest.placement.clone(),
                share_tags,
            },
            new_shares,
        ))
    }
}

#[cfg(test)]
mod review_systems_tests {
    use super::*;
    use t3s_core::field::FieldElem;
    use t3s_core::pad::StreamId;

    #[test]
    fn recover_rejects_a_manifest_with_more_placements_than_tags() {
        let manifest = Manifest {
            object_id: [7; 16],
            codec: CodecKind::Ida {
                threshold: 2,
                shares: 4,
            },
            secret_len: 8,
            period: 0,
            placement: vec![
                ShareLocator {
                    provider: 0,
                    share_index: 0,
                },
                ShareLocator {
                    provider: 0,
                    share_index: 1,
                },
            ],
            share_tags: vec![Tag([0; 16])],
        };
        let stored = vec![vec![0u8; 4], vec![0u8; 4]];
        let mut pads = PadStream::new(StreamId([1; 16]), vec![0u8; 64].into_boxed_slice());
        let client = DispersalClient::new(vec![]);
        assert!(matches!(
            client.recover(
                &manifest,
                &stored,
                &[0usize],
                AffineKey {
                    a: FieldElem::ONE,
                    b: FieldElem::ONE
                },
                &mut pads,
            ),
            Err(DispersalError::BadParameters)
        ));
    }
}
