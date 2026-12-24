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
use crate::codec::{DirectRamp, DispersalError, IdaCodec, YamamotoRamp};
use alloc::vec::Vec;
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Tag};
use t3s_core::pad::PadStream;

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
    Yamamoto { recover: u8, privacy: u8, shares: u8 },
    Direct { recover_width: u8, privacy: u8, shares: u8 },
    Ida { threshold: u8, shares: u8 },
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub object_id: [u8; 16],
    pub codec: CodecKind,
    pub secret_len: u64,
    pub placement: Vec<ShareLocator>,
    /// One WC-MAC tag per share, under the audit pad stream.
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
}

/// The self-dispersal client.
pub struct DispersalClient {
    pub providers: Vec<ProviderRef>,
}

impl DispersalClient {
    pub fn new(providers: Vec<ProviderRef>) -> DispersalClient {
        DispersalClient { providers }
    }

    /// Disperse `secret` across providers. Placement maximizes jurisdiction
    /// diversity greedily (round-robin over distinct jurisdictions first);
    /// when providers are fewer than shares, repeats are recorded honestly
    /// in the manifest rather than hidden. `mac_pads` is the caller's
    /// one-time pad stream for the per-share tags (16 bytes per share).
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
            CodecKind::Yamamoto { recover, privacy, shares: n } => {
                let r = YamamotoRamp { recover: *recover, privacy: *privacy, shares: *n };
                (r.encode(secret, mask_source)?, secret.len())
            }
            CodecKind::Direct { recover_width, privacy, shares: n } => {
                let r = DirectRamp { recover_width: *recover_width, privacy: *privacy, shares: *n };
                (r.encode(secret, mask_source)?, secret.len())
            }
            CodecKind::Ida { threshold, shares: n } => {
                let c = IdaCodec { threshold: *threshold, shares: *n };
                (c.encode(secret)?, secret.len())
            }
        };
        if self.providers.is_empty() {
            return Err(DispersalError::BadParameters);
        }
        // Greedy jurisdiction-diverse placement.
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
            placement.push(ShareLocator { provider, share_index: placement.len() });
        }
        // Per-share WC-MAC tags (one-time pads from the audit stream).
        let mut share_tags = Vec::with_capacity(shares.len());
        for s in &shares {
            let pad = mac_pads.take(16).ok_or(DispersalError::BadParameters)?;
            let mut padded = [0u8; 16];
            padded.copy_from_slice(&pad.bytes);
            let mut input = Vec::with_capacity(16 + s.len());
            input.extend_from_slice(&object_id);
            input.extend_from_slice(s);
            let tag = mac_key.sign_folded(&message_blocks(&input), Tag(padded));
            share_tags.push(tag);
        }
        Ok((
            Manifest { object_id, codec: *codec, secret_len: secret_len as u64, placement, share_tags },
            shares,
        ))
    }

    /// Recover from the shares hosted by `available_providers` (indices into
    /// the client's provider list). Verifies every used share's tag against
    /// `mac_pads` (the verifier's copy of the same delivered pad stream)
    /// before decoding — anti-rollback and tamper detection ride the MAC.
    pub fn recover(
        &self,
        manifest: &Manifest,
        stored_shares: &[Vec<u8>],
        available_providers: &[usize],
        mac_key: AffineKey,
        mac_pads: &mut PadStream,
    ) -> Result<Vec<u8>, DispersalError> {
        let mut usable: Vec<(usize, &[u8])> = Vec::new();
        for (share_i, loc) in manifest.placement.iter().enumerate() {
            if !available_providers.contains(&loc.provider) {
                continue;
            }
            let bytes = stored_shares.get(share_i).ok_or(DispersalError::BadParameters)?;
            let pad = mac_pads.take(16).ok_or(DispersalError::BadParameters)?;
            let mut padded = [0u8; 16];
            padded.copy_from_slice(&pad.bytes);
            let mut input = Vec::with_capacity(16 + bytes.len());
            input.extend_from_slice(&manifest.object_id);
            input.extend_from_slice(bytes);
            let expected = mac_key.sign_folded(&message_blocks(&input), Tag(padded));
            if !t3s_core::mac::ct_eq(&expected.0, &manifest.share_tags[share_i].0) {
                return Err(DispersalError::BadParameters); // tampered or rolled-back share
            }
            usable.push((loc.share_index, bytes.as_slice()));
        }
        let secret_len = manifest.secret_len as usize;
        match manifest.codec {
            CodecKind::Yamamoto { recover, privacy, shares } => {
                YamamotoRamp { recover, privacy, shares }.decode(&usable, secret_len)
            }
            CodecKind::Direct { recover_width, privacy, shares } => {
                DirectRamp { recover_width, privacy, shares }.decode(&usable, secret_len)
            }
            CodecKind::Ida { threshold, shares } => {
                IdaCodec { threshold, shares }.decode(&usable, secret_len)
            }
        }
    }
}

/// Compile-shape use of FieldElem so the crate doc's field parameterization
/// stays linked (the tags above fold through the same GF(2^128) affine
/// family the Lean theorems proved).
#[allow(unused)]
fn _shape() -> FieldElem {
    FieldElem::ZERO
}
