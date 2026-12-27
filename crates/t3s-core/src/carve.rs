//! The uniform session carve (15 §3.1) — every establishment span's output.
//!
//! A delivered session pad `K` is split *positionally* (no derivation) into
//! named slices:
//!
//! ```text
//! K = [ tagpad_send | tagpad_recv | otp_allowance | prep_slice? | audit_pad ]
//! ```
//!
//! All spans (ring, federated, physics) produce this same object, which is
//! why record protection, epochs, and manifests are span-agnostic (15 §6:
//! "one suite, made of pads and universal hashes"). The layout is a wire-level
//! commitment: both endpoints derive identical slices from identical `K`, so
//! the layout must be agreed out of band (the establishment flow carries it).
use crate::pad::{PadSlice, PadStream, StreamId};
use alloc::boxed::Box;

/// Byte lengths of each slice; `prep == 0` means no prep slice (no 0-RTT
/// stock for this session). Defaults mirror 15 §5's planning numbers: |K| =
/// 5 KiB (5120 B — five 1-KiB slices including the 1 KiB prep stock; the
/// spec's 4-KiB figure is the prep=0 core), prep depth handled by the
/// delivery layer, not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarveLayout {
    pub tagpad_send: usize,
    pub tagpad_recv: usize,
    pub otp_allowance: usize,
    pub prep: usize,
    pub audit_pad: usize,
}

impl CarveLayout {
    /// The 15 §3.1/§5 default: 5 KiB (5120 B) session pad — 1 KiB tagpads
    /// per direction (64 WC-MAC messages per direction), 1 KiB OTP
    /// allowance, 1 KiB prep, 1 KiB audit pad. (With `prep = 0` the pad is
    /// the 4 KiB the spec's softer reading names: D-3, spec-conformance sweep.)
    pub const DEFAULT: CarveLayout = CarveLayout {
        tagpad_send: 1024,
        tagpad_recv: 1024,
        otp_allowance: 1024,
        prep: 1024,
        audit_pad: 1024,
    };

    pub fn total(&self) -> usize {
        self.tagpad_send + self.tagpad_recv + self.otp_allowance + self.prep + self.audit_pad
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarveError {
    /// The delivered pad is smaller than the layout demands. The establishment
    /// layer must treat this as a delivery fault (ledger-visible), never
    /// carve past the pad.
    PadTooSmall { have: usize, need: usize },
    /// The direction's tagpad is too short to hold the 32-byte positional
    /// hash key plus any pad.
    KeyCarveTooShort,
}

/// The carved session material. Every slice is an independent [`PadStream`]
/// with its own monotone pointer; consumption of one slice never touches
/// another (NoCarveOverlap's object-level form; the stream-level form is
/// checked by the delivery ledgers).
#[derive(Debug)]
pub struct SessionCarve {
    pub stream_id: StreamId,
    pub tagpad_send: PadStream,
    pub tagpad_recv: PadStream,
    pub otp_allowance: PadStream,
    pub prep: Option<PadStream>,
    pub audit_pad: PadStream,
}

impl SessionCarve {
    /// The session hash key is carved positionally, not derived (DD-12): the
    /// first 32 bytes of the direction's tagpad ARE the affine key
    /// `(a, b)`; the remainder is the one-time pad for messages. This is the
    /// 07 §3 key model — hash keys amortize over the session, pads do not.
    pub fn session_mac(
        &mut self,
        direction: crate::mac::Direction,
    ) -> Result<crate::mac::SessionMac, CarveError> {
        use crate::field::FieldElem;
        use crate::mac::{AffineKey, SessionMac};
        let pad = match direction {
            crate::mac::Direction::Send => &mut self.tagpad_send,
            crate::mac::Direction::Recv => &mut self.tagpad_recv,
        };
        let mut key_bytes = pad.take(32).ok_or(CarveError::KeyCarveTooShort)?;
        if key_bytes.bytes.len() < 32 {
            // Unreachable under PadStream::take's contract (Some ⇒ exactly
            // `len` bytes — pinned by pad.rs's take contract test), but this
            // guard must never drop key material un-erased if that contract
            // ever changes: the integration dealloc-tail residual, closed here.
            key_bytes.erase();
            return Err(CarveError::KeyCarveTooShort);
        }
        let a = FieldElem::from_be_bytes(key_bytes.bytes[0..16].try_into().expect("16 bytes"));
        let b = FieldElem::from_be_bytes(key_bytes.bytes[16..32].try_into().expect("16 bytes"));
        let key = AffineKey { a, b };
        // The key's caller-side copy is erased; the stream's storage copy was
        // erased at carve time. Hash keys are session-scoped material (07 §3).
        key_bytes.erase();
        let rest = core::mem::replace(pad, PadStream::new(self.stream_id, Box::from(&[][..])));
        Ok(SessionMac::new(key, rest, direction))
    }

    /// Carve `pad` positionally per `layout`. The source `pad` is consumed
    /// entirely: after carving, its bytes live only in the slices (and the
    /// source buffer is zeroed behind the carve by `take`).
    pub fn carve(pad: PadStream, layout: CarveLayout) -> Result<SessionCarve, CarveError> {
        let id = pad.id();
        let mut stream = pad;
        let need = layout.total();
        if stream.remaining() < need as u64 {
            return Err(CarveError::PadTooSmall {
                have: stream.remaining() as usize,
                need,
            });
        }
        let mut take = |n: usize| -> PadStream {
            // `take` cannot fail: the total was checked above.
            let slice: PadSlice = stream.take(n).expect("layout fits (checked)");
            PadStream::new(id, slice.bytes)
        };
        let tagpad_send = take(layout.tagpad_send);
        let tagpad_recv = take(layout.tagpad_recv);
        let otp_allowance = take(layout.otp_allowance);
        let prep = if layout.prep > 0 {
            Some(take(layout.prep))
        } else {
            None
        };
        let audit_pad = take(layout.audit_pad);
        Ok(SessionCarve {
            stream_id: id,
            tagpad_send,
            tagpad_recv,
            otp_allowance,
            prep,
            audit_pad,
        })
    }
}

/// A prep epoch (15 §5): a self-contained carve for a future session, opened
/// exactly once. One-time semantics: [`PrepEpoch::open`] consumes the token —
/// a second open is a hard error (TLC `OneTimePrep`; REPLAY-IMPOSSIBLE at the
/// epoch level).
pub struct PrepEpoch {
    carve: Option<SessionCarve>,
}

impl PrepEpoch {
    pub fn sealed(carve: SessionCarve) -> PrepEpoch {
        PrepEpoch { carve: Some(carve) }
    }

    /// Activate exactly once (the first flight-1 send, PadTapeRatchet's
    /// `prepared → active` transition).
    pub fn open(&mut self) -> Result<SessionCarve, PrepError> {
        match self.carve.take() {
            Some(c) => Ok(c),
            None => Err(PrepError::AlreadyOpened),
        }
    }

    pub fn is_sealed(&self) -> bool {
        self.carve.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepError {
    /// This prep epoch was already opened — replay of a flight-1 must be
    /// rejected by the caller (the ledger shows the spent entry).
    AlreadyOpened,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pad::StreamId;
    use alloc::vec::Vec;

    fn pad_of(len: usize) -> PadStream {
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(0x40)).collect();
        PadStream::new(StreamId([3; 16]), bytes.into_boxed_slice())
    }

    #[test]
    fn carve_slices_are_disjoint_and_positional() {
        let layout = CarveLayout {
            tagpad_send: 16,
            tagpad_recv: 16,
            otp_allowance: 8,
            prep: 8,
            audit_pad: 8,
        };
        let mut carve = SessionCarve::carve(pad_of(56), layout).expect("fits");
        assert_eq!(carve.tagpad_send.next_offset(), 0);
        assert_eq!(carve.tagpad_send.remaining(), 16);
        assert_eq!(carve.tagpad_recv.remaining(), 16);
        assert_eq!(carve.otp_allowance.remaining(), 8);
        assert_eq!(carve.audit_pad.remaining(), 8);
        // Consume the whole send tagpad; the recv tagpad is untouched.
        while carve.tagpad_send.take(4).is_some() {}
        assert_eq!(carve.tagpad_send.remaining(), 0);
        assert_eq!(carve.tagpad_recv.remaining(), 16);
    }

    #[test]
    fn carve_refuses_short_pad() {
        let layout = CarveLayout::DEFAULT; // needs 5120
        let err = SessionCarve::carve(pad_of(100), layout).unwrap_err();
        assert!(matches!(err, CarveError::PadTooSmall { .. }));
    }

    #[test]
    fn prep_epoch_opens_exactly_once() {
        let layout = CarveLayout {
            tagpad_send: 8,
            tagpad_recv: 8,
            otp_allowance: 0,
            prep: 0,
            audit_pad: 0,
        };
        let mut prep = PrepEpoch::sealed(SessionCarve::carve(pad_of(16), layout).expect("fits"));
        assert!(prep.is_sealed());
        assert!(prep.open().is_ok());
        assert!(!prep.is_sealed());
        assert_eq!(
            prep.open().unwrap_err(),
            PrepError::AlreadyOpened,
            "replay of flight-1 is rejected"
        );
    }

    #[test]
    fn zero_prep_means_no_prep_slice() {
        let layout = CarveLayout {
            tagpad_send: 8,
            tagpad_recv: 8,
            otp_allowance: 0,
            prep: 0,
            audit_pad: 0,
        };
        let carve = SessionCarve::carve(pad_of(16), layout).expect("fits");
        assert!(carve.prep.is_none());
    }
}
