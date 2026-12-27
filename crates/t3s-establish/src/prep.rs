//! The prep window (15 §5): pre-delivered epoch material for the next m
//! sessions — the 0-RTT stock. Each slot is a sealed carve opened exactly
//! once (TLC `OneTimePrep`; a replayed flight-1 presents an already-opened
//! index and is rejected). The epoch label rides with the material: opening
//! returns the carve plus its [`EpochLabel`] so the transport send guard's
//! label matches its pointer by construction.
//!
//! Unspent prep is revocable *as material* (15 §5's freshness interplay:
//! prep inherited by a compromised device is cut off — unspent prep is
//! revoked, spent prep is bounded by its bit budget). [`PrepWindow::revoke`]
//! burns every still-sealed slot and returns the count, loudly.
use crate::span::{EpochLabel, FederatedSpan, SpanError};
use alloc::vec::Vec;
use t3s_core::carve::{PrepEpoch, PrepError, SessionCarve};
use t3s_tape::EndpointTag;

/// 15 §5's default prep depth: m = 8 epochs ⇒ 32 KiB stored at the default
/// 4 KiB layout.
pub const DEFAULT_PREP_DEPTH: usize = 8;

/// The window bound: stored prep is m × |K|, so a mis-set depth cannot
/// balloon endpoint storage (09 §1.1's volume-bounded compromise; short prep
/// windows are also the compensating control for no-algorithmic-PCS).
pub const MAX_PREP_DEPTH: usize = 64;

/// Which endpoint's half of a slot to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepSide {
    A,
    B,
}

/// One pre-delivered epoch: sealed on both sides until opened, each half
/// exactly once.
pub struct PrepSlot {
    pub index: usize,
    /// The epoch policy this material opens under (epoch 0 of its own
    /// session; the stream id is revealed by the carve at open time).
    pub msgs_per_epoch: u32,
    a: Option<PrepEpoch>,
    b: Option<PrepEpoch>,
}

/// A bounded batch of pre-delivered epochs for one endpoint pair.
pub struct PrepWindow {
    pub a: EndpointTag,
    pub b: EndpointTag,
    pub depth: usize,
    slots: Vec<PrepSlot>,
}

impl PrepWindow {
    /// Batch-deliver a bounded prep window to both endpoints (15 §5's
    /// "after any successful establishment, the KDC batch-delivers material
    /// for the next m sessions").
    pub fn deliver(
        span: &mut FederatedSpan,
        a: EndpointTag,
        b: EndpointTag,
        depth: usize,
    ) -> Result<PrepWindow, SpanError> {
        if a == b {
            return Err(SpanError::SelfSession);
        }
        if depth == 0 || depth > MAX_PREP_DEPTH {
            return Err(SpanError::PrepWindowTooDeep {
                requested: depth,
                max: MAX_PREP_DEPTH,
            });
        }
        let epochs = span.prep_deliver(a, b, depth)?;
        let mut slots = Vec::with_capacity(epochs.len());
        for (i, (ea, eb)) in epochs.into_iter().enumerate() {
            slots.push(PrepSlot {
                index: i,
                msgs_per_epoch: span.msgs_per_epoch,
                a: Some(ea),
                b: Some(eb),
            });
        }
        Ok(PrepWindow { a, b, depth, slots })
    }

    /// Open one half of one slot — exactly once. A second open (or an index
    /// that never existed, or an already-revoked slot) is the replay signal:
    /// [`PrepError::AlreadyOpened`].
    pub fn open(
        &mut self,
        side: PrepSide,
        index: usize,
    ) -> Result<(SessionCarve, EpochLabel), PrepError> {
        let slot = self.slots.get_mut(index).ok_or(PrepError::AlreadyOpened)?;
        let half = match side {
            PrepSide::A => &mut slot.a,
            PrepSide::B => &mut slot.b,
        };
        let carve = half.take().ok_or(PrepError::AlreadyOpened)?.open()?;
        let label = EpochLabel {
            stream_id: carve.stream_id,
            epoch0: 0,
            msgs_per_epoch: slot.msgs_per_epoch,
        };
        Ok((carve, label))
    }

    /// Is this half still sealed?
    pub fn is_sealed(&self, side: PrepSide, index: usize) -> bool {
        self.slots.get(index).map_or(false, |s| match side {
            PrepSide::A => s.a.is_some(),
            PrepSide::B => s.b.is_some(),
        })
    }

    /// Freshness cut-off: burn every still-sealed slot (both halves). The
    /// count returned is the revocation's ledger-visible size in epochs ×
    /// halves; the bytes are dropped, not downgraded (R-03's assume-lost
    /// discipline at the prep layer).
    pub fn revoke(&mut self) -> usize {
        let mut burned = 0;
        for slot in self.slots.iter_mut() {
            if slot.a.take().is_some() {
                burned += 1;
            }
            if slot.b.take().is_some() {
                burned += 1;
            }
        }
        burned
    }

    pub fn sealed_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.a.is_some() || s.b.is_some())
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdc::{KdcId, KdcNode};
    use crate::source::{DeterministicSource, KeySource};
    use alloc::boxed::Box;
    use t3s_core::carve::CarveLayout;
    use t3s_core::field::FieldElem;
    use t3s_core::mac::AffineKey;

    fn fed() -> FederatedSpan {
        let nodes = (0..3u8)
            .map(|i| {
                let src: Box<dyn KeySource> = Box::new(DeterministicSource::seeded(500 + i as u64));
                KdcNode::new(KdcId([i + 1; 8]), src)
            })
            .collect();
        let mut span = FederatedSpan::new(
            nodes,
            CarveLayout::DEFAULT,
            AffineKey {
                a: FieldElem(1),
                b: FieldElem(2),
            },
        )
        .expect("federation of 3");
        span.commission(EndpointTag([1; 8]), 24 * 1024)
            .expect("commission a");
        span.commission(EndpointTag([2; 8]), 24 * 1024)
            .expect("commission b");
        span
    }

    #[test]
    fn prep_window_opens_each_half_exactly_once() {
        let mut span = fed();
        let mut window =
            PrepWindow::deliver(&mut span, EndpointTag([1; 8]), EndpointTag([2; 8]), 4)
                .expect("window");
        assert_eq!(window.depth, 4);
        assert!(window.is_sealed(PrepSide::A, 0));
        let (carve_a, label_a) = window.open(PrepSide::A, 0).expect("open a0");
        assert_eq!(label_a.epoch0, 0);
        assert_eq!(label_a.stream_id, carve_a.stream_id);
        assert_eq!(label_a.msgs_per_epoch, span.msgs_per_epoch);
        assert!(!window.is_sealed(PrepSide::A, 0));
        assert!(matches!(
            window.open(PrepSide::A, 0),
            Err(PrepError::AlreadyOpened)
        ));
        // B's half of slot 0 is independent — and also one-time.
        assert!(window.is_sealed(PrepSide::B, 0));
        assert!(window.open(PrepSide::B, 0).is_ok());
        assert!(matches!(
            window.open(PrepSide::B, 0),
            Err(PrepError::AlreadyOpened)
        ));
        // An index that never existed is the same replay signal.
        assert!(matches!(
            window.open(PrepSide::A, 99),
            Err(PrepError::AlreadyOpened)
        ));
    }

    #[test]
    fn prep_window_bounds_depth_and_revokes_loudly() {
        let mut span = fed();
        assert!(matches!(
            PrepWindow::deliver(
                &mut span,
                EndpointTag([1; 8]),
                EndpointTag([2; 8]),
                MAX_PREP_DEPTH + 1
            ),
            Err(SpanError::PrepWindowTooDeep {
                requested: 65,
                max: 64
            })
        ));
        assert!(matches!(
            PrepWindow::deliver(&mut span, EndpointTag([1; 8]), EndpointTag([2; 8]), 0),
            Err(SpanError::PrepWindowTooDeep { .. })
        ));
        let mut window =
            PrepWindow::deliver(&mut span, EndpointTag([1; 8]), EndpointTag([2; 8]), 3)
                .expect("window");
        assert!(window.open(PrepSide::A, 1).is_ok());
        assert_eq!(window.sealed_count(), 3);
        assert_eq!(window.revoke(), 5, "5 sealed halves burned (one spent)");
        assert_eq!(window.sealed_count(), 0);
        assert!(matches!(
            window.open(PrepSide::B, 0),
            Err(PrepError::AlreadyOpened)
        ));
    }
}
