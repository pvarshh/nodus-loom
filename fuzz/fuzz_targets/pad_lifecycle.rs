//! Fuzz target: pad-stream lifecycle - consume / erase / resync
//! interleavings over one delivered pad, with the NO-REUSE invariant
//! (F-04 ii; TLC `NoPadReuse`, `NoCarveOverlap`) asserted after every
//! operation.
//!
//! Model: the harness holds a reference copy of the delivered pad (the
//! stream erases its own storage as it carves, the reference survives) and
//! drives one stream id through its whole lifecycle:
//!
//! * `take` / `xor_into` - the consume path (prefix walk,
//!   erase-after-consume);
//! * `resync` - 15 §4's halt-and-resync: the stream is rebuilt from the
//!   aligned offset of the SAME delivered pad and the gap is burned
//!   (assume-lost, never re-served);
//! * `drop` / `new` - supersede/destroy and a fresh delivery (fresh stream
//!   id, fresh no-reuse epoch).
//!
//! Oracles after every op:
//! 1. NO-REUSE: the consumed interval set is pairwise disjoint, never
//!    overlaps a burned gap, and every successful carve's bytes are
//!    byte-identical to the reference pad at that offset (a repeat, a
//!    shift, or a substitution is a violation even if pointers stay sane).
//! 2. Prefix discipline: `next_offset` only advances; a failed carve
//!    (short pad) leaves EVERY counter unchanged and the caller's data
//!    untouched (no partial consumption).
//! 3. Accounting: `erased_so_far() == next_offset()`, `remaining()` sums
//!    with the pointer to the pad length.
//! 4. Erasure: every handed-out slice, once erased, reads all-zero.
//!
//! Input: op program, 5 bytes per op: `[op u8][a u16][b u16][c u16]` (LE).
#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::pad::{PadSlice, PadStream, StreamId};

const PAD_LENS: [usize; 18] =
    [0, 1, 2, 3, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255, 1024, 4096, 16384, 65536];

struct PadState {
    /// The reference copy of the delivered pad (harness-side; the stream
    /// erases its own storage, this copy is the oracle).
    orig: Vec<u8>,
    stream: Option<PadStream>,
    /// Global offset of the current stream's byte 0 (0 for a fresh
    /// delivery; the resync offset after a halt-and-resync rebuild).
    base: u64,
    consumed: Vec<(u64, u64)>,
    burned: Vec<(u64, u64)>,
    held: Option<PadSlice>,
    generation: u64,
}

impl PadState {
    fn new() -> PadState {
        PadState {
            orig: Vec::new(),
            stream: None,
            base: 0,
            consumed: Vec::new(),
            burned: Vec::new(),
            held: None,
            generation: 0,
        }
    }

    fn global_next(&self) -> u64 {
        self.stream.as_ref().map_or(0, |s| self.base + s.next_offset())
    }

    /// Record one consumed/burned interval; a NO-REUSE violation panics.
    fn record(intervals: &mut Vec<(u64, u64)>, start: u64, end: u64) {
        if start == end {
            return;
        }
        assert!(start < end, "interval must be non-empty and ordered");
        for (s, e) in intervals.iter() {
            assert!(
                end <= *s || start >= *e,
                "NO-REUSE violated: [{start},{end}) overlaps [{s},{e})"
            );
        }
        intervals.push((start, end));
    }

    fn verify(&self) {
        if let Some(s) = &self.stream {
            let next = s.next_offset();
            let global = self.base + next;
            assert!(global <= self.orig.len() as u64, "pointer beyond the pad");
            assert_eq!(s.erased_so_far(), next, "erased_so_far must equal next_offset");
            assert_eq!(
                s.remaining() + next,
                self.orig.len() as u64 - self.base,
                "remaining + next must equal the stream's byte count"
            );
        }
        Self::check_disjoint(&self.consumed, "consumed");
        Self::check_disjoint(&self.burned, "burned");
        for (s, e) in self.consumed.iter().chain(self.burned.iter()) {
            assert!(s < e, "empty interval recorded");
            assert!(*e <= self.orig.len() as u64, "interval beyond the pad");
        }
        for (cs, ce) in &self.consumed {
            for (bs, be) in &self.burned {
                assert!(
                    *ce <= *bs || *cs >= *be,
                    "NO-REUSE: consumed [{cs},{ce}) overlaps burned [{bs},{be})"
                );
            }
        }
    }

    fn check_disjoint(intervals: &[(u64, u64)], name: &str) {
        let mut sorted = intervals.to_vec();
        sorted.sort();
        for w in sorted.windows(2) {
            assert!(w[0].1 <= w[1].0, "NO-REUSE: {name} intervals overlap");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut st = PadState::new();
    for op in data.chunks_exact(5) {
        let opcode = op[0] % 6;
        let a = u16::from_le_bytes([op[1], op[2]]);
        let b = u16::from_le_bytes([op[3], op[4]]);

        match opcode {
            0 => {
                // Fresh delivery: new stream id, new no-reuse epoch.
                let len = PAD_LENS[(a as usize) % PAD_LENS.len()];
                st.generation += 1;
                let seed = st.generation as u8;
                st.orig = (0..len)
                    .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed).wrapping_add(1))
                    .collect();
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&st.generation.to_be_bytes());
                id[8] = 0xD1;
                st.stream = Some(PadStream::new(StreamId(id), st.orig.clone().into_boxed_slice()));
                st.base = 0;
                st.consumed.clear();
                st.burned.clear();
                st.held = None;
                let s = st.stream.as_ref().expect("just created");
                assert_eq!(s.next_offset(), 0, "fresh stream starts at 0");
                assert_eq!(s.erased_so_far(), 0);
                assert_eq!(s.remaining(), len as u64);
            }
            1 => {
                let len = a as usize;
                let Some(s) = &mut st.stream else { continue };
                let before = s.next_offset();
                let g = st.base + before;
                match s.take(len) {
                    Some(slice) => {
                        assert_eq!(slice.offset, before, "carve must start at the pointer");
                        assert_eq!(slice.bytes.len(), len, "carve length must match");
                        assert_eq!(
                            &slice.bytes[..],
                            &st.orig[g as usize..(g as usize) + len],
                            "carve must serve the original bytes at this offset (NO-REUSE / no shift)"
                        );
                        PadState::record(&mut st.consumed, g, g + len as u64);
                        assert_eq!(
                            s.next_offset(),
                            before + len as u64,
                            "pointer must advance exactly by the carve length"
                        );
                        let mut slice = slice;
                        slice.erase();
                        assert!(slice.bytes.iter().all(|&b| b == 0), "erased slice must be zero");
                        st.held = Some(slice);
                    }
                    None => {
                        assert_eq!(
                            s.next_offset(),
                            before,
                            "a failed carve must not move the pointer"
                        );
                    }
                }
            }
            2 => {
                let len = a as usize;
                let Some(s) = &mut st.stream else { continue };
                let before = s.next_offset();
                let g = st.base + before;
                let mut data = vec![0xAAu8; len];
                match s.xor_into(&mut data) {
                    Some(()) => {
                        // The stream XORed the delivered pad in; un-XORing
                        // the REFERENCE copy must restore the pattern -
                        // otherwise the pad served is not the original
                        // material (a repeat, shift, or substitution).
                        for (d, o) in data.iter_mut().zip(st.orig[g as usize..(g as usize) + len].iter()) {
                            *d ^= *o;
                        }
                        assert!(
                            data.iter().all(|&b| b == 0xAA),
                            "XOR must consume the original pad bytes (NO-REUSE)"
                        );
                        PadState::record(&mut st.consumed, g, g + len as u64);
                        assert_eq!(s.next_offset(), before + len as u64);
                    }
                    None => {
                        assert!(data.iter().all(|&b| b == 0xAA), "a refused XOR must not touch the data");
                        assert_eq!(s.next_offset(), before, "a refused XOR must not move the pointer");
                    }
                }
            }
            3 => {
                // Halt-and-resync (15 §4): align forward to `aligned`,
                // burn the gap, rebuild from the same delivered pad.
                let next = st.global_next();
                let Some(s) = &mut st.stream else { continue };
                let aligned = match b % 10 {
                    0 => 0,
                    1 => 1,
                    2 => next,
                    3 => next + 1,
                    4 => next + 2,
                    5 => next.saturating_sub(1),
                    6 => st.orig.len() as u64,
                    7 => ((a as u64) * 64) & 0xffff,
                    8 => 1u64 << 32,
                    _ => u64::MAX,
                }
                .min(st.orig.len() as u64);
                if aligned > next {
                    PadState::record(&mut st.burned, next, aligned);
                    let rebuild = st.orig[aligned as usize..].to_vec();
                    st.base = aligned;
                    *s = PadStream::new(current_id(st.generation, 0xE1), rebuild.into_boxed_slice());
                    assert_eq!(s.next_offset(), 0, "rebuilt stream starts at the aligned offset");
                } else {
                    // Rewind: AlreadyInSync - no state change at all.
                }
            }
            4 => {
                // Destroy/supersede: drop the stream; its unconsumed
                // material is erased (software erasure).
                if let Some(mut s) = st.stream.take() {
                    let _ = &mut s; // Drop impl erases
                }
                st.held = None;
            }
            5 => {
                if let Some(slice) = &mut st.held {
                    slice.erase();
                    assert!(slice.bytes.iter().all(|&b| b == 0), "re-erase must keep zeros");
                }
            }
            _ => unreachable!("opcode masked to 0..=5"),
        }
        st.verify();
    }
    st.verify();
});

fn current_id(generation: u64, tag: u8) -> StreamId {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&generation.to_be_bytes());
    id[8] = tag;
    StreamId(id)
}
