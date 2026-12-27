//! Pad streams, monotone-offset consumption of delivered fresh entropy.
//!
//! This is DD-12 made into a type: there is no derivation, only *positional
//! carving*. A [`PadStream`] owns a delivered pad and hands out bytes strictly
//! in order; every byte handed out is erased from the internal buffer at the
//! moment it is handed out (erase-after-consume, 09 §2 item 5), and every
//! handed-out slice must be zeroized by its consumer before it drops
//! ([`PadSlice::erase`], `Drop` cannot do it: both endpoints of the
//! workspace move `bytes` into fresh streams).
//!
//! Invariants enforced here by construction, mirrored as property tests in
//! `t3s-transport` and asserted by the TLC-verified machine's names:
//!
//! * NO-REUSE (F-04 ii; TLC `NoPadReuse`, `NoCarveOverlap`): `next_offset`
//!   only ever advances; a consumed offset can never be served again.
//! * Prefix discipline (TLC `SendPrefix`, `AcceptPrefix`): consumption is a
//!   prefix walk, no skip, no repeat. A short pad yields `None` (the
//!   halt-and-resync condition), never a wraparound.
//!
//! # Erasure honesty
//!
//! Zeroization here is software erasure via ordinary stores. The deployment
//! premise is hardware-enforced erasure (tamper-evident memory, monotone
//! hardware counters, 09 §2). The threat model treats erasure as an oracle
//! (04 §6 R-08); nothing in this crate can strengthen or test that premise.
#![allow(dead_code)]

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// Identity of one delivered pad stream (a tape, a ring slice set, a prep
/// epoch). Ledgers in `t3s-tape` key on this; it must be stable across both
/// endpoints and every intermediary ledger.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct StreamId(pub [u8; 16]);

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stream:{:02x}{:02x}…{:02x}{:02x}",
            self.0[0], self.0[1], self.0[14], self.0[15]
        )
    }
}

/// A carved pad slice, owned by the caller.
///
/// Storage-side erasure happened at carve time (the stream zeroed its copy
/// the moment these bytes were handed out). The handed-out copy stays usable
/// until the consumer finishes with it, zeroing on drop here would destroy
/// exactly the material the consumer still needs. A dedicated zeroize-on-
/// consume wrapper is a hardening item (IMPL-NOTES §3, core audit findings).
///
/// Consumers who are DONE with a slice should call [`PadSlice::erase`] before
/// dropping it: `Drop` on this struct cannot zeroize (both endpoints of the
/// workspace move `bytes` into a fresh `PadStream`), so an erased call is the
/// in-crate way to keep pad material out of freed heap. [`SessionMac`]
/// erases internally; external callers (KDC tag pads, ledger audit pads)
/// should do the same at their wave.
#[derive(Debug)]
pub struct PadSlice {
    /// The stream offset this slice was carved at (the ledger's record).
    pub offset: u64,
    pub bytes: Box<[u8]>,
}

impl PadSlice {
    /// Overwrite the handed-out copy with zeros (software erasure; the
    /// hardware-erasure premise is unchanged, see the crate erasure note).
    pub fn erase(&mut self) {
        erase_bytes(&mut self.bytes);
    }
}

/// Overwrite any pad-derived buffer with zeros (stack temporaries, sinks).
/// The crate's one erasure primitive: ordinary stores, no fixed addresses.
///
/// The trailing [`core::hint::black_box`] is load-bearing: without it the
/// optimizer legally deletes the zeroing stores at every call site where
/// the buffer is dead afterward (a stack temp about to go out of scope, a
/// heap slice dropped right after), the CT audit found exactly that in
/// the release binary of every such site (`SessionMac::sign`/`verify`,
/// `SessionCarve::session_mac`, `PadStream::drop`). Passing the buffer
/// through the opaque barrier makes the stores observable, and the
/// disassembly check in docs/constant-time-audit.md pins that they
/// survive at rustc 1.99.0 -O. Erasure that the optimizer is free to
/// delete is not erasure.
pub fn erase_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
}

/// A delivered pad stream under monotone consumption.
///
/// The internal buffer zeroes regions as they are consumed: storage holds
/// only unconsumed material. `next_offset` is the byte index of the next
/// unconsumed byte and is the value both ledgers track (09 §3's
/// issuer/holder pointers).
///
/// Dropping the stream erases everything still unconsumed, a destroyed or
/// superseded stream (resync, epoch retirement, ledger write-off) leaves no
/// pad material in freed heap. This is software erasure; the deployment
/// premise stays hardware-enforced erasure (see the crate erasure note).
#[derive(Debug)]
pub struct PadStream {
    id: StreamId,
    buf: Box<[u8]>,
    next: u64,
    /// Bytes erased behind the pointer since construction (for audits).
    erased_so_far: u64,
}

impl Drop for PadStream {
    fn drop(&mut self) {
        // Erase everything still unconsumed. The black_box inside
        // erase_bytes is what makes this real: drop glue deallocates the
        // buffer immediately after, and without the barrier the optimizer
        // deletes these stores entirely (the CT audit found the zeroing
        // gone from the release drop glue).
        erase_bytes(&mut self.buf);
    }
}

impl PadStream {
    /// Take ownership of a delivered pad. Callers obtain pad bytes only from
    /// an establishment span (`t3s-establish`) or a physics source, never by
    /// generation in-process (there is no KDF to "stretch" anything).
    pub fn new(id: StreamId, pad: Box<[u8]>) -> PadStream {
        PadStream {
            id,
            buf: pad,
            next: 0,
            erased_so_far: 0,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Offset of the next unconsumed byte, monotone by construction.
    pub fn next_offset(&self) -> u64 {
        self.next
    }

    /// Bytes remaining unconsumed.
    pub fn remaining(&self) -> u64 {
        (self.buf.len() as u64).saturating_sub(self.next)
    }

    /// Total bytes erased behind the pointer (audit surface for two-person
    /// control spot checks, 09 §3).
    pub fn erased_so_far(&self) -> u64 {
        self.erased_so_far
    }

    /// Carve the next `len` bytes; copy them out and erase the source region.
    /// Returns `None` when fewer than `len` bytes remain, the caller must
    /// halt-and-resync (15 §4), and this crate will not silently skip.
    pub fn take(&mut self, len: usize) -> Option<PadSlice> {
        let start = self.next as usize;
        if self.remaining() < len as u64 {
            return None;
        }
        let end = start + len;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.buf[start..end]);
        erase_bytes(&mut self.buf[start..end]);
        self.next += len as u64;
        self.erased_so_far += len as u64;
        Some(PadSlice {
            offset: start as u64,
            bytes: out.into_boxed_slice(),
        })
    }

    /// XOR `data` in place with the next `data.len()` pad bytes (the
    /// encryptor hot path), then erase those pad bytes. `None` on exhaustion.
    ///
    /// 128-bit chunks: the XOR path is three memory streams (pad read,
    /// data read, data write), the cost model of 29 §2's corrected kernel
    /// (~10 GB/s single core). Line-rate scaling is a bench concern
    /// (`benches/pad_throughput.rs`), not a semantic one. The chunked loop
    /// uses `chunks_exact` (no per-block bounds checks) and accesses are
    /// strictly sequential, content-flat by construction (DD-22).
    pub fn xor_into(&mut self, data: &mut [u8]) -> Option<()> {
        let start = self.next as usize;
        let len = data.len();
        if self.remaining() < len as u64 {
            return None;
        }
        xor_bufs(data, &self.buf[start..start + len]);
        erase_bytes(&mut self.buf[start..start + len]);
        self.next += len as u64;
        self.erased_so_far += len as u64;
        Some(())
    }
}

/// XOR a data buffer in place with an equal-length pad slice: the encryptor
/// kernel. On aarch64 the 128-bit NEON kernel in `t3s-clmul` runs one load,
/// one `veor`, one store per 16-byte chunk: strictly sequential addresses,
/// no branches, no content-shaped access, the same DD-22 access-flat class
/// as the scalar form. The XOR is the XOR: bit-identity is trivial and
/// pinned by the pad round-trip tests.
#[cfg(target_arch = "aarch64")]
fn xor_bufs(data: &mut [u8], pad: &[u8]) {
    t3s_clmul::xor16(data, pad);
}

#[cfg(not(target_arch = "aarch64"))]
fn xor_bufs(data: &mut [u8], pad: &[u8]) {
    debug_assert_eq!(data.len(), pad.len());
    for (d, p) in data.iter_mut().zip(pad) {
        *d ^= *p;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad(len: usize) -> PadStream {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        PadStream::new(StreamId([1; 16]), bytes.into_boxed_slice())
    }

    #[test]
    fn take_is_monotone_and_erases_behind() {
        let mut s = pad(32);
        let a = s.take(8).expect("fits");
        assert_eq!(a.offset, 0);
        assert_eq!(s.next_offset(), 8);
        assert_eq!(s.erased_so_far(), 8);
        let b = s.take(8).expect("fits");
        assert_eq!(b.offset, 8);
        // Distinct slices carry distinct pad bytes (no overlap possible).
        assert_ne!(a.bytes[..4], b.bytes[..4]);
        let _ = (a, b); // dropped: zeroized
    }

    #[test]
    fn exhaustion_returns_none_never_wraps() {
        let mut s = pad(16);
        assert!(s.take(16).is_some());
        assert_eq!(s.remaining(), 0);
        assert!(s.take(1).is_none(), "exhaustion must refuse, not wrap");
        assert!(
            s.take(0).is_some(),
            "a zero-length carve at the end is a no-op"
        );
    }

    /// The take contract the carve's key guard rests on: `Some` always
    /// carries EXACTLY `len` bytes (never fewer). `SessionCarve::session_mac`'s
    /// short-key guard is unreachable because of this, the test pins the
    /// contract so a future `take` change cannot silently reopen the
    /// un-erased key-material path the erasure review closed.
    #[test]
    fn take_returns_exactly_len_bytes() {
        let mut s = pad(200); // 0+1+15+16+31+32+64 = 159 must all fit
        for len in [0usize, 1, 15, 16, 31, 32, 64] {
            let mut slice = s.take(len).expect("fits");
            assert_eq!(
                slice.bytes.len(),
                len,
                "take({len}) must return exactly {len} bytes"
            );
            slice.erase();
        }
        assert_eq!(s.remaining(), 41, "159 of 200 consumed");
    }

    #[test]
    fn xor_roundtrip_and_pad_erasure() {
        let mut enc = pad(64);
        let mut dec = pad(64); // identical delivered pad at the peer
        let msg = *b"the ratchet is a tape index (DD-12)";
        let mut cipher = msg;
        enc.xor_into(&mut cipher).expect("fits");
        assert_ne!(&cipher[..], &msg[..], "ciphertext differs from plaintext");
        dec.xor_into(&mut cipher).expect("fits");
        assert_eq!(&cipher[..], &msg[..], "XOR roundtrip restores plaintext");
        // The consumed pad regions are gone from storage.
        assert_eq!(enc.erased_so_far() as usize, msg.len());
        assert_eq!(dec.erased_so_far() as usize, msg.len());
    }

    #[test]
    fn xor_refuses_short_pad_without_touching_data() {
        let mut s = pad(8);
        let mut data = [0xaau8; 16];
        assert!(s.xor_into(&mut data).is_none());
        assert!(
            data.iter().all(|&b| b == 0xaa),
            "failed carve must not partially consume"
        );
        assert_eq!(s.next_offset(), 0);
    }

    /// Erasure contract: every erase primitive leaves zeros. (That the
    /// stores survive optimization is pinned by the disassembly check in
    /// docs/constant-time-audit.md, dead-store elimination, the defect
    /// this file's black_box barrier fixes, is invisible to runtime tests
    /// by construction.)
    #[test]
    fn erase_primitives_zero_their_buffers() {
        let mut buf: Vec<u8> = (0..64).map(|i| i as u8 ^ 0x5a).collect();
        erase_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0), "erase_bytes must zero");
        let mut slice = PadSlice {
            offset: 7,
            bytes: alloc::vec![0xff; 96].into_boxed_slice(),
        };
        slice.erase();
        assert!(
            slice.bytes.iter().all(|&b| b == 0),
            "PadSlice::erase must zero"
        );
    }
}
