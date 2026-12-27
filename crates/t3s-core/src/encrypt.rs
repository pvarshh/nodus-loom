//! The pad-streaming encryptor (09 §2) — line-rate XOR over a delivered pad
//! with monotone offset consumption.
//!
//! The whole "cipher" of t3s: ciphertext = plaintext ⊕ pad at the current
//! offset; the offset advances; the consumed pad is erased behind the
//! pointer. Sequential consumption is simultaneously the forward-secrecy
//! mechanism and the side-channel defense (DD-22): the index is a position,
//! independent of content, so access patterns are content-flat by
//! construction. Zero-reuse enforcement is structural — a consumed block
//! physically cannot be handed out again because it no longer exists in
//! storage.
use crate::pad::PadStream;

/// One direction of an OTP-protected channel over one pad stream.
pub struct OtpCryptor {
    stream: PadStream,
}

impl OtpCryptor {
    pub fn new(stream: PadStream) -> OtpCryptor {
        OtpCryptor { stream }
    }

    /// Encrypt in place at the current offset; the consumed pad is erased.
    /// `None` = pad exhausted (halt-and-resync; supply outage handling is
    /// 09 §2's deep-buffer discipline, above this crate).
    pub fn seal(&mut self, plaintext: &mut [u8]) -> Option<()> {
        self.stream.xor_into(plaintext)
    }

    /// Decrypt in place (XOR is its own inverse at the same offset).
    pub fn open(&mut self, ciphertext: &mut [u8]) -> Option<()> {
        self.stream.xor_into(ciphertext)
    }

    pub fn next_offset(&self) -> u64 {
        self.stream.next_offset()
    }

    pub fn remaining(&self) -> u64 {
        self.stream.remaining()
    }

    pub fn stream_id(&self) -> crate::pad::StreamId {
        self.stream.id()
    }

    /// Direct access for ledgers that need the stream identity + pointer
    /// (09 §3's double-entry reconciliation keys on exactly these).
    pub fn into_stream(self) -> PadStream {
        self.stream
    }

    /// Burn `bytes` of allowance (resync: align forward, destroy the gap —
    /// the burned pad is erased exactly as consumed pad is). The scratch
    /// sink that absorbs the XOR is zeroed afterwards: it would otherwise
    /// hold the burned pad bytes on the stack.
    pub fn skip(&mut self, bytes: u64) -> Option<()> {
        let mut sink = [0u8; 64];
        let mut left = bytes;
        while left > 0 {
            let chunk = left.min(sink.len() as u64) as usize;
            self.stream.xor_into(&mut sink[..chunk])?;
            left -= chunk as u64;
            crate::pad::erase_bytes(&mut sink);
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pad::StreamId;
    use alloc::vec::Vec;

    fn pair(len: usize) -> (OtpCryptor, OtpCryptor) {
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
            .collect();
        let id = StreamId([2; 16]);
        (
            OtpCryptor::new(PadStream::new(id, bytes.clone().into_boxed_slice())),
            OtpCryptor::new(PadStream::new(id, bytes.into_boxed_slice())),
        )
    }

    #[test]
    fn seal_open_roundtrip_and_offset_parity() {
        let (mut a, mut b) = pair(256);
        let msg: Vec<u8> = (0..100).map(|i| (i * 13 + 5) as u8).collect();
        let mut wire = msg.clone();
        a.seal(&mut wire).expect("pad fits");
        let off_after_send = a.next_offset();
        b.open(&mut wire).expect("pad fits");
        assert_eq!(&wire[..], &msg[..]);
        assert_eq!(
            b.next_offset(),
            off_after_send,
            "both pointers move in lockstep"
        );
    }

    #[test]
    fn reuse_is_impossible_by_exhaustion() {
        let (mut a, mut b) = pair(32);
        let mut x = [1u8; 32];
        a.seal(&mut x).expect("fits");
        assert!(
            a.seal(&mut x).is_none(),
            "second seal has no pad left — reuse is structurally impossible"
        );
        // x now holds the ciphertext; the peer's identical pad opens it.
        let mut y = x;
        b.open(&mut y).expect("fits");
        assert_eq!(y, [1u8; 32]);
        assert!(b.open(&mut y).is_none());
    }
}
