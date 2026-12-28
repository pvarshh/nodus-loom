//! TCP framing for the localhost demo: 4-byte LE length prefix, then one
//! wire-format frame. Blocking IO, std only, the demo's transport is
//! deliberately dumb; the crypto and the discipline live in the session.
use std::io::{IoSlice, Read, Write};

use crate::wire::{decode_frame, Frame};
use t3s_core::mac::Tag;

/// Errors from the framed link.
#[derive(Debug)]
pub enum LinkError {
    Io(std::io::Error),
    /// The peer closed mid-frame.
    Closed,
    /// A frame larger than the negotiated maximum (DoS guard; the demo
    /// cap is small on purpose).
    FrameTooLarge {
        got: usize,
        max: usize,
    },
    Wire(crate::wire::WireError),
}

impl From<std::io::Error> for LinkError {
    fn from(e: std::io::Error) -> Self {
        LinkError::Io(e)
    }
}

impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LinkError::Io(e) => write!(f, "io: {}", e),
            LinkError::Closed => write!(f, "peer closed mid-frame"),
            LinkError::FrameTooLarge { got, max } => write!(f, "frame {} exceeds cap {}", got, max),
            LinkError::Wire(e) => write!(f, "wire: {}", e),
        }
    }
}

impl std::error::Error for LinkError {}

/// Demo frame cap: 64 KiB, plenty for carve-sized payloads, small enough
/// that a hostile length prefix cannot command memory.
pub const MAX_FRAME: usize = 64 * 1024;

/// Write one length-prefixed frame.
///
/// One syscall in the common case: the 4-byte prefix and the frame body go
/// out in a single vectored write (the kernel gathers them; a platform
/// without vectored IO falls back to sequential partial writes, which the
/// loop absorbs, the bytes on the stream are identical either way).
pub fn write_frame(stream: &mut impl ReadWrite, bytes: &[u8]) -> Result<(), LinkError> {
    if bytes.len() > MAX_FRAME {
        return Err(LinkError::FrameTooLarge {
            got: bytes.len(),
            max: MAX_FRAME,
        });
    }
    let prefix = (bytes.len() as u32).to_le_bytes();
    let mut bufs = [IoSlice::new(&prefix), IoSlice::new(bytes)];
    write_all_vectored(stream, &mut &mut bufs[..])?;
    stream.flush()?;
    Ok(())
}

/// Drain every byte of `bufs` through vectored writes, advancing the
/// slices as they are consumed (write_vectored may write less or, on
/// platforms without gather support, only the first buffer, the loop is
/// the correctness guarantee; the single-syscall shape is the fast path).
fn write_all_vectored<'a>(
    stream: &mut impl ReadWrite,
    bufs: &'a mut &'a mut [IoSlice<'a>],
) -> std::io::Result<()> {
    while !bufs.is_empty() {
        match stream.write_vectored(bufs) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "vectored write made no progress",
                ))
            }
            Ok(mut rest) => {
                while rest > 0 && !bufs.is_empty() {
                    let len = bufs[0].len();
                    if len <= rest {
                        rest -= len;
                        *bufs = &mut bufs[1..];
                    } else {
                        bufs[0].advance(rest);
                        rest = 0;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read one length-prefixed frame.
pub fn read_frame(stream: &mut impl ReadWrite) -> Result<Vec<u8>, LinkError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(LinkError::FrameTooLarge {
            got: len,
            max: MAX_FRAME,
        });
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// The read+write capability the framing needs (TcpStream implements both).
pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Send one session frame over the link.
pub fn send_session_frame(stream: &mut impl ReadWrite, wire_bytes: &[u8]) -> Result<(), LinkError> {
    write_frame(stream, wire_bytes)
}

/// Receive and decode one session frame (returns the frame and its tag for
/// the session's guarded verify, the SESSION decides acceptance, never the
/// link).
pub fn recv_session_frame(stream: &mut impl ReadWrite) -> Result<(Frame, Tag), LinkError> {
    let buf = read_frame(stream)?;
    let (frame, tag) = decode_frame(&buf).map_err(LinkError::Wire)?;
    Ok((frame, tag))
}

/// A stateful frame reader for multi-frame streams: the fix for the
/// coalescing hazard the reverted single-read fast path tripped.
///
/// [`read_frame`] is correct to call repeatedly on a stream whose frames
/// arrive one segment at a time; it is also correct when a peer pipelines,
/// because the two-read form leaves extra bytes in the socket. A naive
/// one-read form is NOT correct there: it consumes the next frame's bytes
/// and silently drops them. This reader owns the overread instead: one read
/// into a max-shape buffer catches coalesced frames, the first frame is
/// served from the head, and the remainder is stashed for the following
/// calls. The frame byte sequence is identical to repeated [`read_frame`]
/// calls under every arrival pattern; the difference is that a coalesced
/// segment costs one syscall instead of one per frame, which is where the
/// pump's receive path spends its time.
pub struct FrameReader {
    pending: Vec<u8>,
    /// Read cursor into `pending`: served frames advance it; the buffer
    /// compacts only at phase boundaries. No per-frame memmove.
    start: usize,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    pub fn new() -> Self {
        FrameReader {
            pending: Vec::new(),
            start: 0,
        }
    }

    /// Bytes stashed from a previous read that out-ran one frame. Empty
    /// between frames in the common case.
    pub fn pending_len(&self) -> usize {
        self.pending.len() - self.start
    }

    fn compact(&mut self) {
        if self.start >= self.pending.len() {
            self.pending.clear();
            self.start = 0;
        } else if self.start > 0 {
            self.pending.drain(..self.start);
            self.start = 0;
        }
    }

    fn parse_stash_len(&mut self) -> Result<usize, LinkError> {
        let head = &self.pending[self.start..self.start + 4];
        let len = u32::from_le_bytes(head.try_into().expect("4-byte prefix")) as usize;
        if len > MAX_FRAME {
            self.pending.clear();
            self.start = 0;
            return Err(LinkError::FrameTooLarge {
                got: len,
                max: MAX_FRAME,
            });
        }
        Ok(len)
    }

    /// Read one length-prefixed frame. Every hot path is a single copy of
    /// the body bytes: a whole frame already in the stash is served from
    /// it; a probe read that caught a whole frame serves straight out of
    /// the read buffer and stashes only the pipelined tail; a split frame
    /// copies its arrived part and pulls the shortfall straight into the
    /// frame buffer. The frame byte sequence is identical to repeated
    /// [`read_frame`] calls under every arrival pattern.
    pub fn read_frame(&mut self, stream: &mut impl ReadWrite) -> Result<Vec<u8>, LinkError> {
        loop {
            let buffered = self.pending_len();
            if buffered >= 4 {
                let len = self.parse_stash_len()?;
                if buffered >= 4 + len {
                    let frame = self.pending[self.start + 4..self.start + 4 + len].to_vec();
                    self.start += 4 + len;
                    return Ok(frame);
                }
                // Split frame with its head in the stash: copy what is
                // there, then pull the shortfall straight into the frame.
                let mut frame = vec![0u8; len];
                let have = buffered - 4;
                frame[..have].copy_from_slice(&self.pending[self.start + 4..self.start + 4 + have]);
                self.start += buffered;
                self.compact();
                stream.read_exact(&mut frame[have..])?;
                return Ok(frame);
            }
            if buffered > 0 {
                // A 1..3 byte prefix fragment: complete it with a tiny read,
                // then the body lands via read_exact. Rare: only under
                // pathological segmentation.
                let mut prefix = [0u8; 4];
                prefix[..buffered]
                    .copy_from_slice(&self.pending[self.start..self.start + buffered]);
                stream.read_exact(&mut prefix[buffered..])?;
                self.start += buffered;
                self.compact();
                let len = u32::from_le_bytes(prefix) as usize;
                if len > MAX_FRAME {
                    return Err(LinkError::FrameTooLarge {
                        got: len,
                        max: MAX_FRAME,
                    });
                }
                let mut frame = vec![0u8; len];
                stream.read_exact(&mut frame)?;
                return Ok(frame);
            }
            // Empty stash: one probe read serves whole frames directly and
            // stashes only a pipelined peer's overread tail.
            let mut chunk = [0u8; 4 + MAX_FRAME];
            let got = loop {
                match stream.read(&mut chunk) {
                    Ok(0) => {
                        return Err(LinkError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "stream closed mid-frame",
                        )));
                    }
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            };
            if got >= 4 {
                let len =
                    u32::from_le_bytes(chunk[..4].try_into().expect("4-byte prefix")) as usize;
                if len > MAX_FRAME {
                    return Err(LinkError::FrameTooLarge {
                        got: len,
                        max: MAX_FRAME,
                    });
                }
                if got >= 4 + len {
                    if got > 4 + len {
                        self.pending.extend_from_slice(&chunk[4 + len..got]);
                    }
                    return Ok(chunk[4..4 + len].to_vec());
                }
                let mut frame = vec![0u8; len];
                let have = got - 4;
                frame[..have].copy_from_slice(&chunk[4..got]);
                stream.read_exact(&mut frame[have..])?;
                return Ok(frame);
            }
            self.pending.extend_from_slice(&chunk[..got]);
        }
    }
}

/// The [`FrameReader`] form of [`recv_session_frame`]: identical decode,
/// one syscall per coalesced segment instead of one per frame.
pub fn recv_session_frame_with(
    reader: &mut FrameReader,
    stream: &mut impl ReadWrite,
) -> Result<(Frame, Tag), LinkError> {
    let buf = reader.read_frame(stream)?;
    let (frame, tag) = decode_frame(&buf).map_err(LinkError::Wire)?;
    Ok((frame, tag))
}
