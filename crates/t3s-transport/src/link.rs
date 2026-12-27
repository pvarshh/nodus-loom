//! TCP framing for the localhost demo: 4-byte LE length prefix, then one
//! wire-format frame. Blocking IO, std only — the demo's transport is
//! deliberately dumb; the crypto and the discipline live in the session.
use std::io::{Read, Write};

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

/// Demo frame cap: 64 KiB — plenty for carve-sized payloads, small enough
/// that a hostile length prefix cannot command memory.
pub const MAX_FRAME: usize = 64 * 1024;

/// Write one length-prefixed frame.
pub fn write_frame(stream: &mut impl ReadWrite, bytes: &[u8]) -> Result<(), LinkError> {
    if bytes.len() > MAX_FRAME {
        return Err(LinkError::FrameTooLarge {
            got: bytes.len(),
            max: MAX_FRAME,
        });
    }
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()?;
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
/// the session's guarded verify — the SESSION decides acceptance, never the
/// link).
pub fn recv_session_frame(stream: &mut impl ReadWrite) -> Result<(Frame, Tag), LinkError> {
    let buf = read_frame(stream)?;
    let (frame, tag) = decode_frame(&buf).map_err(LinkError::Wire)?;
    Ok((frame, tag))
}
