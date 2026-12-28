//! FrameReader semantics: the stash must make coalesced arrivals byte-
//! identical to repeated `read_frame` calls, and the reader must survive
//! every arrival pattern the pump produces (one segment per frame, many
//! frames per segment, frames split across segments, and mixtures).

use std::io::{Read, Write};

use t3s_transport::link::{FrameReader, LinkError, MAX_FRAME};

/// A byte source that hands out at most `chunk` bytes per read call, so the
/// same byte stream can be replayed at any segmentation.
struct Chunky {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl Chunky {
    fn new(data: Vec<u8>, chunk: usize) -> Self {
        Chunky {
            data,
            pos: 0,
            chunk,
        }
    }
}

impl Read for Chunky {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.data.len() - self.pos;
        if remaining == 0 {
            return Ok(0);
        }
        let n = remaining.min(self.chunk).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for Chunky {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn frame_bytes(payload: &[u8]) -> Vec<u8> {
    let mut v = (payload.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(payload);
    v
}

fn expect_frame(reader: &mut FrameReader, stream: &mut Chunky, payload: &[u8]) {
    let got = reader.read_frame(stream).expect("frame");
    assert_eq!(got, payload, "frame payload round-trip");
}

#[test]
fn coalesced_segment_serves_every_frame_in_order() {
    let a = b"alpha".as_slice();
    let b = b"beta beta".as_slice();
    let wire = [frame_bytes(a), frame_bytes(b)].concat();
    // One read hands the whole segment over: the reader must serve frame a
    // from the head and stash b's bytes for the next call.
    let mut s = Chunky::new(wire.clone(), usize::MAX);
    let mut r = FrameReader::new();
    expect_frame(&mut r, &mut s, a);
    expect_frame(&mut r, &mut s, b);
}

#[test]
fn split_frames_reassemble_across_reads() {
    let a = b"gamma".as_slice();
    let wire = frame_bytes(a);
    for chunk in [1usize, 3, 7] {
        let mut s = Chunky::new(wire.clone(), chunk);
        let mut r = FrameReader::new();
        expect_frame(&mut r, &mut s, a);
    }
}

#[test]
fn mixed_arrival_patterns_match_repeated_read_frame() {
    let a = b"one".as_slice();
    let b = b"two".as_slice();
    let c = b"three".as_slice();
    let wire = [frame_bytes(a), frame_bytes(b), frame_bytes(c)].concat();
    for chunk in [usize::MAX, 4, 9, 40] {
        let mut s = Chunky::new(wire.clone(), chunk);
        let mut r = FrameReader::new();
        expect_frame(&mut r, &mut s, a);
        expect_frame(&mut r, &mut s, b);
        expect_frame(&mut r, &mut s, c);
        let e = r.read_frame(&mut s).unwrap_err();
        assert!(
            matches!(e, LinkError::Io(_)),
            "clean close is an Io error, got {e:?}"
        );
    }
}

#[test]
fn oversized_prefix_is_rejected_and_not_served() {
    let mut wire = (u32::MAX).to_le_bytes().to_vec();
    wire.extend_from_slice(&[0u8; 16]);
    let mut s = Chunky::new(wire, usize::MAX);
    let mut r = FrameReader::new();
    let e = r.read_frame(&mut s).unwrap_err();
    assert!(matches!(e, LinkError::FrameTooLarge { .. }), "got {e:?}");
}

#[test]
fn max_frame_round_trips_exactly() {
    let payload = vec![0x7du8; MAX_FRAME];
    let wire = frame_bytes(&payload);
    let mut s = Chunky::new(wire, 65536);
    let mut r = FrameReader::new();
    expect_frame(&mut r, &mut s, &payload);
}

#[test]
fn stash_drains_between_frames() {
    let a = b"x".as_slice();
    let b = b"yy".as_slice();
    let wire = [frame_bytes(a), frame_bytes(b)].concat();
    let mut s = Chunky::new(wire, usize::MAX);
    let mut r = FrameReader::new();
    expect_frame(&mut r, &mut s, a);
    assert_eq!(
        r.pending_len(),
        frame_bytes(b).len(),
        "the coalesced tail waits in the stash"
    );
    expect_frame(&mut r, &mut s, b);
    assert_eq!(
        r.pending_len(),
        0,
        "the stash drains once the last frame is served"
    );
}
