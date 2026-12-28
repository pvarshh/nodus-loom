//! The SessionPipeline queue bound, as a regression: the reader-to-session
//! handoff is a BOUNDED channel, so with the session thread consuming
//! nothing the peer's writes cannot drain megabytes per millisecond into
//! the queue. The reader blocks at the queue cap, the socket fills, and
//! TCP backpressure stops the peer's writer (the one-thread design's
//! property, restored). The unbounded-channel form this test replaced
//! completed 24 MB of writes in single-digit milliseconds with zero
//! consumption; the bound makes that impossible.
//!
//! Bound arithmetic: the queue holds 32 frames; the wire's frame cap is
//! 64 KiB, so the queue holds at most 2 MiB before the reader blocks; the
//! kernel's loopback receive buffers are far smaller than the 24 MB the
//! writer attempts here.

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use t3s_transport::conn::SessionPipeline;

fn socketpair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let addr = l.local_addr().expect("addr");
    let client = TcpStream::connect(addr).expect("connect");
    let (server, _) = l.accept().expect("accept");
    (client, server)
}

#[test]
fn the_pipeline_queue_bounds_an_unconsumed_peer() {
    // One max-shape wire frame prefix (64 KiB payload class).
    let mut frame = (64 * 1024usize).to_le_bytes().to_vec();
    frame.extend(std::iter::repeat_n(0xA5u8, 64 * 1024));
    let mut prefixed = ((frame.len()) as u32).to_le_bytes().to_vec();
    prefixed.extend_from_slice(&frame);

    let (mut w, r) = socketpair();
    let _pipeline = SessionPipeline::spawn(r);
    // Deliberately never call next_wire: the session thread consumes
    // nothing for the whole test.

    // 400 frames is ~26 MB: far past the 2 MiB queue plus any loopback
    // socket buffer. With the bound, the writer must stall; give it a
    // generous write timeout and assert it did NOT complete.
    w.set_write_timeout(Some(Duration::from_secs(3)))
        .expect("set write timeout");
    let started = Instant::now();
    let mut landed = 0usize;
    let mut stalled = false;
    for _ in 0..400u32 {
        match w.write_all(&prefixed) {
            Ok(()) => landed += 1,
            Err(_) => {
                stalled = true;
                break;
            }
        }
    }
    let elapsed = started.elapsed();
    assert!(
        stalled || landed < 400,
        "the peer wrote all 400 frames (~26 MB) with zero consumption in \
         {elapsed:?}: the queue is unbounded again"
    );
    // The stall came well before the 26 MB attempt: whatever the split
    // between the 2 MiB queue cap and the kernel's socket buffers on this
    // host, the bound holds and the peer cannot outrun the consumer.
}
