//! t3s end-to-end transport bench, the same-Mac comparator harness for the
//! TLS baselines in this directory (tls_bench.go / openssl_bench.c). It
//! drives the REAL record path over TCP loopback: ring-span establish, the
//! positional session carve, OTP seal + WC-MAC sign on send, WC-MAC verify +
//! OTP open + pad-erase on receive, 4-byte length-prefixed link framing  -
//! exactly the path scripts/demo.sh exercises, timed like the TLS echo
//! benches (warm round-trips, then a measured payload echo).
//!
//! Modes:
//!   bulk  N×size payload echoed client→server→client until -total MiB;
//!         prints payload bytes/s for the full echo (both directions on wire)
//!   wire  counts the raw TCP bytes of ONE counted round after a warm round
//!          - the measured per-frame framing overhead (wire v1 math: 4 B link
//!         length prefix + 10 B header + 16 B WC-MAC tag = 30 B per direction)
//!
//! Run (from the workspace root):
//!   cargo bench -p t3s-benches --bench compare_e2e -- --bulk --size 65486 --total 128
//!   cargo bench -p t3s-benches --bench compare_e2e -- --bulk --size 1500 --total 64
//!   cargo bench -p t3s-benches --bench compare_e2e -- --wire --size 65486
//!   cargo bench -p t3s-benches --bench compare_e2e -- --wire --size 1500
//!
//! The oversized CarveLayout is the deployment shape, not the spec default:
//! a real t3s tape carries MiB-GB of pad per session (04 §5's tape model);
//! the 5 KiB DEFAULT carve is the per-epoch ring-span case measured in
//! benches/benches/handshake.rs. Here the pads are sized to the payload the
//! bench pumps, so the measurement is the record path, not pad refill.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use t3s_core::carve::CarveLayout;
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::span::{EstablishmentSpan, RingSpan};
use t3s_tape::EndpointTag;
use t3s_transport::link::{self, FrameBatchReader};
use t3s_transport::session::RecvOutcomeInPlace;
use t3s_transport::wire::{HEADER_LEN, TAG_LEN, TIER_RING};
use t3s_transport::{Protection, Session, Side};

struct CountingTcp {
    inner: std::net::TcpStream,
    n: Arc<AtomicU64>,
    window: Arc<AtomicBool>,
}

impl Read for CountingTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let got = self.inner.read(buf)?;
        if self.window.load(Ordering::Relaxed) && got > 0 {
            self.n.fetch_add(got as u64, Ordering::Relaxed);
        }
        Ok(got)
    }
}

impl Write for CountingTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let put = self.inner.write(buf)?;
        if self.window.load(Ordering::Relaxed) && put > 0 {
            self.n.fetch_add(put as u64, Ordering::Relaxed);
        }
        Ok(put)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

// ReadWrite is blanket-implemented for Read+Write types in t3s-transport,
// so CountingTcp is a ReadWrite automatically.

fn ring_for(layout: CarveLayout) -> (Box<[u8]>, Box<[u8]>) {
    let total = 2 * layout.total();
    // the ring is SHARED material: both endpoints hold IDENTICAL copies
    // (span.rs RingSpan docs), one pattern, two independent buffers
    let pat: Box<[u8]> = (0..total)
        .map(|i| (i.wrapping_mul(7).wrapping_add(31)) as u8)
        .collect();
    (pat.clone(), pat)
}

fn build_pair(layout: CarveLayout, msgs_per_epoch: u32) -> (Session, Session) {
    let (a, b) = ring_for(layout);
    let mut span = RingSpan::new(
        PadStream::new(StreamId([9; 16]), a),
        PadStream::new(StreamId([9; 16]), b),
        layout,
    );
    let (est_a, est_b) = span
        .establish_pair(EndpointTag([1; 8]), EndpointTag([2; 8]))
        .expect("ring establish pair");
    let sa = Session::from_carve(est_a.carve, msgs_per_epoch, TIER_RING, Side::Initiator)
        .expect("initiator session");
    let sb = Session::from_carve(est_b.carve, msgs_per_epoch, TIER_RING, Side::Responder)
        .expect("responder session");
    (sa, sb)
}

fn layout_for(size: usize, warmup_iters: usize, measured_iters: usize) -> (CarveLayout, u32) {
    let frames = warmup_iters + measured_iters;
    // OTP allowance holds BOTH directions positionally (first half = A→B).
    let otp = 2 * frames * size + 4096;
    let tagpad = 32 + frames * TAG_LEN + 64;
    (
        CarveLayout {
            tagpad_send: tagpad,
            tagpad_recv: tagpad,
            otp_allowance: otp,
            prep: 0,
            audit_pad: 1024,
        },
        frames as u32,
    )
}

fn echo_server(
    listener: TcpListener,
    session: Session,
    iters: usize,
    done: std::sync::mpsc::Sender<()>,
) {
    let (mut sock, _addr) = listener.accept().expect("server accept");
    // Methodology parity with the baselines: Go's net.Conn defaults to
    // TCP_NODELAY on BOTH ends, and the OpenSSL harness was tuned the same
    // way (RESE-37's caveat list). Without it the ping-pong stalls on the
    // Nagle+delayed-ACK interaction, load-amplified, order-of-magnitude.
    sock.set_nodelay(true).expect("server nodelay");
    let mut session = session;
    // The two-thread server driver: a reader thread reads BATCHES of
    // pipelined requests while this thread verifies, echoes in place, and
    // answers. The session lives only on this thread (pad order untouched);
    // the reader sees bytes. The receive verifies straight out of the batch
    // buffer (no Frame, no payload copy), the reply re-seals the same buffer
    // in place (no payload copy on the send side either), and the whole
    // batch's replies go out in ONE vectored write.
    let read_half = sock.try_clone().expect("server try_clone");
    let mut pipe = t3s_transport::conn::SessionPipeline::spawn(read_half);
    let mut served = 0;
    while served < iters {
        let mut batch = pipe
            .next_batch()
            .expect("server recv")
            .expect("server link");
        for &(off, len) in &batch.frames {
            match session
                .recv_frame_in_buf(&mut batch.buf[off..off + len])
                .expect("server verify")
            {
                RecvOutcomeInPlace::Data(_) => {}
                other => panic!("server got non-data outcome: {other:?}"),
            }
            session
                .echo_record_in_buf(&mut batch.buf[off..off + len], Protection::Otp)
                .expect("server seal");
        }
        let replies: Vec<&[u8]> = batch
            .frames
            .iter()
            .map(|&(off, len)| &batch.buf[off..off + len])
            .collect();
        link::write_frames(&mut sock, &replies).expect("server send");
        served += batch.len();
    }
    pipe.join();
    // drain until the client closes
    let mut sink = [0u8; 4096];
    while let Ok(got) = sock.read(&mut sink) {
        if got == 0 {
            break;
        }
    }
    let _ = done.send(());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = String::from("bulk");
    let mut size = 1500usize;
    let mut total_mib = 64usize;
    let mut pump_window = 1usize;
    let warmup_iters = 512usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bulk" => mode = "bulk".into(),
            "--wire" => mode = "wire".into(),
            "--size" => {
                i += 1;
                size = args[i].parse().expect("size");
            }
            "--total" => {
                i += 1;
                total_mib = args[i].parse().expect("total");
            }
            "--window" => {
                i += 1;
                pump_window = args[i].parse().expect("window");
            }
            "--bench" => {
                i += 1; // cargo's harness=false filter arg; value follows
            }
            other if other.starts_with("--") => {} // cargo passes --test/--nocapture etc.
            other => panic!("unknown arg {other}"),
        }
        i += 1;
    }
    let max_payload = link::MAX_FRAME - HEADER_LEN - TAG_LEN;
    assert!(
        size <= max_payload,
        "size {} exceeds frame payload cap {}",
        size,
        max_payload
    );

    let measured_iters = match mode.as_str() {
        "wire" => 1,
        _ => total_mib * 1024 * 1024 / size,
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let counter = Arc::new(AtomicU64::new(0));
    let window = Arc::new(AtomicBool::new(false));

    if mode == "wire" {
        // warm round first (writer/allocator settle), then ONE counted round
        let (layout, mpe) = layout_for(size, 2, 1);
        let (sa, sb) = build_pair(layout, mpe);
        let client_sock = tcp_pair(&listener, &counter, &window);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || echo_server(listener, sb, 2, done_tx));
        let mut session = sa;
        let mut sock = client_sock;
        let mut reader = FrameBatchReader::new();
        round(&mut session, &mut reader, &mut sock, size);
        window.store(true, Ordering::Relaxed);
        let before = counter.load(Ordering::Relaxed);
        round(&mut session, &mut reader, &mut sock, size);
        let after = counter.load(Ordering::Relaxed);
        window.store(false, Ordering::Relaxed);
        println!(
            "T3S wire: payload={}B counted-window(both directions)={} framing-overhead-vs-2xpayload=+{} (wire v1 math: 30 B/frame/direction)",
            size,
            after - before,
            (after - before) as i64 - 2 * size as i64
        );
        drop(sock);
        let _ = done_rx.recv_timeout(Duration::from_secs(2));
        return;
    }

    // bulk: one session warmed 512 iters, then the measured pump
    let (layout, mpe) = layout_for(size, warmup_iters, measured_iters);
    let (sa, sb) = build_pair(layout, mpe);
    let client_sock = tcp_pair(&listener, &counter, &window);
    let iters = warmup_iters + measured_iters;
    let (done_tx, _done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || echo_server(listener, sb, iters, done_tx));
    let mut session = sa;
    let mut sock = client_sock;

    let mut reader = FrameBatchReader::new();
    for _ in 0..warmup_iters {
        round(&mut session, &mut reader, &mut sock, size);
    }
    let payload_total = measured_iters as u64 * size as u64;
    let t0 = Instant::now();
    if pump_window <= 1 {
        for _ in 0..measured_iters {
            round(&mut session, &mut reader, &mut sock, size);
        }
    } else {
        // Windowed pump: fill the window, then slide. Each step reads one
        // BATCH of echoes (however many the peer pipelined) and refills the
        // window with just as many sends, so the window depth stays at the
        // pump window while the syscalls amortize across the batch. Same
        // methodology switch as the Go and OpenSSL harnesses (-window).
        let window = pump_window.min(measured_iters);
        let mut sent = window;
        send_only(&mut session, &mut sock, size, window);
        let mut recvd = 0;
        while recvd < measured_iters {
            let k = recv_step(&mut session, &mut reader, &mut sock, size);
            recvd += k;
            if sent < measured_iters {
                let n = k.min(measured_iters - sent);
                send_only(&mut session, &mut sock, size, n);
                sent += n;
            }
        }
    }
    let elapsed = t0.elapsed();
    let rate = payload_total as f64 / elapsed.as_secs_f64();
    println!(
        "T3S bulk size={}B iters={} elapsed={:.3}ms payload-echo-rate={:.3e} B/s ({:.0} MiB/s per direction-equivalent payload)",
        size,
        measured_iters,
        elapsed.as_secs_f64() * 1e3,
        rate,
        rate / 1024.0 / 1024.0
    );
    drop(sock);
}

fn tcp_pair(
    listener: &TcpListener,
    counter: &Arc<AtomicU64>,
    window: &Arc<AtomicBool>,
) -> CountingTcp {
    let sock = std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    sock.set_nodelay(true).expect("nodelay");
    CountingTcp {
        inner: sock,
        n: counter.clone(),
        window: window.clone(),
    }
}

fn send_only(session: &mut Session, sock: &mut CountingTcp, size: usize, n: usize) {
    let payload = vec![0x5au8; size];
    let mut wires: Vec<Vec<u8>> = Vec::with_capacity(n);
    for _ in 0..n {
        wires.push(
            session
                .send_record(&payload, Protection::Otp)
                .expect("seal"),
        );
    }
    let refs: Vec<&[u8]> = wires.iter().map(|w| w.as_slice()).collect();
    link::write_frames(sock, &refs).expect("send");
}

/// Read one batch of echoes and verify every frame of it; returns how many
/// echoes arrived in the batch.
fn recv_step(
    session: &mut Session,
    reader: &mut FrameBatchReader,
    sock: &mut CountingTcp,
    size: usize,
) -> usize {
    let batch = reader.read_batch(sock).expect("recv");
    let mut buf = batch.buf;
    let outcomes = session
        .recv_batch_in_buf(&mut buf, &batch.frames)
        .expect("verify");
    let mut n = 0;
    for o in &outcomes {
        match o {
            RecvOutcomeInPlace::Data(r) => {
                assert_eq!(r.len, size, "echo payload length");
                n += 1;
            }
            other => panic!("non-data outcome: {other:?}"),
        }
    }
    n
}

fn round(
    session: &mut Session,
    reader: &mut FrameBatchReader,
    sock: &mut CountingTcp,
    size: usize,
) {
    let payload = vec![0x5au8; size];
    let wire = session
        .send_record(&payload, Protection::Otp)
        .expect("seal");
    link::send_session_frame(sock, &wire).expect("send");
    assert_eq!(
        recv_step(session, reader, sock, size),
        1,
        "one echo per round"
    );
}
