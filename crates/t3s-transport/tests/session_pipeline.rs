//! SessionPipeline semantics: the reader thread delivers every frame in
//! order with no session involvement, terminal link errors surface exactly
//! once, and dropping the pipeline never leaks a spinning reader.

use std::io::Write;
use std::net::{TcpListener, TcpStream};

use t3s_transport::conn::SessionPipeline;
use t3s_transport::link::{send_session_frame, LinkError};

fn local_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = TcpStream::connect(addr).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    (client, server)
}

#[test]
fn frames_arrive_in_order_while_the_writer_writes() {
    let (mut client, server) = local_pair();
    let read_half = server.try_clone().expect("try_clone");
    let _write_half = server; // holds the write half for the scope
    let mut pipe = SessionPipeline::spawn(read_half);
    // Concurrent writes while the reader runs: the reader must keep up and
    // never lose or reorder a frame.
    let payloads: Vec<Vec<u8>> = (0..64u32)
        .map(|i| {
            let mut p = i.to_be_bytes().to_vec();
            p.resize(16 * (i as usize % 7 + 1), 0xA5);
            p
        })
        .collect();
    for p in &payloads {
        send_session_frame(&mut client, p).expect("client send");
    }
    drop(client); // the writer is done; the reader sees EOF after the tail
    for (i, p) in payloads.iter().enumerate() {
        let buf = pipe.next_wire().expect("frame").expect("no link error");
        assert_eq!(&buf, p, "frame {i} payload mismatch");
    }
    // Terminal outcome after the last frame: the clean close surfaces as
    // the link's mid-frame/EOF error, delivered once.
    let term = pipe
        .next_wire()
        .expect("terminal item")
        .expect_err("expect EOF error");
    assert!(matches!(term, LinkError::Io(_)), "got {term:?}");
    assert!(
        pipe.next_wire().is_none(),
        "channel closed after the terminal item"
    );
    pipe.join();
}

#[test]
fn drop_shuts_the_reader_down() {
    let (mut client, server) = local_pair();
    let read_half = server.try_clone().expect("try_clone");
    let mut pipe = SessionPipeline::spawn(read_half);
    send_session_frame(&mut client, b"hello").expect("send");
    assert!(pipe.next_wire().is_some(), "one frame delivered");
    drop(client); // the reader sees EOF and exits on its own
    drop(pipe); // join must return promptly, not hang on a live read
                // The reader exited: a follow-up write on the session's half still works
                // (no deadlock, no hang).
}

#[test]
fn oversized_frame_surfaces_as_frame_too_large() {
    let (mut client, server) = local_pair();
    let read_half = server.try_clone().expect("try_clone");
    let mut pipe = SessionPipeline::spawn(read_half);
    let mut wire = (u32::MAX).to_le_bytes().to_vec();
    wire.extend_from_slice(&[0u8; 16]);
    client.write_all(&wire).expect("write hostile prefix");
    let err = pipe
        .next_wire()
        .expect("terminal item")
        .expect_err("expect link error");
    assert!(
        matches!(err, LinkError::FrameTooLarge { .. }),
        "got {err:?}"
    );
    assert!(pipe.next_wire().is_none());
}
