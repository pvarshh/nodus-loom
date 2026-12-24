//! t3s-endpoint — the demo endpoint.
//!
//! Establishes a federated-span session through the demo KDC (split
//! delivery: the endpoint recombines K = ⊕ shares that no single KDC
//! holds), prints the session's KSV tag (the 09 §2 item-7 accident check —
//! two endpoints whose KSVs match loaded the same pad stream), then runs the
//! data plane over a direct TCP link: stdin lines go out OTP-protected and
//! MAC'd; received frames are verified and opened.
//!
//! ```text
//! t3s-endpoint --name A --peer B --kdc 127.0.0.1:7600 --listen 7701
//! t3s-endpoint --name B --peer A --kdc 127.0.0.1:7600 --connect 127.0.0.1:7701
//! ```
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use t3s_cli::{arg, msg, recv_msg, send_msg};
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::kdc::{endpoint_receive_share, recombine, EndpointTape, KdcId, MaskedShare};
use t3s_establish::span::ksv_tag;
use t3s_tape::EndpointTag;
use t3s_transport::link;
use t3s_transport::session::{Protection, Session};
use t3s_transport::wire::TIER_FEDERATED;

const MSGS_PER_EPOCH: u32 = 4;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let name = arg(&args, "--name").unwrap_or_else(|| t3s_cli::usage("t3s-endpoint", "--name A --peer B --kdc HOST:PORT (--listen PORT | --connect HOST:PORT)"));
    let peer = arg(&args, "--peer").unwrap_or_else(|| t3s_cli::usage("t3s-endpoint", "--name A --peer B --kdc HOST:PORT (--listen PORT | --connect HOST:PORT)"));
    let kdc_addr = arg(&args, "--kdc").unwrap_or_else(|| "127.0.0.1:7600".to_string());
    let listen_port: Option<u16> = arg(&args, "--listen").and_then(|v| v.parse().ok());
    let connect_addr = arg(&args, "--connect");

    // Control channel to the KDC.
    let mut kdc = TcpStream::connect(&kdc_addr).expect("connect kdc");
    send_msg(&mut kdc, msg::HELLO, name.as_bytes()).expect("hello");
    eprintln!("[{name}] connected to KDC at {kdc_addr}");

    // The --connect side drives establishment (it is the one that knows the
    // data-plane rendezvous is imminent); the --listen side waits for its
    // deliveries. The data listener binds EARLY so the peer can connect the
    // moment its establishment completes (the backlog holds the socket).
    let data_listener = if let Some(port) = listen_port {
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind data listener");
        eprintln!("[{name}] data plane listening on 127.0.0.1:{port}");
        Some(l)
    } else {
        None
    };
    if connect_addr.is_some() {
        let mut establish_payload = Vec::with_capacity(name.len() + peer.len());
        establish_payload.extend_from_slice(name.as_bytes());
        establish_payload.extend_from_slice(peer.as_bytes());
        send_msg(&mut kdc, msg::ESTABLISH, &establish_payload).expect("establish");
    }

    let mut tapes: Vec<EndpointTape> = Vec::new();
    let mut shares: Vec<Vec<u8>> = Vec::new();
    let session_id;
    let mut audit_key: Option<t3s_core::mac::AffineKey> = None;
    loop {
        let (kind, payload) = recv_msg(&mut kdc).expect("kdc message");
        match kind {
            msg::TAPE => {
                let id = KdcId(payload[0..8].try_into().expect("8 bytes"));
                let stream_id = StreamId(payload[8..24].try_into().expect("16 bytes"));
                let bytes: Vec<u8> = payload[24..].to_vec();
                let len = bytes.len();
                tapes.push(EndpointTape::from_delivered(id, stream_id, bytes.into_boxed_slice()));
                eprintln!("[{name}] tape commissioned from KDC node {:?} ({} B)", id.0, len);
            }
            msg::DELIVERY => {
                let from = KdcId(payload[0..8].try_into().expect("8"));
                let stream = StreamId(payload[8..24].try_into().expect("16"));
                let base = u64::from_be_bytes(payload[24..32].try_into().expect("8"));
                let len = u16::from_be_bytes(payload[32..34].try_into().expect("2")) as usize;
                let masked = payload[34..34 + len].to_vec();
                let tag = t3s_core::mac::Tag(payload[34 + len..34 + len + 16].try_into().expect("16"));
                let share = MaskedShare { from, to: ep_tag(&name), stream, base, masked, tag };
                let tape_idx = tapes
                    .iter()
                    .position(|t| t.stream == share.stream)
                    .expect("delivery for an unknown tape");
                let s = endpoint_receive_share(&mut tapes[tape_idx], &share).expect("unmask + verify share");
                shares.push(s);
                eprintln!("[{name}] masked share received and unmasked (tape {})", tape_idx + 1);
            }
            msg::AUDITKEY => {
                // The shared KSV audit key (ceremony-delivered material).
                if payload.len() == 32 {
                    audit_key = Some(t3s_core::mac::AffineKey {
                        a: t3s_core::field::FieldElem::from_be_bytes(payload[0..16].try_into().expect("16")),
                        b: t3s_core::field::FieldElem::from_be_bytes(payload[16..32].try_into().expect("16")),
                    });
                    eprintln!("[{name}] audit key received (KSV verifier armed)");
                }
            }
            msg::ESTABLISHED => {
                session_id = StreamId(payload[..16].try_into().expect("16"));
                break;
            }
            msg::RELAY => {
                // A relayed MAC'd frame (wave-1: the on-wire FINISH). The v0
                // demo confirms sessions via printed KSVs instead.
                eprintln!("[{name}] relayed frame received ({} B) — wave-1 FINISH path", payload.len());
            }
            _ => eprintln!("[{name}] ignoring control message type {kind}"),
        }
    }

    // Recombine: K = ⊕ shares. No KDC held K; the federation's split did
    // its one job.
    let k = recombine(&shares);
    eprintln!("[{name}] session pad recombined ({} B) for session {}", k.len(), session_id);

    // KSV: the accident check (09 §2 item 7) under the shared audit key the
    // ceremony delivered. Matching KSVs mean both ends loaded the same pad
    // stream.
    let audit_key = audit_key.expect("audit key must arrive before ESTABLISHED");
    let ksv = ksv_tag(&k, audit_key);
    eprintln!("[{name}] KSV {}", hex(&ksv.0));

    let layout = CarveLayout::DEFAULT;
    let carve = SessionCarve::carve(PadStream::new(session_id, k.into_boxed_slice()), layout).expect("carve");
    // The --listen side is the session initiator; --connect is the responder.
    let side = if listen_port.is_some() {
        t3s_transport::session::Side::Initiator
    } else {
        t3s_transport::session::Side::Responder
    };
    let session = Session::from_carve(carve, MSGS_PER_EPOCH, TIER_FEDERATED, side).expect("session");
    eprintln!(
        "[{name}] session open (tier federated, {} msgs/epoch) — data plane next",
        MSGS_PER_EPOCH
    );

    // Data plane: direct link to the peer.
    let data: TcpStream = if let Some(l) = data_listener {
        let (s, addr) = l.accept().expect("accept peer");
        eprintln!("[{name}] peer connected from {addr}");
        s
    } else {
        let addr = connect_addr.unwrap_or_else(|| t3s_cli::usage("t3s-endpoint", "--listen PORT or --connect HOST:PORT required"));
        let s = TcpStream::connect(&addr).expect("connect peer");
        eprintln!("[{name}] data plane connected to {addr}");
        s
    };
    let mut reader = data.try_clone().expect("clone");
    let mut writer = data;

    let session = Arc::new(Mutex::new(session));
    let send_session = Arc::clone(&session);
    let sender = std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        for i in 0..2 {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("stdin: {e}");
                    break;
                }
            }
            let text = line.trim_end().as_bytes().to_vec();
            let wire = {
                let mut s = send_session.lock().expect("session");
                s.send_record(&text, Protection::Otp).expect("send")
            };
            link::write_frame(&mut writer, &wire).expect("write");
            let _ = i;
        }
        eprintln!("[sender] done");
    });

    let mut received = 0;
    while received < 2 {
        match link::read_frame(&mut reader) {
            Ok(buf) => {
                let mut s = session.lock().expect("session");
                match s.recv_record(&buf) {
                    Ok(plaintext) => {
                        received += 1;
                        println!("[{peer}] {}", String::from_utf8_lossy(&plaintext));
                    }
                    Err(e) => eprintln!("[{name}] rejected: {e}"),
                }
            }
            Err(e) => {
                eprintln!("[{name}] link closed: {e}");
                break;
            }
        }
    }
    let _ = sender.join();
    eprintln!("[{name}] done — {received} messages received, all MAC-verified and OTP-opened");
}

fn ep_tag(name: &str) -> EndpointTag {
    let mut t = [0u8; 8];
    for (i, &b) in name.as_bytes().iter().take(8).enumerate() {
        t[i] = b;
    }
    EndpointTag(t)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&alloc_format(b));
    }
    s
}

fn alloc_format(b: u8) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::new();
    s.push(HEX[(b >> 4) as usize] as char);
    s.push(HEX[(b & 0x0f) as usize] as char);
    s
}
