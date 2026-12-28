// Copyright 2026 Pranav Varshney
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Additional terms apply: use for or on behalf of AI systems, including
// ingestion into AI training corpora, is prohibited. See the LICENSE file.

//! t3s-endpoint, the demo endpoint.
//!
//! Establishes a federated-span session through the demo KDC(s) (split
//! delivery: the endpoint recombines K = ⊕ shares that no single KDC
//! holds), prints the session's KSV tag (the 09 §2 item-7 accident check
//! two endpoints whose KSVs match loaded the same pad stream), then runs
//! the data plane over a direct TCP link: stdin lines go out OTP-protected
//! and MAC'd; received frames are verified and opened.
//!
//! ```text
//! t3s-endpoint --name A --peer B --kdc 127.0.0.1:7600 --listen 7701
//! t3s-endpoint --name B --peer A --kdc 127.0.0.1:7600 --connect 127.0.0.1:7701
//! ```
//!
//! Federation: pass `--kdc` once per KDC process, every node ships its
//! own tape and masked share; the first is the coordinator (it confirms
//! with AUDITKEY + ESTABLISHED).
//!
//! Data plane: stdin lines until EOF (cap `--max-lines`), epochs advance
//! per direction at the window boundary; the literal line `BYE` closes the
//! sender's half gracefully.
//!
//! Demo loss drill (`--demo-drop-frame K --demo-break-after-reads N`,
//! labeled demo-only): the receiver swallows inbound frame K (simulated
//! wire loss, nothing accepted, nothing burned on the receive side),
//! then breaks the link after N inbound reads. Reconnection runs the
//! transport's resync exchange, the receiver aligns FORWARD from the
//! peer's ledger state, burning the gap; traffic resumes punctually.
#![forbid(unsafe_code)]
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use t3s_cli::{arg, arg_multi, msg, persist, recv_msg, send_msg, SharePool};
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::mac::ct_eq;
use t3s_core::pad::{erase_bytes, PadStream, StreamId};
use t3s_establish::kdc::{
    endpoint_receive_share, recombine, EndpointTape, KdcId, MaskedShare, TAPE_KEY_BYTES,
    TAPE_REQ_REGION,
};
use t3s_establish::span::ksv_tag;
use t3s_tape::EndpointTag;
use t3s_transport::conn::{dispatch_buffer, reconnect, send_data, Budgets, ConnError, ConnEvent};
use t3s_transport::link::read_frame;
use t3s_transport::session::{Protection, Session, Side};
use t3s_transport::wire::TIER_FEDERATED;

const MSGS_PER_EPOCH: u32 = 4;
/// Demo cap on establishment polling (one poll round per 100 ms).
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(15);
/// Reconnect dial-retry cap before declaring the peer gone.
const RECONNECT_TRIES: u32 = 40;
/// Receiver read timeout (lets it notice generation changes).
const READ_TIMEOUT: Duration = Duration::from_millis(500);

/// The data plane's shared handles. Lock order everywhere:
/// `session` → `budgets` → `outbound`.
struct DataPlane {
    name: String,
    session: Arc<Mutex<Session>>,
    budgets: Arc<Mutex<Budgets>>,
    outbound: Arc<Mutex<TcpStream>>,
    listener: Option<Arc<TcpListener>>,
    connect_addr: Option<String>,
    recon: Arc<(Mutex<Recon>, Condvar)>,
    sender_done: Arc<AtomicBool>,
    receiver_done: Arc<AtomicBool>,
}

struct Recon {
    in_progress: bool,
    generation: u64,
}

impl DataPlane {
    fn my_gen(&self) -> u64 {
        self.recon.0.lock().expect("recon").generation
    }

    fn refresh_reader(&self) -> TcpStream {
        self.outbound
            .lock()
            .expect("outbound")
            .try_clone()
            .expect("clone reader")
    }

    /// One send attempt through the shared plane.
    fn send(&self, payload: &[u8]) -> Result<(), ConnError> {
        let mut s = self.session.lock().expect("session");
        let mut out = self.outbound.lock().expect("outbound");
        send_data(&mut s, &mut *out, payload, Protection::Otp)
    }

    fn shut_link(&self) {
        let out = self.outbound.lock().expect("outbound");
        let _ = out.shutdown(Shutdown::Both);
    }
}

/// The reconnect driver. `None` = someone else already reconnected (the
/// caller just refreshes its reader); `Some(Err)` = the peer never came
/// back; `Some(Ok)` = this thread ran the resync exchange.
fn dp_reconnect(
    dp: &DataPlane,
    my_gen: u64,
) -> Option<Result<t3s_transport::ResyncReport, String>> {
    let (lock, cv) = &*dp.recon;
    let mut st = lock.lock().expect("recon");
    loop {
        if st.generation > my_gen {
            return None; // already fresh; refresh only
        }
        if !st.in_progress {
            st.in_progress = true;
            break;
        }
        let (g, _) = cv
            .wait_timeout(st, Duration::from_millis(100))
            .expect("recon cv");
        st = g;
        if st.generation > my_gen {
            return None;
        }
    }
    drop(st);
    // Establish OUTSIDE every lock (accept/connect can block), then resync
    // under the session+budgets locks, then swap the outbound LAST (lock
    // order: session → budgets → outbound).
    let established = (|| -> Result<TcpStream, String> {
        if let Some(l) = &dp.listener {
            let (s, who) = l.accept().map_err(|e| e.to_string())?;
            eprintln!("[{}] reconnected: accepted peer at {who}", dp.name);
            Ok(s)
        } else {
            let addr = dp.connect_addr.as_ref().ok_or("no reconnect role")?;
            for _ in 0..RECONNECT_TRIES {
                match TcpStream::connect(addr) {
                    Ok(s) => {
                        eprintln!("[{}] reconnected: dialed {addr}", dp.name);
                        return Ok(s);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
            Err(format!("peer at {addr} never returned"))
        }
    })();
    let res = match established {
        Err(e) => Err(e),
        Ok(new_stream) => {
            let report = {
                let mut s = dp.session.lock().expect("session");
                let mut bud = dp.budgets.lock().expect("budgets");
                reconnect(
                    &mut s,
                    &mut bud,
                    &mut new_stream.try_clone().expect("clone"),
                )
            };
            *dp.outbound.lock().expect("outbound") = new_stream;
            match report {
                Ok(r) => {
                    eprintln!("[{}] resync from ledger state: {r}", dp.name);
                    Ok(r)
                }
                Err(e) => {
                    eprintln!("[{}] resync failed: {e}", dp.name);
                    Err(e.to_string())
                }
            }
        }
    };
    let mut st = lock.lock().expect("recon");
    st.in_progress = false;
    st.generation += 1;
    drop(st);
    cv.notify_all();
    Some(res)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || {
        t3s_cli::usage(
            "t3s-endpoint",
            "--name A --peer B --kdc HOST:PORT [--kdc HOST:PORT]... (--listen PORT | --connect HOST:PORT) [--max-lines N] [--state-dir DIR] [--demo-drop-frame K --demo-break-after-reads N]",
        )
    };
    t3s_cli::check_flags(
        "t3s-endpoint",
        &args,
        &[
            "--name", "--peer", "--kdc", "--listen", "--connect", "--max-lines",
            "--state-dir", "--demo-drop-frame", "--demo-break-after-reads",
        ],
        "--name A --peer B --kdc HOST:PORT [--kdc HOST:PORT]... (--listen PORT | --connect HOST:PORT) [--max-lines N] [--state-dir DIR] [--demo-drop-frame K --demo-break-after-reads N]",
    );
    let name = arg(&args, "--name").unwrap_or_else(|| usage());
    let peer = arg(&args, "--peer").unwrap_or_else(|| usage());
    let kdcs = arg_multi(&args, "--kdc");
    if kdcs.is_empty() {
        eprintln!("at least one --kdc is required");
        usage();
    }
    let listen_port: Option<u16> = arg(&args, "--listen").and_then(|v| v.parse().ok());
    let connect_addr = arg(&args, "--connect");
    let max_lines: usize = arg(&args, "--max-lines")
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let state_dir = arg(&args, "--state-dir").map(PathBuf::from);
    let drop_frame: Option<usize> = arg(&args, "--demo-drop-frame").and_then(|v| v.parse().ok());
    let break_after: Option<usize> =
        arg(&args, "--demo-break-after-reads").and_then(|v| v.parse().ok());
    if drop_frame.is_some() || break_after.is_some() {
        eprintln!(
            "[{name}] DEMO LOSS DRILL ARMED (drop frame {drop_frame:?}, break after {break_after:?} reads), demo-only flags",
        );
    }

    // ---- control channels to every KDC process ------------------------
    let mut kdc_conns: Vec<TcpStream> = Vec::new();
    for addr in &kdcs {
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect kdc {addr}: {e}"));
        send_msg(&mut s, msg::HELLO, name.as_bytes()).expect("hello");
        kdc_conns.push(s);
    }
    eprintln!("[{name}] connected to {} KDC process(es)", kdcs.len());

    // The data listener binds EARLY so the peer can connect the moment its
    // establishment completes (the backlog holds the socket).
    let data_listener: Option<Arc<TcpListener>> = listen_port.map(|port| {
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind data listener");
        eprintln!("[{name}] data plane listening on 127.0.0.1:{port}");
        Arc::new(l)
    });
    if connect_addr.is_some() {
        // Broadcast: every KDC process holding a persisted record for this
        // pair replays it; the coordinator (first in the list) drives a
        // fresh one when nobody does.
        let mut establish_payload = Vec::with_capacity(name.len() + peer.len());
        establish_payload.extend_from_slice(name.as_bytes());
        establish_payload.extend_from_slice(peer.as_bytes());
        for s in &mut kdc_conns {
            send_msg(s, msg::ESTABLISH, &establish_payload).expect("establish");
        }
    }

    // ---- persisted tapes (if any) --------------------------------------
    let mut tapes: Vec<EndpointTape> = Vec::new();
    let mut tape_states: Vec<persist::TapeState> = Vec::new();
    // The establishment's share pool: one contribution per active tape, the
    // duplicate and stale deliveries that XOR-cancellation attacks ride on
    // are ignored here instead of being pooled (see SharePool's docs).
    let mut pool = SharePool::new(CarveLayout::DEFAULT.total());
    if let Some(dir) = &state_dir {
        match persist::read_endpoint_state(dir) {
            Ok(Some(states)) => {
                for st in states {
                    let mut bytes =
                        persist::read_tape_bytes(dir, &st.stream).expect("tape bytes file");
                    // Rebuild: burn the live stream forward to the recorded
                    // pointer, replay the holder ledger over the recorded
                    // delivery ranges in order (fork-freedom: the replay of
                    // a prefix is a valid earlier state).
                    let mut live = PadStream::new(st.stream, bytes.clone().into_boxed_slice());
                    while live.next_offset() < st.consumed {
                        let take = (st.consumed - live.next_offset()).min(256) as usize;
                        live.take(take).expect("burn forward within the tape");
                    }
                    let mut tape = EndpointTape::from_delivered(
                        KdcId(st.kdc),
                        st.stream,
                        bytes.clone().into_boxed_slice(),
                    );
                    // Loader hygiene (the erasure audit's courier duty): both working
                    // copies are clones now, zero the loader's copy. The
                    // PERSISTED file is the ledger of record and stays.
                    erase_bytes(&mut bytes);
                    for d in &st.deliveries {
                        let range = t3s_tape::ByteRange::new(d.base - 16, 16 + d.len as u64);
                        tape.ledger
                            .receive(range, d.from, 1)
                            .expect("ledger replay receive");
                        tape.ledger.consume(range).expect("ledger replay consume");
                    }
                    tape.ledger
                        .check_conservation()
                        .expect("replayed ledger conserves");
                    eprintln!(
                        "[{name}] tape {} reloaded from {} ({} B consumed, {} delivery ranges replayed)",
                        persist::hex(&st.stream.0),
                        dir.display(),
                        st.consumed,
                        st.deliveries.len()
                    );
                    tapes.push(tape);
                    pool.note_tape(KdcId(st.kdc), st.stream);
                    tape_states.push(st);
                }
            }
            Ok(None) => {}
            Err(e) => panic!("state dir unreadable: {e}"),
        }
    }

    // ---- establishment --------------------------------------------------
    let mut audit_key: Option<t3s_core::mac::AffineKey> = None;
    let mut established: Option<(StreamId, usize)> = None;
    let deadline = std::time::Instant::now() + ESTABLISH_TIMEOUT;
    for s in &kdc_conns {
        s.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("read timeout");
    }
    while established.is_none() || !pool.complete(established.unwrap().1) {
        if std::time::Instant::now() > deadline {
            panic!("establishment timed out");
        }
        for s in &mut kdc_conns {
            let (kind, payload) = match recv_msg(s) {
                Ok(x) => x,
                Err(e) if is_would_block(&e) => continue,
                Err(e) => panic!("kdc message: {e}"),
            };
            match kind {
                msg::TAPE => {
                    if payload.len() < 24 {
                        eprintln!("[{name}] malformed TAPE, ignored");
                        continue;
                    }
                    let id = KdcId(payload[0..8].try_into().expect("8 bytes"));
                    let stream_id = StreamId(payload[8..24].try_into().expect("16 bytes"));
                    let bytes: Vec<u8> = payload[24..].to_vec();
                    if tape_states.iter().any(|t| t.stream == stream_id) {
                        // Idempotent replay: the persisted bytes must match
                        // (constant-compare: tape bytes are secret; the erasure
                        // audit's CT-2 discipline applied to the CLI path).
                        if let Some(dir) = &state_dir {
                            let old =
                                persist::read_tape_bytes(dir, &stream_id).expect("persisted tape");
                            if !ct_eq(&old, &bytes) {
                                panic!(
                                    "tape {} re-delivered with different bytes",
                                    persist::hex(&stream_id.0)
                                );
                            }
                        }
                        eprintln!(
                            "[{name}] tape {} already held, replay accepted",
                            persist::hex(&stream_id.0)
                        );
                        continue;
                    }
                    let len = bytes.len();
                    if let Some(dir) = &state_dir {
                        persist::write_tape_bytes(dir, &stream_id, &bytes)
                            .expect("persist tape bytes");
                    }
                    tapes.push(EndpointTape::from_delivered(
                        id,
                        stream_id,
                        bytes.into_boxed_slice(),
                    ));
                    tape_states.push(persist::TapeState {
                        stream: stream_id,
                        kdc: id.0,
                        consumed: 0,
                        deliveries: Vec::new(),
                    });
                    pool.note_tape(id, stream_id);
                    save_endpoint_state(&state_dir, &tape_states);
                    eprintln!(
                        "[{name}] tape commissioned from KDC node {:?} ({len} B)",
                        id.0
                    );
                }
                msg::DELIVERY => {
                    let Some(share) = parse_delivery(&payload, &name) else {
                        eprintln!("[{name}] malformed DELIVERY, ignored");
                        continue;
                    };
                    let Some(tape_idx) = tapes.iter().position(|t| t.stream == share.stream) else {
                        // A delivery for a tape this endpoint does not hold:
                        // an unknown stream, or a stale frame from another
                        // commission. Refuse without touching anything; the
                        // old code panicked here, which turned one hostile
                        // or stale frame into a process kill.
                        eprintln!("[{name}] delivery for an unheld tape, ignored");
                        continue;
                    };
                    // The delivery's LEDGER range starts at its tag pad
                    // (base points at the masked body, 16 bytes in).
                    let range_start = share.base - 16;
                    let expected = tape_states[tape_idx].consumed;
                    if range_start == expected {
                        // Fresh delivery at the ledger's pointer (punctual).
                        match endpoint_receive_share(&mut tapes[tape_idx], &share) {
                            Ok(s) => {
                                let outcome = pool.offer(share.stream, share.base, s);
                                eprintln!(
                                    "[{name}] masked share received and unmasked (tape {}, now {} B consumed, {outcome:?})",
                                    tape_idx + 1,
                                    tapes[tape_idx].delivery_pads.next_offset(),
                                );
                            }
                            Err(e) => {
                                // Refused, not crashed: a failed tag or a
                                // refused ledger event must not kill the
                                // process. The verify consumed its pads
                                // either way (pad parity is an invariant),
                                // so the persisted pointer follows the
                                // tape's true pointer and the stride is
                                // recorded like any other consumed range.
                                eprintln!(
                                    "[{name}] delivery refused ({e}), stride consumed, nothing pooled",
                                );
                            }
                        }
                        tape_states[tape_idx].consumed =
                            tapes[tape_idx].delivery_pads.next_offset();
                        tape_states[tape_idx]
                            .deliveries
                            .push(persist::RecordedDelivery {
                                from: EndpointTag(share.from.0),
                                base: share.base,
                                len: share.masked.len() as u16,
                            });
                        save_endpoint_state(&state_dir, &tape_states);
                    } else if range_start + 16 + share.masked.len() as u64 <= expected {
                        // Replayed delivery (post-restart): verify against
                        // the PERSISTED bytes (the live stream erased them)
                        // and unmask from the same source. No ledger event:
                        // the rebuilt ledger already replayed this range.
                        // The pool's duplicate rule is what makes leaving
                        // this path armed safe: a replayed copy of a
                        // delivery that already contributed is ignored,
                        // never pooled twice, so a duplicated frame cannot
                        // XOR-cancel its share out of the recombination.
                        let Some(dir) = state_dir.as_ref() else {
                            eprintln!("[{name}] replayed delivery refused, no state dir to verify it against");
                            continue;
                        };
                        let Ok(raw) = persist::read_tape_bytes(dir, &share.stream) else {
                            eprintln!(
                                "[{name}] replayed delivery refused, no persisted tape bytes"
                            );
                            continue;
                        };
                        let start = (share.base - 16) as usize;
                        if start + 16 + share.masked.len() > raw.len() {
                            eprintln!(
                                "[{name}] replayed delivery refused, range past the persisted tape"
                            );
                            continue;
                        }
                        // The persisted bytes are the full commission
                        // envelope: the affine key head, then the req
                        // region, then the delivery region the bases are
                        // local to. The old code read the tag pad at the
                        // region-local offset straight out of the envelope,
                        // which lands in the key head: every replayed
                        // delivery failed its tag and a restart could never
                        // recover (the restart drill caught it live).
                        let region_start = TAPE_KEY_BYTES + TAPE_REQ_REGION;
                        let pad_start = region_start + start;
                        let pad: [u8; 16] = raw[pad_start..pad_start + 16].try_into().expect("16");
                        let body = &raw[pad_start + 16..pad_start + 16 + share.masked.len()];
                        let mut mac_input = Vec::with_capacity(16 + 8 + 8 + share.masked.len());
                        mac_input.extend_from_slice(&share.stream.0);
                        mac_input.extend_from_slice(&share.base.to_be_bytes());
                        mac_input.extend_from_slice(&(share.masked.len() as u64).to_be_bytes());
                        mac_input.extend_from_slice(&share.masked);
                        let blocks = t3s_core::mac::message_blocks(&mac_input);
                        let key = tapes[tape_idx].tag_key();
                        if !key.verify_folded(&blocks, t3s_core::mac::Tag(pad), &share.tag) {
                            eprintln!(
                                "[{name}] replayed delivery at base {} failed its tag, ignored",
                                share.base
                            );
                            continue;
                        }
                        let unmasked: Vec<u8> = share
                            .masked
                            .iter()
                            .zip(body.iter())
                            .map(|(m, p)| m ^ p)
                            .collect();
                        let outcome = pool.offer(share.stream, share.base, unmasked);
                        eprintln!(
                            "[{name}] replayed share at range start {} re-derived from persisted tape bytes ({outcome:?})",
                            range_start
                        );
                    } else {
                        // Neither punctual nor a replay: a gap. Refuse and
                        // keep running; the old code panicked here.
                        eprintln!(
                            "[{name}] delivery at range start {} is neither punctual ({expected}) nor a replay, refused",
                            range_start
                        );
                    }
                }
                msg::AUDITKEY => {
                    if payload.len() == 32 && audit_key.is_none() {
                        audit_key = Some(t3s_core::mac::AffineKey {
                            a: t3s_core::field::FieldElem::from_be_bytes(
                                payload[0..16].try_into().expect("16"),
                            ),
                            b: t3s_core::field::FieldElem::from_be_bytes(
                                payload[16..32].try_into().expect("16"),
                            ),
                        });
                        eprintln!("[{name}] audit key received (KSV verifier armed)");
                    }
                }
                msg::ESTABLISHED => {
                    if payload.len() < 16 {
                        eprintln!("[{name}] malformed ESTABLISHED, ignored");
                        continue;
                    }
                    let session_id = StreamId(payload[..16].try_into().expect("16"));
                    let members = *payload.get(16).unwrap_or(&3) as usize;
                    established = Some((session_id, members));
                    eprintln!(
                        "[{name}] establishment confirmed (session {}, {members} member(s))",
                        persist::hex(&session_id.0)
                    );
                }
                msg::RELAY => eprintln!(
                    "[{name}] relayed frame ({} B) (demo FINISH relay path)",
                    payload.len()
                ),
                other => eprintln!("[{name}] ignoring control message type {other}"),
            }
        }
    }
    let (session_id, _members) = established.unwrap();

    // Recombine: K = ⊕ shares. No KDC held K; the federation's split did
    // its one job. The pool guarantees exactly one contribution per active
    // tape and the declared member count, so the recombination input has
    // the honest shape.
    let k = recombine(&pool.shares());
    // Constant-flow over the pad: fold every byte into one accumulator, a
    // single branch on the refusal decision (public), never an early exit
    // that leaks where the first nonzero pad byte sits.
    let any_nonzero = k.iter().fold(0u8, |acc, &b| acc | b);
    if any_nonzero == 0 {
        panic!(
            "recombined session pad is all zeros: a cancelled or otherwise poisoned share set, refusing to establish"
        );
    }
    eprintln!(
        "[{name}] session pad recombined ({} B) for session {}",
        k.len(),
        persist::hex(&session_id.0)
    );

    // KSV: the accident check (09 §2 item 7) under the shared audit key the
    // ceremony delivered. Matching KSVs mean both ends loaded the same pad
    // stream. DEMO-ONLY (symbolic-audit F-1): a KSV is forgeable by reflection and
    // binds no peer participation, never a production confirmation; the
    // authenticated establishment is the FINISH exchange.
    let audit_key = audit_key.expect("audit key must arrive before ESTABLISHED");
    let ksv = ksv_tag(&k, audit_key);
    eprintln!(
        "[{name}] KSV {} (demo-only accident check, not an adversarial confirmation)",
        persist::hex(&ksv.0)
    );

    let layout = CarveLayout::DEFAULT;
    let carve = SessionCarve::carve(PadStream::new(session_id, k.into_boxed_slice()), layout)
        .expect("carve");
    // The --listen side is the session initiator; --connect is the responder.
    let side = if listen_port.is_some() {
        Side::Initiator
    } else {
        Side::Responder
    };
    let session =
        Session::from_carve(carve, MSGS_PER_EPOCH, TIER_FEDERATED, side).expect("session");
    eprintln!(
        "[{name}] session open (tier federated, {MSGS_PER_EPOCH} msgs/epoch), data plane next"
    );

    // ---- data plane ------------------------------------------------------
    let data: TcpStream = if let Some(l) = &data_listener {
        let (s, addr) = l.accept().expect("accept peer");
        eprintln!("[{name}] peer connected from {addr}");
        s
    } else {
        let addr = connect_addr.clone().unwrap_or_else(|| usage());
        let s = TcpStream::connect(&addr).expect("connect peer");
        eprintln!("[{name}] data plane connected to {addr}");
        s
    };

    let dp = Arc::new(DataPlane {
        name: name.clone(),
        session: Arc::new(Mutex::new(session)),
        budgets: Arc::new(Mutex::new(Budgets::default())),
        outbound: Arc::new(Mutex::new(data)),
        listener: data_listener,
        connect_addr,
        recon: Arc::new((
            Mutex::new(Recon {
                in_progress: false,
                generation: 0,
            }),
            Condvar::new(),
        )),
        sender_done: Arc::new(AtomicBool::new(false)),
        receiver_done: Arc::new(AtomicBool::new(false)),
    });

    // Sender: stdin lines out, OTP-protected; BYE closes the half.
    {
        let dp = Arc::clone(&dp);
        let sender_done = Arc::clone(&dp.sender_done);
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            let mut sent = 0usize;
            'feed: while sent < max_lines {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("[{}] stdin: {e}", dp.name);
                        break;
                    }
                }
                let text = line.trim_end().as_bytes().to_vec();
                let is_bye = text == b"BYE";
                let mut attempts = 0;
                loop {
                    match dp.send(&text) {
                        Ok(()) => break,
                        Err(ConnError::Link(_)) => {
                            attempts += 1;
                            if attempts > RECONNECT_TRIES {
                                eprintln!("[{}] peer unreachable, giving up on this line", dp.name);
                                break 'feed;
                            }
                            let my_gen = dp.my_gen();
                            if let Some(Err(e)) = dp_reconnect(&dp, my_gen) {
                                eprintln!("[{}] peer gone ({e}), stopping", dp.name);
                                break 'feed;
                            }
                        }
                        Err(e) => {
                            eprintln!("[{}] send refused: {e}", dp.name);
                            break 'feed;
                        }
                    }
                }
                sent += 1;
                if is_bye {
                    break;
                }
            }
            let _ = dp
                .outbound
                .lock()
                .expect("outbound")
                .shutdown(Shutdown::Write);
            sender_done.store(true, Ordering::SeqCst);
            eprintln!("[{}] sender done ({sent} lines)", dp.name);
        });
    }

    // Receiver: frames in, verified and opened; runs the demo loss drill
    // and the reconnect/resync path.
    {
        let dp = Arc::clone(&dp);
        let peer_name = peer.clone();
        let sender_done = Arc::clone(&dp.sender_done);
        let receiver_done = Arc::clone(&dp.receiver_done);
        std::thread::spawn(move || {
            let mut reader = dp.refresh_reader();
            let mut my_gen = dp.my_gen();
            let mut reads = 0usize;
            let mut failed_reconnects = 0u32;
            loop {
                let _ = reader.set_read_timeout(Some(READ_TIMEOUT));
                match read_frame(&mut reader) {
                    Ok(buf) => {
                        reads += 1;
                        if drop_frame == Some(reads) {
                            eprintln!(
                                "[{}] (demo) dropped inbound frame #{reads}, simulated wire loss; nothing accepted, nothing burned",
                                dp.name
                            );
                        } else {
                            let ev = {
                                let mut s = dp.session.lock().expect("session");
                                let mut bud = dp.budgets.lock().expect("budgets");
                                let mut out = dp.outbound.lock().expect("outbound");
                                dispatch_buffer(&mut s, &mut bud, &buf, Some(&mut *out))
                            };
                            match ev {
                                Ok(ConnEvent::Data(p)) => {
                                    if p == b"BYE" {
                                        eprintln!(
                                            "[{}] peer signed off (BYE, MAC-verified)",
                                            dp.name
                                        );
                                        break;
                                    }
                                    println!("[{peer_name}] {}", String::from_utf8_lossy(&p));
                                }
                                Ok(ConnEvent::TierChanged { from, to }) => {
                                    eprintln!(
                                        "[{}] TIER CHANGE (loud): {from} → {to}, label moved down the ladder",
                                        dp.name
                                    );
                                }
                                Ok(ConnEvent::Resync { report, .. }) => {
                                    eprintln!("[{}] resync handled: {report}", dp.name);
                                }
                                Err(ConnError::BudgetExhausted { .. }) => {
                                    eprintln!("[{}] link budget exhausted, closing", dp.name);
                                    break;
                                }
                                Err(e) => eprintln!("[{}] rejected: {e}", dp.name),
                            }
                        }
                        if break_after == Some(reads) {
                            eprintln!(
                                "[{}] (demo) breaking the data link after {reads} reads",
                                dp.name
                            );
                            dp.shut_link();
                            let report = dp_reconnect(&dp, my_gen);
                            match report {
                                None => {}
                                Some(Ok(_)) => {}
                                Some(Err(e)) => {
                                    eprintln!("[{}] reconnect failed ({e})", dp.name);
                                    if sender_done.load(Ordering::SeqCst) {
                                        break;
                                    }
                                }
                            }
                            reader = dp.refresh_reader();
                            my_gen = dp.my_gen();
                        }
                    }
                    Err(e) => {
                        // Stale reader after someone else reconnected: just refresh.
                        let gen_now = dp.my_gen();
                        if gen_now > my_gen {
                            reader = dp.refresh_reader();
                            my_gen = gen_now;
                            continue;
                        }
                        eprintln!("[{}] link error: {e}, resyncing from ledger state", dp.name);
                        match dp_reconnect(&dp, my_gen) {
                            None => {}
                            Some(Ok(_)) => failed_reconnects = 0,
                            Some(Err(e2)) => {
                                failed_reconnects += 1;
                                if sender_done.load(Ordering::SeqCst) || failed_reconnects > 2 {
                                    eprintln!("[{}] peer gone ({e2}), closing", dp.name);
                                    break;
                                }
                            }
                        }
                        reader = dp.refresh_reader();
                        my_gen = dp.my_gen();
                    }
                }
            }
            eprintln!("[{}] receiver done ({reads} inbound frames)", dp.name);
            receiver_done.store(true, Ordering::SeqCst);
        });
    }

    // The process lives until both threads finish (the receiver exits on
    // the peer's BYE; the sender on its own EOF/BYE).
    while !(dp.sender_done.load(Ordering::SeqCst) && dp.receiver_done.load(Ordering::SeqCst)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!("[{name}] done");
}

fn is_would_block(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn save_endpoint_state(dir: &Option<PathBuf>, states: &[persist::TapeState]) {
    if let Some(dir) = dir {
        if let Err(e) = persist::write_endpoint_state(dir, states) {
            eprintln!("state persist failed: {e}");
        }
    }
}

fn ep_tag(name: &str) -> EndpointTag {
    let mut t = [0u8; 8];
    for (i, &b) in name.as_bytes().iter().take(8).enumerate() {
        t[i] = b;
    }
    EndpointTag(t)
}

/// Strict DELIVERY payload parse:
/// `kdc_id(8) ‖ stream(16) ‖ base(8) ‖ len(2) ‖ masked ‖ tag(16)`.
/// Returns `None` on any malformed frame instead of panicking: a hostile or
/// simply buggy KDC must not crash the endpoint (review-systems R-1). The
/// old code sliced `payload[34..34 + len]` and `payload[34 + len..]` with no
/// bounds check, and let `base < 16` underflow the `base - 16` below.
fn parse_delivery(payload: &[u8], name: &str) -> Option<MaskedShare> {
    if payload.len() < 34 + 16 {
        return None;
    }
    let base = u64::from_be_bytes(payload[24..32].try_into().ok()?);
    let len = u16::from_be_bytes(payload[32..34].try_into().ok()?) as usize;
    if payload.len() != 34 + len + 16 || base < 16 {
        return None;
    }
    Some(MaskedShare {
        from: KdcId(payload[0..8].try_into().ok()?),
        to: ep_tag(name),
        stream: StreamId(payload[8..24].try_into().ok()?),
        base,
        masked: payload[34..34 + len].to_vec(),
        tag: t3s_core::mac::Tag(payload[34 + len..34 + len + 16].try_into().ok()?),
    })
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;

    #[test]
    fn delivery_parse_rejects_malformed_frames_instead_of_panicking() {
        let good = {
            let mut p = vec![0u8; 34 + 8 + 16];
            p[24..32].copy_from_slice(&16u64.to_be_bytes());
            p[32..34].copy_from_slice(&8u16.to_be_bytes());
            p
        };
        assert!(
            parse_delivery(&good, "a").is_some(),
            "exactly-shaped frame parses"
        );
        // len claims bytes past the payload, the old code sliced here.
        let mut over = vec![0u8; 34 + 4];
        over[32..34].copy_from_slice(&40u16.to_be_bytes());
        assert!(parse_delivery(&over, "a").is_none());
        // Too short for the fixed header + tag.
        assert!(parse_delivery(&vec![0u8; 33], "a").is_none());
        // base below the tag stride would underflow `base - 16`.
        let mut low = good.clone();
        low[24..32].copy_from_slice(&0u64.to_be_bytes());
        assert!(parse_delivery(&low, "a").is_none());
    }
}
