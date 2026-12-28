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

//! t3s-kdc, the demo Key Delivery Committee.
//!
//! Two topologies:
//!
//! * **Single-process (default)**, hosts the demo federation (3 logical
//!   KDC nodes in ONE process; the collapse is deliberate and documented:
//!   the seam `KdcNode` is what scales out). Serves the split-delivery
//!   establishment flow of 15 §3.3.
//! * **Federated (`--node-index N`)**, one KDC node per PROCESS, a real
//!   federation across localhost ports. The coordinator (`--node-index 0`,
//!   with `--kdc-peer HOST:PORT` for each peer) receives the endpoints'
//!   ESTABLISH, bridges to the peers (`BRIDGE` over the KDC↔KDC links),
//!   and every node, local or remote, generates its own share from its
//!   own entropy source and ships it XOR-masked straight to the endpoints.
//!   No node ever holds K (DD-9 / I12); the demo transcript proves it.
//!
//! ```text
//! endpoint → HELLO{name}            (to EVERY KDC process)
//! endpoint → ESTABLISH{a ‖ b}       (to EVERY KDC process)
//!   coordinator: record exists → replay own deliveries + ESTABLISHED
//!                else → bridge peers, commission, deliver, await SHAREDONE
//!   peer:        record exists → replay own deliveries
//!                else → await BRIDGE, then commission + deliver
//! kdc → TAPE{node_i, stream, bytes}       (the ceremony: a localhost TCP
//!                                          write stands in for the courier)
//! kdc → DELIVERY{node_i, masked share, WC tag}
//! coordinator → AUDITKEY ‖ ESTABLISHED{session, member_count}
//! ```
//!
//! Entropy: `--seed N` gives a deterministic demo (reproducible
//! transcripts); `--os-rng` uses the OS CSPRNG behind the same KeySource
//! trait. Both are development simulators of the physics supply, see
//! docs/deployment-readiness.md.
//!
//! Persistence (`--state-dir DIR`): the audit key, the session counter and
//! one record per establishment (this process's masked deliveries) survive
//! a restart; a re-ESTABLISH for a known pair replays the record, no fresh
//! entropy spent, no tape re-commissioned. See crates/t3s-cli/RUNBOOK.md.
#![forbid(unsafe_code)]
use std::collections::{HashMap, HashSet};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use t3s_cli::{arg, arg_multi, msg, persist, recv_msg, send_msg};
use t3s_core::carve::CarveLayout;
use t3s_core::pad::{erase_bytes, StreamId};
use t3s_establish::kdc::{KdcId, KdcNode, MaskedShare};
use t3s_establish::source::{DeterministicSource, KeySource, OsRngSource};
use t3s_tape::EndpointTag;

const TAPE_LEN: usize = 8 * 1024;
/// DoS cap: concurrent connections this demo KDC serves.
const MAX_CONNECTIONS: usize = 64;
/// DoS cap: control messages per connection.
const MAX_MESSAGES_PER_CONN: u64 = 10_000;
/// DoS cap: endpoint names (demo control channel, not wire v0).
const MAX_NAME_LEN: usize = 32;
/// How long the coordinator waits for the peers' SHAREDONE.
const PEER_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

struct Fed {
    nodes: Vec<KdcNode>,
    session_seq: u64,
    /// The demo's shared KSV audit key (32 bytes = one affine key).
    audit_key: [u8; 32],
    /// req_id → how many SHAREDONEs are still expected.
    pending: HashMap<u32, usize>,
}

type Writers = Arc<Mutex<HashMap<String, TcpStream>>>;
type Records = Arc<Mutex<Vec<persist::EstablishmentRecord>>>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    t3s_cli::check_flags(
        "t3s-kdc",
        &args,
        &["--port", "--os-rng", "--seed", "--node-index", "--kdc-peer", "--state-dir"],
        "[--port N] [--os-rng] [--seed N] [--node-index N] [--kdc-peer HOST:PORT]... [--state-dir DIR]",
    );
    let port: u16 = arg(&args, "--port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(7600);
    let use_os_rng = args.iter().any(|a| a == "--os-rng");
    let seed: u64 = arg(&args, "--seed")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0xC0FFEE);
    let node_index: Option<usize> = arg(&args, "--node-index").and_then(|v| v.parse().ok());
    let peer_addrs = arg_multi(&args, "--kdc-peer");
    let state_dir = arg(&args, "--state-dir").map(PathBuf::from);

    let is_coordinator = node_index.map(|i| i == 0).unwrap_or(true);
    let n_local = if node_index.is_some() { 1 } else { 3 };
    let members_total = if node_index.is_some() {
        1 + peer_addrs.len()
    } else {
        3
    };

    // ---- entropy + node identity -------------------------------------
    // Deterministic seeds line up across processes: node i runs
    // `seed + i·0x1000`, so the same --seed on every process reproduces the
    // same federation transcript.
    let my_source_index = node_index.unwrap_or(0);
    let mut nodes = Vec::with_capacity(n_local);
    for i in 0..n_local {
        let logical = my_source_index + i;
        let id = KdcId([logical as u8 + 1, 0, 0, 0, 0, 0, 0, 0]);
        let src: Box<dyn KeySource> = if use_os_rng {
            Box::new(OsRngSource)
        } else {
            Box::new(DeterministicSource::seeded(
                seed.wrapping_add(logical as u64 * 0x1000),
            ))
        };
        nodes.push(KdcNode::new(id, src));
    }

    // ---- persisted state (if any) -------------------------------------
    let session_seq = persist::read_session_seq_opt(&state_dir);
    let mut audit_key = [0u8; 32];
    let mut loaded_records: Vec<persist::EstablishmentRecord> = Vec::new();
    if let Some(dir) = &state_dir {
        if let Some(key) = persist::read_audit_key(dir).expect("audit.key readable") {
            audit_key = key;
            eprintln!("[kdc] loaded persisted audit key");
        }
        loaded_records = persist::read_establishments(dir).unwrap_or_else(|e| {
            eprintln!("[kdc] establishment records unreadable ({e}), ignoring");
            Vec::new()
        });
    }
    if !loaded_records.is_empty() {
        eprintln!(
            "[kdc] loaded {} persisted establishment record(s), re-ESTABLISH replays them (no fresh entropy)",
            loaded_records.len()
        );
    }
    let key_was_persisted = state_dir
        .as_ref()
        .map(|dir| {
            persist::read_audit_key(dir)
                .map(|o| o.is_some())
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !key_was_persisted {
        if use_os_rng {
            OsRngSource.fill(&mut audit_key).expect("os rng");
        } else {
            for (i, b) in audit_key.iter_mut().enumerate() {
                *b = (seed.wrapping_mul((i as u64) + 1).wrapping_add(seed >> 3)) as u8;
            }
        }
        if let Some(dir) = &state_dir {
            persist::write_audit_key(dir, &audit_key).expect("persist audit key");
        }
    }

    let fed = Arc::new(Mutex::new(Fed {
        nodes,
        session_seq,
        audit_key,
        pending: HashMap::new(),
    }));
    let established: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let records: Records = Arc::new(Mutex::new(loaded_records));
    // name → the WRITER half of that endpoint's control connection (each
    // serving thread keeps its own reader locally; no lock is held while
    // blocking on a read).
    let writers: Writers = Arc::new(Mutex::new(HashMap::new()));
    // SHAREDONE waiters: established pairs the pending counts with the
    // condvar the peer-link threads notify.
    let done_cv = Arc::new(Condvar::new());
    // The coordinator's writable halves to its peers.
    let peer_links: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
    let conn_count = Arc::new(Mutex::new(0usize));

    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    eprintln!(
        "[kdc] node {my_source_index} listening on 127.0.0.1:{port} ({members_total}-member federation, {})",
        if use_os_rng { "OS RNG" } else { "deterministic demo seed" }
    );

    // The coordinator dials its peers; each peer link gets a reader thread
    // (SHAREDONE handling) and stores a writable clone for BRIDGE sends.
    if is_coordinator && !peer_addrs.is_empty() {
        for (i, addr) in peer_addrs.iter().enumerate() {
            let fed = Arc::clone(&fed);
            let done_cv = Arc::clone(&done_cv);
            let peer_links = Arc::clone(&peer_links);
            let addr = addr.clone();
            std::thread::spawn(move || loop {
                match TcpStream::connect(&addr) {
                    Ok(s) => {
                        let idx = (i + 1) as u8; // peer's node index (coordinator is 0)
                        let mut hello_stream = s.try_clone().expect("clone for hello");
                        send_msg(&mut hello_stream, msg::KDCHELLO, &[idx]).expect("kdc hello");
                        let writer = hello_stream;
                        peer_links.lock().expect("peer links").push(writer);
                        serve_peer_link(fed, done_cv, s);
                        return;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(150)),
                }
            });
        }
    }

    for stream in listener.incoming() {
        {
            let mut n = conn_count.lock().expect("count");
            if *n >= MAX_CONNECTIONS {
                eprintln!("[kdc] connection cap {MAX_CONNECTIONS} reached, refusing");
                continue;
            }
            *n += 1;
        }
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept failed: {e}");
                continue;
            }
        };
        let fed = Arc::clone(&fed);
        let writers = Arc::clone(&writers);
        let established = Arc::clone(&established);
        let records = Arc::clone(&records);
        let peer_links = Arc::clone(&peer_links);
        let done_cv = Arc::clone(&done_cv);
        let state_dir = state_dir.clone();
        let conn_count = Arc::clone(&conn_count);
        std::thread::spawn(move || {
            serve_endpoint(
                fed,
                writers,
                established,
                records,
                peer_links,
                done_cv,
                state_dir,
                is_coordinator,
                members_total,
                stream,
            );
            *conn_count.lock().expect("count") -= 1;
        });
    }
}

// ---------------------------------------------------------------------------
// Coordinator ↔ peer links
// ---------------------------------------------------------------------------

/// The PEER side of a coordinator link: BRIDGE requests in, SHAREDONE
/// confirmations out. Each BRIDGE runs this node's slice of the split
/// delivery: commission its OWN tapes from its OWN entropy source, ship
/// them, generate and ship its own masked share, persist, confirm.
fn serve_coordinator_link(
    fed: Arc<Mutex<Fed>>,
    writers: Writers,
    records: Records,
    state_dir: Option<PathBuf>,
    mut stream: TcpStream,
) {
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("[kdc] peer link clone failed: {e}");
            return;
        }
    };
    loop {
        let (kind, payload) = match recv_msg(&mut stream) {
            Ok(x) => x,
            Err(_) => {
                eprintln!("[kdc] coordinator link closed");
                return;
            }
        };
        if kind != msg::BRIDGE {
            eprintln!("[kdc] unexpected message type {kind} on the coordinator link");
            continue;
        }
        // BRIDGE{req_id(4) ‖ session(16) ‖ a ‖ b ‖ audit_key(32)}
        let Some((req_id, session, a, b, audit_key)) = parse_bridge(&payload) else {
            eprintln!("[kdc] malformed BRIDGE, ignored");
            continue;
        };
        eprintln!("[kdc] bridge received: {a} ↔ {b} (req {req_id})");
        match peer_establish(
            &fed, &writers, &state_dir, &records, req_id, session, &a, &b, audit_key,
        ) {
            Ok(()) => {
                let payload = req_id.to_le_bytes();
                if let Err(e) = send_msg(&mut writer, msg::SHAREDONE, &payload) {
                    eprintln!("[kdc] SHAREDONE failed: {e}");
                    return;
                }
            }
            Err(e) => eprintln!("[kdc] peer establishment failed: {e}"),
        }
    }
}

/// This node's slice of a bridged establishment (15 §3.3's per-member
/// step): own tapes, own share, masked delivery to both endpoints, record
/// persisted for restart replay. The share NEVER leaves unmasked.
fn peer_establish(
    fed: &Arc<Mutex<Fed>>,
    writers: &Writers,
    state_dir: &Option<PathBuf>,
    records: &Records,
    req_id: u32,
    session: StreamId,
    a: &str,
    b: &str,
    audit_key: [u8; 32],
) -> Result<(), String> {
    let layout = CarveLayout::DEFAULT;
    let mut for_a: Vec<persist::KdcDelivery> = Vec::new();
    let mut for_b: Vec<persist::KdcDelivery> = Vec::new();
    {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        let a_tag = ep_tag(a);
        let b_tag = ep_tag(b);
        for node in g.nodes.iter_mut() {
            for (name, tag) in [(a, a_tag), (b, b_tag)] {
                let (tape, env) = node
                    .commission_tape(tag, TAPE_LEN)
                    .map_err(|e| e.to_string())?;
                let mut payload = Vec::with_capacity(8 + 16 + env.len());
                payload.extend_from_slice(&node.id.0);
                payload.extend_from_slice(&tape.stream.0);
                payload.extend_from_slice(&env);
                {
                    let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
                    let stream = w.get_mut(name).ok_or("endpoint not connected")?;
                    send_msg(stream, msg::TAPE, &payload).map_err(|e| e.to_string())?;
                }
            }
            let share = node
                .random_share(layout.total())
                .map_err(|e| e.to_string())?;
            let ma = node
                .deliver_share(a_tag, &share)
                .map_err(|e| e.to_string())?;
            let mb = node
                .deliver_share(b_tag, &share)
                .map_err(|e| e.to_string())?;
            for_a.push(kdc_delivery(&ma));
            for_b.push(kdc_delivery(&mb));
            ship_delivery(writers, a, &ma)?;
            ship_delivery(writers, b, &mb)?;
        }
        if let Some(dir) = state_dir {
            let rec = persist::EstablishmentRecord {
                req_id,
                session,
                a: a.to_string(),
                b: b.to_string(),
                audit_key,
                for_a,
                for_b,
            };
            persist::write_establishment(dir, &rec).map_err(|e| e.to_string())?;
            records
                .lock()
                .map_err(|_| "poisoned".to_string())?
                .push(rec);
        }
    }
    eprintln!(
        "[kdc] peer slice delivered for {a} ↔ {b} (req {req_id}, own tapes + own masked share)"
    );
    Ok(())
}

/// The coordinator's reader half of one peer link: SHAREDONE confirmations
/// land here and release the waiting establish flow.
fn serve_peer_link(fed: Arc<Mutex<Fed>>, done_cv: Arc<Condvar>, mut stream: TcpStream) {
    loop {
        let (kind, payload) = match recv_msg(&mut stream) {
            Ok(x) => x,
            Err(_) => {
                eprintln!("[kdc] peer link closed");
                return;
            }
        };
        if kind != msg::SHAREDONE {
            eprintln!("[kdc] unexpected message type {kind} on a peer link");
            continue;
        }
        let _ = &payload;
        if payload.len() != 4 {
            continue;
        }
        let req_id = u32::from_le_bytes(payload[..4].try_into().expect("4"));
        let mut g = fed.lock().expect("fed");
        if let Some(left) = g.pending.get_mut(&req_id) {
            *left = left.saturating_sub(1);
            eprintln!(
                "[kdc] peer confirmed establishment {req_id} ({} to go)",
                *left
            );
            if *left == 0 {
                g.pending.remove(&req_id);
                drop(g);
                done_cv.notify_all();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Endpoint connections
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn serve_endpoint(
    fed: Arc<Mutex<Fed>>,
    writers: Writers,
    established: Arc<Mutex<HashSet<String>>>,
    records: Records,
    peer_links: Arc<Mutex<Vec<TcpStream>>>,
    done_cv: Arc<Condvar>,
    state_dir: Option<PathBuf>,
    is_coordinator: bool,
    members_total: usize,
    mut stream: TcpStream,
) {
    let peer_addr = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (kind, payload) = match recv_msg(&mut stream) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[{peer_addr}] hello failed: {e}");
            return;
        }
    };
    if kind == msg::KDCHELLO {
        // A coordinator dialed us: this link carries BRIDGE in, SHAREDONE
        // out. Serve it as a federation link, not an endpoint.
        serve_coordinator_link(fed, writers, records, state_dir, stream);
        return;
    }
    if kind != msg::HELLO {
        eprintln!("[{peer_addr}] expected HELLO or KDCHELLO");
        return;
    }
    let name = String::from_utf8_lossy(&payload).to_string();
    if name.len() > MAX_NAME_LEN {
        eprintln!("[{peer_addr}] name too long, refused");
        return;
    }
    eprintln!("[kdc] endpoint '{name}' connected from {peer_addr}");
    let writer = match stream.try_clone() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("[kdc] {name}: clone failed: {e}");
            return;
        }
    };
    writers
        .lock()
        .expect("writers")
        .insert(name.clone(), writer);

    let mut served_messages = 0u64;
    loop {
        let (kind, payload) = match recv_msg(&mut stream) {
            Ok(x) => x,
            Err(_) => {
                eprintln!("[kdc] endpoint '{name}' disconnected");
                writers.lock().expect("writers").remove(&name);
                return;
            }
        };
        served_messages += 1;
        if served_messages > MAX_MESSAGES_PER_CONN {
            eprintln!("[kdc] {name}: message cap exceeded, closing");
            return;
        }
        match kind {
            msg::ESTABLISH => {
                if payload.len() < 2 {
                    continue;
                }
                let half = payload.len() / 2;
                let a = String::from_utf8_lossy(&payload[..half]).to_string();
                let b = String::from_utf8_lossy(&payload[half..]).to_string();
                eprintln!("[kdc] establishment requested: {a} ↔ {b}");
                if let Some(rec) = record_for(&records, &a, &b) {
                    // Restart replay: re-ship THIS process's persisted
                    // deliveries and spend nothing. Only the coordinator
                    // confirms with AUDITKEY + ESTABLISHED.
                    eprintln!(
                        "[kdc] replaying persisted establishment {} for {a} ↔ {b}",
                        rec.req_id
                    );
                    match replay_establishment(&writers, &rec, &name) {
                        Ok(()) => {
                            if is_coordinator {
                                ship_established(&writers, &rec, members_total);
                            }
                        }
                        Err(e) => eprintln!("[kdc] replay failed: {e}"),
                    }
                } else if is_coordinator {
                    if let Err(e) = establish(
                        &fed,
                        &writers,
                        &established,
                        &records,
                        &state_dir,
                        &peer_links,
                        &done_cv,
                        &a,
                        &b,
                        members_total,
                    ) {
                        eprintln!("[kdc] establishment failed: {e}");
                        // A failed establishment must not wedge the pair for
                        // the process lifetime (review-systems R-3): the
                        // in-flight marker stays in `established` otherwise,
                        // and every retry is ignored as a duplicate until
                        // restart. Clear it so a retry can drive the flow.
                        if let Ok(mut seen) = established.lock() {
                            let mut k = [a.as_str(), b.as_str()];
                            k.sort();
                            seen.remove(format!("{}↔{}", k[0], k[1]).as_str());
                        }
                    }
                } else {
                    // A fresh establishment is the coordinator's to drive;
                    // this node's BRIDGE will arrive on its own link.
                    eprintln!(
                        "[kdc] {name}: no record here and not the coordinator, awaiting bridge"
                    );
                }
            }
            msg::RELAY => {
                // Relay a MAC'd frame to the OTHER endpoint, wrapped in the
                // control envelope. Routed only in the single-process
                // topology (the federated topology's data plane is direct).
                if members_total == 3 && peer_links.lock().expect("peers").is_empty() {
                    let mut w = writers.lock().expect("writers");
                    for (other, stream) in w.iter_mut() {
                        if *other != name {
                            let _ = send_msg(stream, msg::RELAY, &payload);
                        }
                    }
                } else {
                    eprintln!("[kdc] RELAY received in the federated topology, not routed (data plane is direct)");
                }
            }
            _ => eprintln!("[kdc] unknown message type {kind} from {name}"),
        }
    }
}

fn record_for(records: &Records, a: &str, b: &str) -> Option<persist::EstablishmentRecord> {
    let mut key = [a, b];
    key.sort();
    let want = format!("{}↔{}", key[0], key[1]);
    let rs = records.lock().expect("records");
    rs.iter()
        .find(|r| {
            let mut k = [r.a.as_str(), r.b.as_str()];
            k.sort();
            format!("{}↔{}", k[0], k[1]) == want
        })
        .cloned()
}

/// Ship a persisted record's deliveries to one endpoint (idempotent
/// replay: the endpoint verifies each against its persisted tape bytes).
fn replay_establishment(
    writers: &Writers,
    rec: &persist::EstablishmentRecord,
    asking: &str,
) -> Result<(), String> {
    let (name, list) = if asking == rec.a {
        (&rec.a, &rec.for_a)
    } else if asking == rec.b {
        (&rec.b, &rec.for_b)
    } else {
        return Err(format!(
            "requester {asking} is not part of the recorded pair"
        ));
    };
    let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
    let stream = w.get_mut(name).ok_or("endpoint not connected")?;
    for d in list {
        let mut payload = Vec::with_capacity(8 + 16 + 8 + 2 + d.masked.len() + 16);
        // The node id is the stream id's head (the commissioning rule).
        payload.extend_from_slice(&d.stream.0[..8]);
        payload.extend_from_slice(&d.stream.0);
        payload.extend_from_slice(&d.base.to_be_bytes());
        payload.extend_from_slice(&(d.masked.len() as u16).to_be_bytes());
        payload.extend_from_slice(&d.masked);
        payload.extend_from_slice(&d.tag);
        send_msg(stream, msg::DELIVERY, &payload).map_err(|e| e.to_string())?;
    }
    eprintln!("[kdc] replayed {} delivery(ies) to {name}", list.len());
    Ok(())
}

/// Coordinator-side confirmation of a (possibly replayed) establishment.
fn ship_established(writers: &Writers, rec: &persist::EstablishmentRecord, members_total: usize) {
    let mut w = match writers.lock() {
        Ok(w) => w,
        Err(_) => return,
    };
    for name in [&rec.a, &rec.b] {
        if let Some(stream) = w.get_mut(name) {
            let _ = send_msg(stream, msg::AUDITKEY, &rec.audit_key);
            let mut payload = Vec::with_capacity(17);
            payload.extend_from_slice(&rec.session.0);
            payload.push(members_total as u8);
            let _ = send_msg(stream, msg::ESTABLISHED, &payload);
        }
    }
}

// ---------------------------------------------------------------------------
// The fresh split-delivery establishment
// ---------------------------------------------------------------------------

/// The split-delivery establishment (15 §3.3), driven over the demo links.
/// Local nodes act inline; remote peers are bridged and awaited.
#[allow(clippy::too_many_arguments)]
fn establish(
    fed: &Arc<Mutex<Fed>>,
    writers: &Writers,
    established: &Arc<Mutex<HashSet<String>>>,
    records: &Records,
    state_dir: &Option<PathBuf>,
    peer_links: &Arc<Mutex<Vec<TcpStream>>>,
    done_cv: &Arc<Condvar>,
    a: &str,
    b: &str,
    members_total: usize,
) -> Result<(), String> {
    // Idempotent: whichever endpoint's ESTABLISH arrives first drives the
    // flow; the duplicate request is a no-op.
    let mut pair_key = [a, b];
    pair_key.sort();
    let key = format!("{}↔{}", pair_key[0], pair_key[1]);
    {
        let mut seen = established.lock().map_err(|_| "poisoned".to_string())?;
        if !seen.insert(key.clone()) {
            eprintln!("[kdc] establishment for {key} already in flight/done, ignoring duplicate");
            return Ok(());
        }
    }
    let layout = CarveLayout::DEFAULT;
    let (req_id, session_id) = {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        g.session_seq += 1;
        let req = g.session_seq as u32;
        let mut id = [0u8; 16];
        id[0] = b'S';
        id[8..].copy_from_slice(&g.session_seq.to_be_bytes());
        if let Some(dir) = state_dir {
            persist::write_session_seq(dir, g.session_seq).map_err(|e| e.to_string())?;
        }
        (req, StreamId(id))
    };

    // 1. Commission a tape per (local node, endpoint); keep the byte
    //    envelopes, the demo KDC plays courier with them (a localhost TCP
    //    write, which is exactly as trustworthy as the machine: labeled,
    //    not hidden). Remote peers commission on BRIDGE.
    let mut envelopes: HashMap<String, Vec<(KdcId, StreamId, Vec<u8>)>> = HashMap::new();
    {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        for name in [a, b] {
            let mut list = Vec::new();
            for node in g.nodes.iter_mut() {
                let (tape, env) = node
                    .commission_tape(ep_tag(name), TAPE_LEN)
                    .map_err(|e| e.to_string())?;
                list.push((node.id, tape.stream, env));
            }
            envelopes.insert(name.to_string(), list);
        }
    }

    // 2. Ship the local tapes (the ceremony's receipt is the endpoint
    //    building its holder ledger from the identical bytes).
    {
        let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
        for name in [a, b] {
            let mut stream = w.get_mut(name).ok_or("endpoint not connected")?;
            for (id, stream_id, bytes) in &envelopes[name] {
                let mut payload = Vec::with_capacity(8 + 16 + bytes.len());
                payload.extend_from_slice(&id.0);
                payload.extend_from_slice(&stream_id.0);
                payload.extend_from_slice(bytes);
                send_msg(&mut stream, msg::TAPE, &payload).map_err(|e| e.to_string())?;
            }
        }
    }
    // Courier erase duty (erasure-audit routing): the envelopes are delivered
    // material the KDC never reads again, zero them so full tape bytes do
    // not linger in freed heap past the hand-off. (The payload copies above
    // are transient stack/heap buffers freed with the message.)
    for list in envelopes.values_mut() {
        for (_, _, bytes) in list.iter_mut() {
            erase_bytes(bytes);
        }
    }

    // 3. Split generation + masked delivery: each LOCAL member generates
    //    ONE share from its OWN source and ships it XOR-masked to BOTH
    //    endpoints (the 15 §3.3 flow, the same s_i recombines at both
    //    ends). No node ever holds K.
    let mut for_a: Vec<persist::KdcDelivery> = Vec::new();
    let mut for_b: Vec<persist::KdcDelivery> = Vec::new();
    {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        let a_tag = ep_tag(a);
        let b_tag = ep_tag(b);
        for node in g.nodes.iter_mut() {
            let share = node
                .random_share(layout.total())
                .map_err(|e| e.to_string())?;
            let ma = node
                .deliver_share(a_tag, &share)
                .map_err(|e| e.to_string())?;
            let mb = node
                .deliver_share(b_tag, &share)
                .map_err(|e| e.to_string())?;
            for_a.push(kdc_delivery(&ma));
            for_b.push(kdc_delivery(&mb));
            ship_delivery(writers, a, &ma)?;
            ship_delivery(writers, b, &mb)?;
        }

        // Persist THIS process's deliveries, the restart replay record.
        if let Some(dir) = state_dir {
            let rec = persist::EstablishmentRecord {
                req_id,
                session: session_id,
                a: a.to_string(),
                b: b.to_string(),
                audit_key: g.audit_key,
                for_a,
                for_b,
            };
            persist::write_establishment(dir, &rec).map_err(|e| e.to_string())?;
            records
                .lock()
                .map_err(|_| "poisoned".to_string())?
                .push(rec);
        }
    }

    // 4. Bridge the remote peers (each commissions its own tapes from its
    //    own source, delivers its own masked share, then confirms).
    let n_peers = {
        let links = peer_links.lock().map_err(|_| "poisoned".to_string())?;
        links.len()
    };
    if n_peers > 0 {
        {
            let mut links = peer_links.lock().map_err(|_| "poisoned".to_string())?;
            for peer in links.iter_mut() {
                let mut payload = Vec::new();
                payload.extend_from_slice(&req_id.to_le_bytes());
                payload.extend_from_slice(&session_id.0);
                put_name(&mut payload, a)?;
                put_name(&mut payload, b)?;
                let audit_key = fed.lock().map_err(|_| "poisoned".to_string())?.audit_key;
                payload.extend_from_slice(&audit_key);
                send_msg(peer, msg::BRIDGE, &payload).map_err(|e| e.to_string())?;
            }
        }
        let deadline = Instant::now() + PEER_CONFIRM_TIMEOUT;
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        g.pending.insert(req_id, n_peers);
        loop {
            let left = g.pending.get(&req_id).copied().unwrap_or(0);
            if left == 0 {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                g.pending.remove(&req_id);
                return Err(format!(
                    "peers did not confirm establishment {req_id} in time"
                ));
            }
            let (guard, _timeout) = done_cv
                .wait_timeout(g, deadline - now)
                .map_err(|_| "poisoned".to_string())?;
            g = guard;
        }
        g.pending.remove(&req_id);
    }

    // 5. The shared audit key rides ahead of ESTABLISHED so both endpoints
    //    compute comparable KSVs (ceremony-delivered material like
    //    everything else, the demo KDC ships it because the demo's
    //    ceremony IS the localhost link itself).
    {
        let g = fed.lock().map_err(|_| "poisoned".to_string())?;
        let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
        for name in [a, b] {
            let mut stream = w.get_mut(name).ok_or("endpoint not connected")?;
            send_msg(&mut stream, msg::AUDITKEY, &g.audit_key).map_err(|e| e.to_string())?;
            let mut payload = Vec::with_capacity(17);
            payload.extend_from_slice(&session_id.0);
            payload.push(members_total as u8);
            send_msg(&mut stream, msg::ESTABLISHED, &payload).map_err(|e| e.to_string())?;
        }
    }
    eprintln!(
        "[kdc] split delivery complete: {a} ↔ {b} (session {}, req {req_id}, {members_total} member(s), no KDC holds K)",
        session_id,
    );
    Ok(())
}

fn put_name(buf: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.len() > 32 {
        return Err("endpoint name too long (demo cap 32)".to_string());
    }
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    Ok(())
}

fn ship_delivery(writers: &Writers, name: &str, m: &MaskedShare) -> Result<(), String> {
    let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
    let stream = w.get_mut(name).ok_or("endpoint not connected")?;
    let mut payload = Vec::with_capacity(8 + 16 + 8 + 2 + m.masked.len() + 16);
    payload.extend_from_slice(&m.from.0);
    payload.extend_from_slice(&m.stream.0);
    payload.extend_from_slice(&m.base.to_be_bytes());
    payload.extend_from_slice(&(m.masked.len() as u16).to_be_bytes());
    payload.extend_from_slice(&m.masked);
    payload.extend_from_slice(&m.tag.0);
    send_msg(stream, msg::DELIVERY, &payload).map_err(|e| e.to_string())
}

fn kdc_delivery(m: &MaskedShare) -> persist::KdcDelivery {
    persist::KdcDelivery {
        stream: m.stream,
        base: m.base,
        masked: m.masked.clone(),
        tag: m.tag.0,
    }
}

fn ep_tag(name: &str) -> EndpointTag {
    let mut t = [0u8; 8];
    for (i, &b) in name.as_bytes().iter().take(8).enumerate() {
        t[i] = b;
    }
    EndpointTag(t)
}

/// Strict BRIDGE payload parse:
/// `req_id(4) ‖ session(16) ‖ a-len(1) ‖ a ‖ b-len(1) ‖ b ‖ audit_key(32)`.
/// The old shallow check (`payload.len() < 54`) let a name length byte claim
/// bytes past the payload, a slice panic in the peer-link thread
/// (review-systems R-2); the thread died silently and only the
/// coordinator's PEER_CONFIRM_TIMEOUT recovered the flow.
fn parse_bridge(payload: &[u8]) -> Option<(u32, StreamId, String, String, [u8; 32])> {
    if payload.len() < 4 + 16 + 2 + 32 {
        return None;
    }
    let req_id = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let session = StreamId(payload[4..20].try_into().ok()?);
    let mut at = 20usize;
    let alen = *payload.get(at)? as usize;
    at += 1;
    let a = String::from_utf8_lossy(payload.get(at..at + alen)?).to_string();
    at += alen;
    let blen = *payload.get(at)? as usize;
    at += 1;
    let b = String::from_utf8_lossy(payload.get(at..at + blen)?).to_string();
    at += blen;
    if payload.len() < at + 32 {
        return None;
    }
    Some((req_id, session, a, b, payload[at..at + 32].try_into().ok()?))
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;

    fn bridge(req: u32, a: &str, b: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&req.to_le_bytes());
        p.extend_from_slice(&[7u8; 16]);
        p.push(a.len() as u8);
        p.extend_from_slice(a.as_bytes());
        p.push(b.len() as u8);
        p.extend_from_slice(b.as_bytes());
        p.extend_from_slice(&[9u8; 32]);
        p
    }

    #[test]
    fn bridge_parse_roundtrips_and_rejects_malformed() {
        let p = bridge(9, "alice", "bob");
        let (req, _session, a, b, key) = parse_bridge(&p).expect("well-formed bridge parses");
        assert_eq!((req, a.as_str(), b.as_str()), (9, "alice", "bob"));
        assert_eq!(key, [9u8; 32]);
        // A name length byte claiming past the payload: the old code sliced
        // here and killed the peer-link thread.
        let mut evil = bridge(1, "alice", "bob");
        evil[20] = 200;
        assert!(parse_bridge(&evil).is_none());
        // Truncated audit key.
        let mut cut = bridge(1, "alice", "bob");
        cut.truncate(cut.len() - 8);
        assert!(parse_bridge(&cut).is_none());
        // Under the fixed header.
        assert!(parse_bridge(&vec![0u8; 53]).is_none());
    }
}
