//! t3s-kdc — the demo Key Delivery Committee.
//!
//! Hosts the demo federation (3 logical KDC nodes in ONE process — the
//! collapse is deliberate and documented: the seam `KdcNode` is what
//! specialists scale out into separate processes/jurisdictions). Serves the
//! split-delivery establishment flow of 15 §3.3:
//!
//! ```text
//! endpoint → HELLO{name}
//! endpoint → ESTABLISH{a ‖ b}
//! kdc      → TAPE{node_i, stream_id, tape bytes}      ×3 per endpoint
//!            (the "ceremony": a localhost TCP write stands in for the
//!             courier — labeled honestly in the transcript)
//! kdc      → DELIVERY{node_i, stream_id, base, masked share, WC tag} ×3
//! kdc      → ESTABLISHED{session_id}
//! endpoints ↔ kdc ↔ endpoints: RELAY (MAC'd frames the KDC cannot read)
//! ```
//!
//! Entropy: `--seed N` gives a deterministic demo (reproducible transcripts);
//! `--os-rng` uses the OS CSPRNG behind the same KeySource trait. Both are
//! development simulators of the physics supply — see
//! docs/deployment-readiness.md.
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use t3s_cli::{arg, msg, recv_msg, send_msg};
use t3s_core::carve::CarveLayout;
use t3s_core::pad::StreamId;
use t3s_establish::kdc::{KdcId, KdcNode, MaskedShare};
use t3s_establish::source::{DeterministicSource, KeySource, OsRngSource};
use t3s_tape::EndpointTag;

const NODES: usize = 3;
const TAPE_LEN: usize = 8 * 1024;

struct Fed {
    nodes: Vec<KdcNode>,
    session_seq: u64,
    /// The demo's shared KSV audit key (32 bytes = one affine key).
    audit_key: [u8; 32],
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = arg(&args, "--port").and_then(|v| v.parse().ok()).unwrap_or(7600);
    let use_os_rng = args.iter().any(|a| a == "--os-rng");
    let seed: u64 = arg(&args, "--seed").and_then(|v| v.parse().ok()).unwrap_or(0xC0FFEE);

    let mut nodes = Vec::with_capacity(NODES);
    for i in 0..NODES {
        let id = KdcId([i as u8 + 1, 0, 0, 0, 0, 0, 0, 0]);
        let src: Box<dyn KeySource> = if use_os_rng {
            Box::new(OsRngSource)
        } else {
            Box::new(DeterministicSource::seeded(seed.wrapping_add(i as u64 * 0x1000)))
        };
        nodes.push(KdcNode::new(id, src));
    }
    let mut audit_key = [0u8; 32];
    if use_os_rng {
        t3s_establish::source::OsRngSource.fill(&mut audit_key).expect("os rng");
    } else {
        for (i, b) in audit_key.iter_mut().enumerate() {
            *b = (seed.wrapping_mul((i as u64) + 1).wrapping_add(seed >> 3)) as u8;
        }
    }
    let fed = Arc::new(Mutex::new(Fed { nodes, session_seq: 0, audit_key }));
    let established: Arc<Mutex<std::collections::HashSet<String>>> = Arc::new(Mutex::new(std::collections::HashSet::new()));
    // name → the WRITER half of that endpoint's control connection (each
    // serving thread keeps its own reader locally; no lock is held while
    // blocking on a read).
    let writers: Arc<Mutex<HashMap<String, TcpStream>>> = Arc::new(Mutex::new(HashMap::new()));

    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    eprintln!(
        "t3s-kdc listening on 127.0.0.1:{port} ({NODES} nodes, {})",
        if use_os_rng { "OS RNG" } else { "deterministic demo seed" }
    );

    for stream in listener.incoming() {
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
        std::thread::spawn(move || serve(fed, writers, established, stream));
    }
}

fn serve(
    fed: Arc<Mutex<Fed>>,
    writers: Arc<Mutex<HashMap<String, TcpStream>>>,
    established: Arc<Mutex<std::collections::HashSet<String>>>,
    mut stream: TcpStream,
) {
    let peer_addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let (kind, payload) = match recv_msg(&mut stream) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[{peer_addr}] hello failed: {e}");
            return;
        }
    };
    if kind != msg::HELLO {
        eprintln!("[{peer_addr}] expected HELLO");
        return;
    }
    let name = String::from_utf8_lossy(&payload).to_string();
    eprintln!("[kdc] endpoint '{name}' connected from {peer_addr}");
    let writer = match stream.try_clone() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("[kdc] {name}: clone failed: {e}");
            return;
        }
    };
    writers.lock().expect("writers").insert(name.clone(), writer);

    loop {
        let (kind, payload) = match recv_msg(&mut stream) {
            Ok(x) => x,
            Err(_) => {
                eprintln!("[kdc] endpoint '{name}' disconnected");
                writers.lock().expect("writers").remove(&name);
                return;
            }
        };
        match kind {
            msg::ESTABLISH => {
                if payload.len() < 2 {
                    continue;
                }
                let half = payload.len() / 2;
                let a = String::from_utf8_lossy(&payload[..half]).to_string();
                let b = String::from_utf8_lossy(&payload[half..]).to_string();
                eprintln!("[kdc] establishment requested: {a} ↔ {b}");
                if let Err(e) = establish(&fed, &writers, &established, &a, &b) {
                    eprintln!("[kdc] establishment failed: {e}");
                }
            }
            msg::RELAY => {
                // Relay a MAC'd frame to the OTHER endpoint, wrapped in the
                // control envelope. The KDC cannot read it (DD-9's keyless
                // core in miniature): it sees delivery events, never content.
                let mut w = writers.lock().expect("writers");
                for (other, stream) in w.iter_mut() {
                    if *other != name {
                        let _ = send_msg(stream, msg::RELAY, &payload);
                    }
                }
            }
            _ => eprintln!("[kdc] unknown message type {kind} from {name}"),
        }
    }
}

/// The split-delivery establishment (15 §3.3), driven over the demo links.
fn establish(
    fed: &Arc<Mutex<Fed>>,
    writers: &Arc<Mutex<HashMap<String, TcpStream>>>,
    established: &Arc<Mutex<std::collections::HashSet<String>>>,
    a: &str,
    b: &str,
) -> Result<(), String> {
    // Idempotent: whichever endpoint's ESTABLISH arrives first drives the
    // flow; the duplicate request is a no-op.
    let mut pair_key = [a, b];
    pair_key.sort();
    let key = format!("{}↔{}", pair_key[0], pair_key[1]);
    {
        let mut seen = established.lock().map_err(|_| "poisoned".to_string())?;
        if !seen.insert(key.clone()) {
            eprintln!("[kdc] establishment for {key} already in flight/done — ignoring duplicate");
            return Ok(());
        }
    }
    let layout = CarveLayout::DEFAULT;
    let session_id = {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        g.session_seq += 1;
        let mut id = [0u8; 16];
        id[0] = b'S';
        id[8..].copy_from_slice(&g.session_seq.to_be_bytes());
        StreamId(id)
    };

    // 1. Commission a tape per (node, endpoint); keep the byte envelopes —
    //    the demo KDC plays courier with them (a localhost TCP write, which
    //    is exactly as trustworthy as the machine: labeled, not hidden).
    let mut envelopes: HashMap<String, Vec<(KdcId, StreamId, Vec<u8>)>> = HashMap::new();
    {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        for name in [a, b] {
            let mut list = Vec::new();
            for node in g.nodes.iter_mut() {
                let (tape, env) = node.commission_tape(ep_tag(name), TAPE_LEN).map_err(|e| e.to_string())?;
                list.push((node.id, tape.stream, env));
            }
            envelopes.insert(name.to_string(), list);
        }
    }

    // 2. Ship the tapes (the ceremony's receipt is the endpoint building its
    //    holder ledger from the identical bytes).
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

    // 3. Split generation + masked delivery: each node generates ONE share
    //    from its OWN source and ships it XOR-masked to BOTH endpoints (the
    //    15 §3.3 flow — the same s_i recombines at both ends). No node ever
    //    holds K.
    let mut masked: HashMap<String, Vec<MaskedShare>> = HashMap::new();
    {
        let mut g = fed.lock().map_err(|_| "poisoned".to_string())?;
        let a_tag = ep_tag(a);
        let b_tag = ep_tag(b);
        let mut for_a = Vec::new();
        let mut for_b = Vec::new();
        for node in g.nodes.iter_mut() {
            let share = node.random_share(layout.total()).map_err(|e| e.to_string())?;
            for_a.push(node.deliver_share(a_tag, &share).map_err(|e| e.to_string())?);
            for_b.push(node.deliver_share(b_tag, &share).map_err(|e| e.to_string())?);
        }
        masked.insert(a.to_string(), for_a);
        masked.insert(b.to_string(), for_b);
    }

    // A SHARED audit key rides ahead of ESTABLISHED so both endpoints
    // compute comparable KSVs (ceremony-delivered material like everything
    // else — the demo KDC ships it because the demo's ceremony is the
    // localhost link itself).
    let audit_key_bytes = {
        let g = fed.lock().map_err(|_| "poisoned".to_string())?;
        g.audit_key
    };
    {
        let mut w = writers.lock().map_err(|_| "poisoned".to_string())?;
        for name in [a, b] {
            let mut stream = w.get_mut(name).ok_or("endpoint not connected")?;
            for m in &masked[name] {
                let mut payload = Vec::with_capacity(8 + 16 + 8 + 2 + m.masked.len() + 16);
                payload.extend_from_slice(&m.from.0);
                payload.extend_from_slice(&m.stream.0);
                payload.extend_from_slice(&m.base.to_be_bytes());
                payload.extend_from_slice(&(m.masked.len() as u16).to_be_bytes());
                payload.extend_from_slice(&m.masked);
                payload.extend_from_slice(&m.tag.0);
                send_msg(&mut stream, msg::DELIVERY, &payload).map_err(|e| e.to_string())?;
            }
            send_msg(&mut stream, msg::AUDITKEY, &audit_key_bytes).map_err(|e| e.to_string())?;
            send_msg(&mut stream, msg::ESTABLISHED, &session_id.0).map_err(|e| e.to_string())?;
        }
    }
    eprintln!(
        "[kdc] split delivery complete: {a} ↔ {b} (session {}, {} shares × {} B, no KDC holds K)",
        session_id,
        masked[a].len(),
        layout.total()
    );
    Ok(())
}

fn ep_tag(name: &str) -> EndpointTag {
    let mut t = [0u8; 8];
    for (i, &b) in name.as_bytes().iter().take(8).enumerate() {
        t[i] = b;
    }
    EndpointTag(t)
}
