//! Persistence for the demo: restartable endpoint tapes and KDC
//! establishment records, as plain append-once files under a state dir.
//!
//! Scope (honest v0): this is the CLI wave's persistence — the bytes and
//! the consumed pointers survive a restart, and the holder ledger is
//! rebuilt by replaying the recorded delivery ranges through
//! `HolderLedger::receive/consume` in order (fork-freedom by construction:
//! the replay of a prefix is a valid earlier state). The deep event-log
//! store + replay inside `t3s-tape` itself is row 2's crate work.
//!
//! Nothing here is a protocol artifact: these files are DEMO state on one
//! machine. Key material at rest is a deployment concern (see
//! docs/deployment-readiness.md) — the demo writes it in the clear and says
//! so, loudly, in the runbook.
#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use t3s_core::pad::StreamId;
use t3s_tape::EndpointTag;

const ENDPOINT_MAGIC: [u8; 4] = *b"T3SE";
const KDC_MAGIC: [u8; 4] = *b"T3SK";
/// Demo names are short; the wire never sees them (control channel only).
const MAX_NAME: usize = 32;

/// One delivery recorded on the endpoint side (range + origin — enough to
/// replay the holder ledger).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedDelivery {
    pub from: EndpointTag,
    pub base: u64,
    pub len: u16,
}

/// One persisted endpoint tape: the stream identity, the consumed pointer,
/// and the delivery history (in order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapeState {
    pub stream: StreamId,
    pub kdc: [u8; 8],
    pub consumed: u64,
    pub deliveries: Vec<RecordedDelivery>,
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.at + n > self.buf.len() {
            return Err("state file truncated".to_string());
        }
        let s = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }
}

fn put(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(bytes);
}

/// Hex for file names (lowercase, fixed width per byte).
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Endpoint state
// ---------------------------------------------------------------------------

pub fn endpoint_tape_bytes_path(dir: &Path, stream: &StreamId) -> PathBuf {
    dir.join(format!("tape-{}.bytes", hex(&stream.0)))
}

/// Persist a delivered tape's bytes (once; a conflicting rewrite is a
/// ceremony fault and is refused).
pub fn write_tape_bytes(dir: &Path, stream: &StreamId, bytes: &[u8]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = endpoint_tape_bytes_path(dir, stream);
    if path.exists() {
        let old = fs::read(&path).map_err(|e| e.to_string())?;
        // Constant-time: tape bytes are secret; the conflict check must not
        // leak the match position any more than the endpoint's own
        // re-delivery compare does (review-systems R-10).
        if !t3s_core::mac::ct_eq(&old, &bytes) {
            return Err(format!(
                "tape {} already persisted with different bytes",
                hex(&stream.0)
            ));
        }
        return Ok(());
    }
    atomic_write(&path, bytes)
}

/// Read a persisted tape's original bytes (replayed deliveries verify and
/// unmask against these — the live stream has erased them).
pub fn read_tape_bytes(dir: &Path, stream: &StreamId) -> Result<Vec<u8>, String> {
    fs::read(endpoint_tape_bytes_path(dir, stream)).map_err(|e| e.to_string())
}

/// Write the endpoint state file (temp + rename).
pub fn write_endpoint_state(dir: &Path, tapes: &[TapeState]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    put(&mut buf, &ENDPOINT_MAGIC);
    buf.extend_from_slice(&(tapes.len() as u32).to_le_bytes());
    for t in tapes {
        put(&mut buf, &t.stream.0);
        put(&mut buf, &t.kdc);
        buf.extend_from_slice(&t.consumed.to_le_bytes());
        buf.extend_from_slice(&(t.deliveries.len() as u32).to_le_bytes());
        for d in &t.deliveries {
            put(&mut buf, &d.from.0);
            buf.extend_from_slice(&d.base.to_le_bytes());
            buf.extend_from_slice(&d.len.to_le_bytes());
        }
    }
    atomic_write(&dir.join("endpoint.state"), &buf)
}

/// Load the endpoint state file, if any.
pub fn read_endpoint_state(dir: &Path) -> Result<Option<Vec<TapeState>>, String> {
    let path = dir.join("endpoint.state");
    let buf = match fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let mut c = Cursor { buf: &buf, at: 0 };
    if c.take(4)? != ENDPOINT_MAGIC {
        return Err("endpoint.state: bad magic".to_string());
    }
    let n = c.u32()? as usize;
    let mut tapes = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let stream = StreamId(c.take(16)?.try_into().expect("16"));
        let kdc = c.take(8)?.try_into().expect("8");
        let consumed = c.u64()?;
        let nd = c.u32()? as usize;
        let mut deliveries = Vec::with_capacity(nd.min(1024));
        for _ in 0..nd {
            let from = EndpointTag(c.take(8)?.try_into().expect("8"));
            let base = c.u64()?;
            if base < 16 {
                // A delivery's ledger range starts one tag before `base`;
                // anything smaller corrupts the reload arithmetic
                // (`d.base - 16`) at startup (review-systems R-1b).
                return Err(
                    "endpoint.state: delivery base below the 16-byte tag stride".to_string()
                );
            }
            let len = c.u16()?;
            deliveries.push(RecordedDelivery { from, base, len });
        }
        tapes.push(TapeState {
            stream,
            kdc,
            consumed,
            deliveries,
        });
    }
    Ok(Some(tapes))
}

// ---------------------------------------------------------------------------
// KDC establishment records
// ---------------------------------------------------------------------------

/// One masked delivery the KDC shipped (its own node's only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdcDelivery {
    pub stream: StreamId,
    pub base: u64,
    pub masked: Vec<u8>,
    pub tag: [u8; 16],
}

/// One persisted establishment: enough to replay this node's deliveries
/// and re-answer ESTABLISHED without spending fresh entropy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EstablishmentRecord {
    pub req_id: u32,
    pub session: StreamId,
    pub a: String,
    pub b: String,
    pub audit_key: [u8; 32],
    /// This node's deliveries, per endpoint (a's list then b's list).
    pub for_a: Vec<KdcDelivery>,
    pub for_b: Vec<KdcDelivery>,
}

fn put_name(buf: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    if b.len() > MAX_NAME {
        return Err("endpoint name too long (demo cap 32)".to_string());
    }
    buf.push(b.len() as u8);
    put(buf, b);
    Ok(())
}

fn put_deliveries(buf: &mut Vec<u8>, list: &[KdcDelivery]) {
    buf.extend_from_slice(&(list.len() as u32).to_le_bytes());
    for d in list {
        put(buf, &d.stream.0);
        buf.extend_from_slice(&d.base.to_le_bytes());
        buf.extend_from_slice(&(d.masked.len() as u16).to_le_bytes());
        put(buf, &d.masked);
        put(buf, &d.tag);
    }
}

fn get_deliveries(c: &mut Cursor) -> Result<Vec<KdcDelivery>, String> {
    let n = c.u32()? as usize;
    let mut out = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let stream = StreamId(c.take(16)?.try_into().expect("16"));
        let base = c.u64()?;
        let len = c.u16()? as usize;
        let masked = c.take(len)?.to_vec();
        let tag = c.take(16)?.try_into().expect("16");
        out.push(KdcDelivery {
            stream,
            base,
            masked,
            tag,
        });
    }
    Ok(out)
}

/// Persist one establishment record under `est-<req_id>.record`.
pub fn write_establishment(dir: &Path, rec: &EstablishmentRecord) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    put(&mut buf, &KDC_MAGIC);
    buf.extend_from_slice(&rec.req_id.to_le_bytes());
    put(&mut buf, &rec.session.0);
    put_name(&mut buf, &rec.a)?;
    put_name(&mut buf, &rec.b)?;
    put(&mut buf, &rec.audit_key);
    put_deliveries(&mut buf, &rec.for_a);
    put_deliveries(&mut buf, &rec.for_b);
    atomic_write(&dir.join(format!("est-{}.record", rec.req_id)), &buf)
}

/// Load every establishment record in the dir.
pub fn read_establishments(dir: &Path) -> Result<Vec<EstablishmentRecord>, String> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(out),
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("est-") || !name.ends_with(".record") {
            continue;
        }
        let buf = fs::read(entry.path()).map_err(|e| e.to_string())?;
        let mut c = Cursor { buf: &buf, at: 0 };
        if c.take(4)? != KDC_MAGIC {
            return Err(format!("{name}: bad magic"));
        }
        let req_id = c.u32()?;
        let session = StreamId(c.take(16)?.try_into().expect("16"));
        let alen = c.u8()? as usize;
        let a = String::from_utf8(c.take(alen)?.to_vec())
            .map_err(|_| "bad name encoding".to_string())?;
        let blen = c.u8()? as usize;
        let b = String::from_utf8(c.take(blen)?.to_vec())
            .map_err(|_| "bad name encoding".to_string())?;
        let audit_key = c.take(32)?.try_into().expect("32");
        let for_a = get_deliveries(&mut c)?;
        let for_b = get_deliveries(&mut c)?;
        out.push(EstablishmentRecord {
            req_id,
            session,
            a,
            b,
            audit_key,
            for_a,
            for_b,
        });
    }
    Ok(out)
}

/// The KDC's session counter, persisted across restarts (never reused —
/// session ids are monotone like everything else here).
pub fn write_session_seq(dir: &Path, seq: u64) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    atomic_write(&dir.join("session.seq"), &seq.to_le_bytes())
}

pub fn read_session_seq(dir: &Path) -> Result<u64, String> {
    match fs::read(dir.join("session.seq")) {
        Ok(b) if b.len() == 8 => Ok(u64::from_le_bytes(b.try_into().expect("8"))),
        Ok(_) => Err("session.seq: bad length".to_string()),
        Err(_) => Ok(0),
    }
}

/// Convenience for binaries that may run without a state dir.
pub fn read_session_seq_opt(dir: &Option<std::path::PathBuf>) -> u64 {
    match dir {
        Some(d) => read_session_seq(d).unwrap_or(0),
        None => 0,
    }
}

/// The federation audit key (32 bytes), persisted once.
pub fn write_audit_key(dir: &Path, key: &[u8; 32]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join("audit.key");
    if path.exists() {
        let old = fs::read(&path).map_err(|e| e.to_string())?;
        // Constant-compare (the erasure audit's CT-2 routing): the audit key is secret
        // material; never early-exit on it.
        if !t3s_core::mac::ct_eq(&old, key) {
            return Err("audit.key already persisted with different bytes".to_string());
        }
        return Ok(());
    }
    atomic_write(&path, key)
}

pub fn read_audit_key(dir: &Path) -> Result<Option<[u8; 32]>, String> {
    match fs::read(dir.join("audit.key")) {
        Ok(b) if b.len() == 32 => Ok(Some(b.try_into().expect("32"))),
        Ok(_) => Err("audit.key: bad length".to_string()),
        Err(_) => Ok(None),
    }
}
