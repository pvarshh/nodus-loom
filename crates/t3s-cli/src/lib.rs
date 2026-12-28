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

//! Shared demo plumbing for the two binaries: the demo control-channel
//! codec, argument parsing, and the endpoint's share pool (the
//! establishment's one-contribution-per-tape rule). Everything real lives
//! in the library crates the CLI is a thin driver over `t3s-establish`'s
//! federation state machines and `t3s-transport`'s session.
#![forbid(unsafe_code)]

pub mod persist;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;

use t3s_core::pad::StreamId;
use t3s_establish::kdc::KdcId;

/// Demo frame cap on the control channel.
pub const MAX_CTRL: usize = 16 * 1024;

/// Control-channel message types (1 byte), deliberately NOT the t3s wire
/// FrameType enum: the demo's KDC link carries BOTH t3s frames (relayed
/// FINISH etc.) and demo-protocol envelopes; v0 keeps them distinct so the
/// wire format stays clean of demo concerns.
pub mod msg {
    pub const HELLO: u8 = 1; // payload: name
    pub const ESTABLISH: u8 = 2; // payload: requester name ‖ peer name
    pub const TAPE: u8 = 3; // payload: kdc_id(8) ‖ stream_id(16) ‖ tape bytes
    pub const DELIVERY: u8 = 4; // payload: kdc_id(8) ‖ stream_id(16) ‖ base(8) ‖ len(2) ‖ masked ‖ tag(16)
    pub const RELAY: u8 = 5; // payload: a t3s wire frame, relayed between endpoints
    pub const KSV: u8 = 6; // payload: name ‖ ksv tag, DEMO-ONLY confirmation (F-1: forgeable by reflection; the authenticated path is the FINISH exchange)
    pub const ESTABLISHED: u8 = 7; // payload: "ok"
    pub const AUDITKEY: u8 = 8; // payload: 32-byte positional audit key (shared KSV verifier)
                                // ---- federation (KDC↔KDC, one process per node) ----
    pub const KDCHELLO: u8 = 9; // peer → coordinator: node index (u8)
    pub const BRIDGE: u8 = 10; // coordinator → peer: req_id(4) ‖ session(16) ‖ a ‖ b ‖ audit_key(32)
    pub const SHAREDONE: u8 = 11; // peer → coordinator: req_id(4)
}

/// Write one length-prefixed control message.
pub fn send_msg(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(payload.len() + 5);
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf)?;
    stream.flush()
}

/// Read one control message. Returns (kind, payload).
pub fn recv_msg(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head)?;
    let kind = head[0];
    let len = u32::from_le_bytes(head[1..5].try_into().expect("4 bytes")) as usize;
    if len > MAX_CTRL {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((kind, payload))
}

/// What happened to one offered share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferOutcome {
    /// The contribution entered the pool.
    Accepted,
    /// The tape already contributed (same or different base): a replayed or
    /// duplicated delivery is ignored, never pooled twice.
    DuplicateIgnored,
    /// The delivery rides a tape that is not this establishment's active
    /// tape for its KDC (a stale commission's frame): ignored.
    StaleTapeIgnored,
    /// The unmasked share is not the session pad's length: ignored.
    LengthMismatchIgnored,
}

/// The endpoint-side share pool for one split-delivery establishment.
///
/// Why this exists: the endpoint used to push every accepted delivery into a
/// plain `Vec` and recombine the lot. That pool had no source binding, no
/// duplicate rule, and no count rule, and XOR recombination turns a
/// duplicated share into a CANCELLED share: one replayed copy of share 3
/// changed the session pad to `s1 ⊕ s2`, which a federation with members 1
/// and 2 corrupted knows completely, and the KSVs on both endpoints still
/// matched. The adversarial round's finding, fixed here structurally:
///
/// * one contribution per ACTIVE tape (keyed by the tape's stream id, whose
///   uniqueness per commission `KdcNode::commission_tape` now guarantees);
/// * a replayed copy of an already-pooled delivery is ignored (same base),
///   and so is any later frame on a tape that already contributed;
/// * frames riding a superseded or unknown tape are ignored, which is what
///   makes a coordinator retry (a re-commission with fresh stream ids)
///   survive on the endpoint side;
/// * every share must be the session pad's length, so a short contribution
///   cannot silently shrink the key's entropy mix in release builds;
/// * completion requires exactly the declared federation size AND one
///   contribution from every active tape, so neither a forged count nor a
///   missing member can complete the pool early or partially.
pub struct SharePool {
    expected_len: usize,
    active: HashMap<StreamId, KdcId>,
    pooled: HashMap<StreamId, (u64, Vec<u8>)>,
}

impl SharePool {
    /// A pool for one establishment; `expected_len` is the session pad's
    /// length (`CarveLayout::total()`), every share must match it.
    pub fn new(expected_len: usize) -> SharePool {
        SharePool {
            expected_len,
            active: HashMap::new(),
            pooled: HashMap::new(),
        }
    }

    /// Record a commissioned tape as its KDC's active tape. A later
    /// commission for the same KDC supersedes the earlier one: the earlier
    /// tape's pooled contribution (if any) dies with it, the re-commission
    /// boundary the establishment restart rides on. Idempotent for a
    /// re-delivery of the same (KDC, stream) pair.
    pub fn note_tape(&mut self, kdc: KdcId, stream: StreamId) {
        if self.active.get(&stream) == Some(&kdc) {
            return;
        }
        let superseded: Vec<StreamId> = self
            .active
            .iter()
            .filter(|(s, k)| **k == kdc && **s != stream)
            .map(|(s, _)| *s)
            .collect();
        for s in superseded {
            self.active.remove(&s);
            self.pooled.remove(&s);
        }
        self.active.insert(stream, kdc);
    }

    /// Offer one unmasked share (the delivery verified, the pads consumed).
    pub fn offer(&mut self, stream: StreamId, base: u64, share: Vec<u8>) -> OfferOutcome {
        if !self.active.contains_key(&stream) {
            return OfferOutcome::StaleTapeIgnored;
        }
        if self.pooled.contains_key(&stream) {
            return OfferOutcome::DuplicateIgnored;
        }
        if share.len() != self.expected_len {
            return OfferOutcome::LengthMismatchIgnored;
        }
        self.pooled.insert(stream, (base, share));
        OfferOutcome::Accepted
    }

    /// Complete: the declared federation size matches the number of active
    /// tapes AND every active tape contributed exactly once. A federation is
    /// at least two members, so a count below that never completes.
    pub fn complete(&self, members: usize) -> bool {
        members >= 2
            && self.active.len() == members
            && self.active.keys().all(|s| self.pooled.contains_key(s))
    }

    /// Drain the pooled shares. XOR recombination is order-independent, so
    /// the hash-map's iteration order is irrelevant to the result.
    pub fn shares(&mut self) -> Vec<Vec<u8>> {
        self.pooled.iter().map(|(_, (_, s))| s.clone()).collect()
    }
}

/// Minimal arg lookup: `--key value` pairs.
pub fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// All values for a repeatable `--key value` flag (the federation's
/// `--kdc` and `--kdc-peer` lists).
pub fn arg_multi(args: &[String], key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

pub fn arg_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

pub fn usage(prog: &str, lines: &str) -> ! {
    eprintln!("usage: {prog} {lines}");
    std::process::exit(2);
}

/// Flag validation for the demo binaries: a real `--help`/`-h` (prints the
/// usage, exits 0) and a loud unknown flag (exit 2, mirroring the
/// usage-on-error path). Unknown flags previously fell through silently and
/// the server started anyway, which stranded a first-time reader in a
/// foreground process that taught nothing.
pub fn check_flags(prog: &str, args: &[String], known: &[&str], help_lines: &str) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("usage: {prog} {help_lines}");
        std::process::exit(0);
    }
    for a in args {
        if a.starts_with("--") && !known.contains(&a.as_str()) {
            eprintln!("unknown flag: {a}");
            eprintln!("usage: {prog} {help_lines}");
            std::process::exit(2);
        }
    }
}
