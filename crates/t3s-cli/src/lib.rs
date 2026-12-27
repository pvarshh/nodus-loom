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
//! codec and argument parsing. Everything real lives in the library crates —
//! the CLI is a thin driver over `t3s-establish`'s federation state machines
//! and `t3s-transport`'s session.
#![forbid(unsafe_code)]

pub mod persist;

use std::io::{Read, Write};
use std::net::TcpStream;

/// Demo frame cap on the control channel.
pub const MAX_CTRL: usize = 16 * 1024;

/// Control-channel message types (1 byte) — deliberately NOT the t3s wire
/// FrameType enum: the demo's KDC link carries BOTH t3s frames (relayed
/// FINISH etc.) and demo-protocol envelopes; v0 keeps them distinct so the
/// wire format stays clean of demo concerns.
pub mod msg {
    pub const HELLO: u8 = 1; // payload: name
    pub const ESTABLISH: u8 = 2; // payload: requester name ‖ peer name
    pub const TAPE: u8 = 3; // payload: kdc_id(8) ‖ stream_id(16) ‖ tape bytes
    pub const DELIVERY: u8 = 4; // payload: kdc_id(8) ‖ stream_id(16) ‖ base(8) ‖ len(2) ‖ masked ‖ tag(16)
    pub const RELAY: u8 = 5; // payload: a t3s wire frame, relayed between endpoints
    pub const KSV: u8 = 6; // payload: name ‖ ksv tag — DEMO-ONLY confirmation (F-1: forgeable by reflection; the authenticated path is the FINISH exchange)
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
