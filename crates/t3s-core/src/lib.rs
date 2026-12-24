//! t3s-core — the data path of the tape-trust transport suite.
//!
//! Everything in this crate is information-theoretic by construction: there is
//! no key-derivation function, no hash chain, no PRG, no computational
//! assumption anywhere (DD-1, DD-12). The ratchet is a tape index; the only
//! "cipher" is XOR over delivered fresh entropy; the only authenticator is the
//! Wegman–Carter construction instantiated with the affine universal-hash
//! family over GF(2^128) that `proofs/it-primitives` proved machine-checked
//! (`ItPrimitives.AffineMac`: forgery ≤ 1/q = 2^-128 with one-time pads).
//!
//! # Module map (the seams specialists build against)
//!
//! * [`field`] — GF(2^128): carry-less multiply, reduce by x^128 + x^7 + x^2 + x + 1.
//! * [`mac`] — the affine family `tag = a·m ⊕ b ⊕ pad` (forgery ≤ 1/q), the
//!   multi-block polynomial extension (forgery ≤ n/q), constant-time tag
//!   comparison, and the per-session one-time-pad MAC over direction-separated
//!   tagpads.
//! * [`pad`] — [`pad::PadStream`]: monotone-offset consumption of delivered pad
//!   bytes with erase-after-consume semantics. No skip, no rewind, no reuse —
//!   the NO-REUSE invariant (F-04 ii; TLC `NoPadReuse`/`NoCarveOverlap`) is
//!   enforced by construction here and re-checked by property tests.
//! * [`encrypt`] — the pad-streaming encryptor: line-rate XOR at the current
//!   offset, index advance, erasure behind the pointer (09 §2).
//! * [`carve`] — the uniform session carve (15 §3.1): every establishment span
//!   produces the same object — `tagpad_send | tagpad_recv | otp_allowance |
//!   prep_slice? | audit_pad` — so everything downstream is span-agnostic.
//!
//! # no_std
//!
//! The crate is `no_std` + `alloc`: the endpoint class includes embedded
//! devices (DD-17), and the XOR/universal-hash surface has no allocation
//! hazards. Nothing here ever blocks, allocates on the hot path beyond the
//! output buffer, or reads a clock — consumption is pure index arithmetic.
//!
//! # Erasure honesty
//!
//! Erase-after-consume is implemented as zeroization of the consumed region
//! and of returned slices on drop. That is software erasure; the deployment
//! premise is hardware-enforced erasure (tamper-evident memory, monotone
//! counters). The model is explicit that erasure is an oracle (04 §6, R-08):
//! every unconditional claim that rests on erasure inherits that hardware
//! premise, and no test in this repo can discharge it.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod carve;
pub mod encrypt;
pub mod field;
pub mod field8;
pub mod mac;
pub mod pad;

pub use pad::StreamId;
