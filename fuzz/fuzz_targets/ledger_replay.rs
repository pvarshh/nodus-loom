//! Fuzz target: the SEMANTIC ledger layer (t3s-tape) — arbitrary T3SL
//! operation sequences (apply, replay, resync, supersede in random orders)
//! driven through BOTH ledgers' public operations, with the runtime
//! invariants asserted between every step:
//!
//! 1. Conservation (F-05): `check_conservation()` holds on both ledgers
//!    after every step, and neither ledger ever poisons (a runtime
//!    conservation failure reachable through the public API is a bug by
//!    definition — the ledger validates everything before mutating).
//! 2. No-double-custody: every range set (issued/acked/outstanding/
//!    written_off/destroyed/received/consumed) stays internally disjoint,
//!    acked ∩ outstanding = ∅ on the issuer, received ∩ consumed = ∅ on
//!    the holder.
//! 3. Watermark monotonicity: `ConsumeWatermark` never moves backward; a
//!    refused record leaves it exactly where it was.
//! 4. Fork-freedom: replaying the log the ledger itself recorded
//!    reconstructs the exact live counters (checked explicitly and every
//!    32nd op — replay is a pure function of the append-only log, so any
//!    divergence persists to the end).
//! 5. Compromise enumeration: the sum of consumption-record lengths equals
//!    `counters.consumed` (09 §1.1's countable-compromise accounting).
//! 6. `CertChain`: honest appends keep `verify_chain()` true.
//!
//! Input: op program, 9 bytes per op: `[op u8][a u16][b u16][c u16][d u16]`
//! (LE). Ranges are structure-aware: an "address book" of bases the ledgers
//! have already seen (plus fixed hostile anchors) lets the fuzzer re-target
//! previously issued ranges — the double-custody shapes — instead of
//! sampling sparse u64 space, and pointer-aimed canonical ranges build deep
//! valid state. Refused operations are expected (hostile schedules hit the
//! guards by design); what may never happen is state moving without its
//! invariant holding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::field::FieldElem;
use t3s_core::mac::{AffineKey, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_tape::audit::{holder_audit, issuer_audit};
use t3s_tape::ledger::{
    ByteRange, ConsumeWatermark, DestructionCert, HolderLedger, IssuerLedger, WriteOffReason,
};
use t3s_tape::reconcile::{burn_issuer_window, reconcile, resync_holder_to_issuer};
use t3s_tape::{CertChain, EndpointTag, WitnessId};

const STREAM: StreamId = StreamId([0x5A; 16]);
const EPS: [EndpointTag; 2] = [EndpointTag([1; 8]), EndpointTag([2; 8])];

/// Fixed hostile anchors + a grown book of bases the ledgers have seen.
const BASES: [u64; 12] = [0, 1, 2, 3, 7, 8, 16, 64, 255, 4096, 65536, u64::MAX - 1];
const LENS: [u64; 16] = [
    0, 1, 2, 3, 7, 8, 16, 24, 33, 64, 128, 256, 1024, 4096, 65536, u64::MAX,
];
const WRITE_OFFS: [WriteOffReason; 3] =
    [WriteOffReason::LostInFlight, WriteOffReason::Superseded, WriteOffReason::BurnedOnSignal];

fn audit_key() -> AffineKey {
    AffineKey { a: FieldElem(1), b: FieldElem(2) }
}

struct Ctx {
    issuer: IssuerLedger,
    holder: HolderLedger,
    wm: ConsumeWatermark,
    wm_prev: Option<(u32, u64)>,
    bases: Vec<u64>,
    ep_seq: [u64; 2],
    cert_ids: u64,
    chain: CertChain,
}

impl Ctx {
    fn new() -> Ctx {
        let chain_pad = PadStream::new(STREAM, vec![0xB7u8; 1024].into_boxed_slice());
        Ctx {
            issuer: IssuerLedger::new(STREAM),
            holder: HolderLedger::new(STREAM),
            wm: ConsumeWatermark::new(0),
            wm_prev: None,
            bases: BASES.to_vec(),
            ep_seq: [1, 1],
            cert_ids: 0,
            chain: CertChain::new(STREAM, audit_key(), chain_pad, 1),
        }
    }

    /// A range aimed by the address book: bases the ledgers have already
    /// seen, so hostile schedules can re-target live ranges.
    fn range(&mut self, a: u16, b: u16) -> ByteRange {
        let mut base = self.bases[(a as usize) % self.bases.len()];
        let mut len = LENS[(b as usize) % LENS.len()];
        if b & 0xf == 0xf {
            // Hostile overflow shape: base near the top of the seq space
            // with a length that pushes base + len past u64 (the fuzzer
            // found the original replay crash in exactly this neighborhood).
            base = u64::MAX - ((b >> 4) as u64);
            len = ((a as u64) << 8) + 1;
        } else if a & 0xf == 0xf {
            base = base.wrapping_add(((b >> 4) as u64) & 0x1f);
        }
        ByteRange::new(base, len)
    }

    /// A range starting exactly at the ledgers' pointers — the canonical
    /// deep-state builder (issue at the issuer's high-water mark, receive
    /// at the holder's expected offset).
    fn pointer_range(&self, b: u16) -> ByteRange {
        let base = self.issuer.next_offset().max(self.holder.next_offset());
        ByteRange::new(base, LENS[(b as usize) % LENS.len()])
    }

    fn note(&mut self, r: ByteRange) {
        let cap = self.bases.len();
        for v in [r.base, r.end()] {
            if self.bases.len() < 32 {
                self.bases.push(v);
            } else {
                self.bases[(v as usize) % cap] = v;
            }
        }
    }

    fn seal_cert(&mut self, r: ByteRange, a: u16, b: u16) -> Option<DestructionCert> {
        let id = self.cert_ids;
        self.cert_ids += 1;
        let mut pad = [0u8; 16];
        pad[0] = id as u8;
        pad[1] = (id >> 8) as u8;
        pad[7] = a as u8;
        DestructionCert::seal(
            id,
            STREAM,
            r,
            WitnessId([a as u8; 8]),
            WitnessId([b as u8; 8]),
            audit_key(),
            Tag(pad),
        )
        .ok()
    }

    /// One full double-entry round: issue → dispatch → receive → ack (→
    /// consume). Each step is attempted even if the previous failed —
    /// partial mirrors are the interesting accounting states.
    fn roundtrip(&mut self, r: ByteRange, ep: usize, canon: bool) {
        let seq = if canon { self.ep_seq[ep] } else { (r.base & 0xff) as u64 + 1 };
        let _ = self.issuer.issue(r);
        self.note(r);
        let _ = self.issuer.dispatch(r, EPS[ep], seq, 1);
        let _ = self.holder.receive(r, EPS[ep], seq);
        let _ = self.issuer.ack(r, EPS[ep], seq);
        if canon {
            self.ep_seq[ep] = self.ep_seq[ep].saturating_add(1);
        }
        let _ = self.holder.consume(r);
    }

    fn run(&mut self, opcode: u8, a: u16, b: u16, c: u16, d: u16) {
        let ep = (a % 2) as usize;
        match opcode {
            0 => {
                let r = self.range(a, b);
                let _ = self.issuer.issue(r);
                self.note(r);
            }
            1 => {
                let r = self.range(a, b);
                let _ = self.issuer.dispatch(r, EPS[ep], c as u64, d as u32);
                self.note(r);
            }
            2 => {
                let r = self.range(a, b);
                let _ = self.issuer.ack(r, EPS[ep], c as u64);
                self.note(r);
            }
            3 => {
                let r = self.range(a, b);
                let _ = self.issuer.write_off(r, WRITE_OFFS[(a % 3) as usize]);
                self.note(r);
            }
            4 => {
                let r = self.range(a, b);
                if let Some(cert) = self.seal_cert(r, a, b) {
                    let _ = self.issuer.destroy(r, &cert);
                    let _ = self.holder.destroy(r, &cert);
                }
                self.note(r);
            }
            5 => {
                let succ = if b % 2 == 0 { Some(STREAM) } else { None };
                let _ = self.issuer.supersede(succ);
                let _ = self.holder.supersede(succ);
            }
            6 => {
                let aligned = self.bases[(c as usize) % self.bases.len()];
                let _ = self.holder.resync_forward(aligned);
            }
            7 => {
                let _ = resync_holder_to_issuer(&mut self.holder, &mut self.issuer);
            }
            8 => {
                let r = self.range(a, b);
                let _ = self.holder.receive(r, EPS[ep], c as u64);
                self.note(r);
            }
            9 => {
                let r = self.range(a, b);
                let _ = self.holder.consume(r);
                self.note(r);
            }
            10 => {
                let r = self.range(a, b);
                let _ = self.holder.consume_at(r, c as u32, d as u64);
                self.note(r);
            }
            11 => {
                let r = self.range(a, b);
                let _ = self.wm.record(&mut self.holder, r, c as u32, d as u64);
                self.note(r);
            }
            12 => {
                let tag_range = self.range(a, b);
                let otp_range = self.range(c, d);
                let otp = if d & 0x1 == 0 { Some(otp_range) } else { None };
                let seq = ((a as u64) << 16) | b as u64;
                let _ = self.wm.record_frame(&mut self.holder, tag_range, otp, (c ^ d) as u32, seq);
                self.note(tag_range);
            }
            13 => self.fork_check(),
            14 => {
                let _ = reconcile(&self.issuer, &self.holder);
            }
            15 => {
                let r = self.range(a, b);
                let _ = burn_issuer_window(&mut self.issuer, r, WriteOffReason::LostInFlight);
                self.note(r);
            }
            16 => {
                let _ = issuer_audit(&self.issuer);
                let _ = holder_audit(&self.holder);
            }
            17 => {
                let r = self.range(a, b);
                let w_a = WitnessId([a as u8; 8]);
                let w_b = WitnessId([b as u8; 8]);
                let _ = self.chain.append(r, w_a, w_b);
                assert!(
                    self.chain.verify_chain(),
                    "chain built through append() must verify: the certified ranges are pairwise disjoint by construction"
                );
            }
            18 => {
                let r = self.pointer_range(b);
                self.roundtrip(r, ep, c % 2 == 0);
            }
            19 => {
                // Consume exactly at the pointer — the frame-send shape.
                let r = self.pointer_range(b);
                let _ = self.holder.consume(r);
                self.note(r);
            }
            20 => {
                let records = self.holder.consumption_records();
                let _ = issuer_audit(&self.issuer);
                for rec in &records {
                    let _ = rec.range;
                }
            }
            _ => unreachable!("opcode masked to 0..=20"),
        }
    }

    fn fork_check(&self) {
        let ri = IssuerLedger::replay(STREAM, self.issuer.events())
            .expect("replaying the issuer's own recorded log must succeed (fork-freedom)");
        assert_eq!(
            ri.counters, self.issuer.counters,
            "issuer replay diverged from the live counters (fork-freedom)"
        );
        let rh = HolderLedger::replay(STREAM, self.holder.events())
            .expect("replaying the holder's own recorded log must succeed (fork-freedom)");
        assert_eq!(
            rh.counters, self.holder.counters,
            "holder replay diverged from the live counters (fork-freedom)"
        );
    }

    /// The invariant set, asserted after EVERY operation.
    fn verify(&mut self) {
        assert_eq!(
            self.issuer.check_conservation(),
            Ok(()),
            "issuer conservation (F-05) broke"
        );
        assert_eq!(
            self.holder.check_conservation(),
            Ok(()),
            "holder conservation (F-05) broke"
        );
        assert!(!self.issuer.is_poisoned(), "issuer poisoned through public operations");
        assert!(!self.holder.is_poisoned(), "holder poisoned through public operations");

        let wm_now = self.wm.watermark();
        assert!(wm_now >= self.wm_prev, "watermark moved backward (monotonicity)");
        self.wm_prev = wm_now;

        let records = self.holder.consumption_records();
        let sum: u64 = records.iter().map(|rec| rec.range.len).sum();
        assert_eq!(
            sum, self.holder.counters.consumed,
            "consumption enumeration must sum to counters.consumed (countable compromise)"
        );
    }

    /// Deep-set checks, throttled to every 8th op (the ledger's own
    /// insert-refuses-overlap is the first line; these catch a bug that
    /// let one through, within 8 ops).
    fn verify_disjoint(&self) {
        let sets: [(Vec<ByteRange>, &str); 8] = [
            (self.issuer.issued_ranges(), "issued"),
            (self.issuer.acked_ranges(), "acked"),
            (self.issuer.outstanding_ranges(), "outstanding"),
            (self.issuer.written_off_ranges(), "written_off"),
            (self.issuer.destroyed_ranges(), "issuer destroyed"),
            (self.holder.received_ranges(), "received"),
            (self.holder.consumed_ranges(), "consumed"),
            (self.holder.destroyed_ranges(), "holder destroyed"),
        ];
        for (ranges, name) in sets {
            let mut sorted = ranges;
            sorted.sort_by_key(|r| (r.base, r.end()));
            for w in sorted.windows(2) {
                assert!(
                    w[0].end() <= w[1].base,
                    "range set {name} overlaps: {} vs {}",
                    w[0],
                    w[1]
                );
            }
        }
        // No-double-custody, explicit: no range is both acked and
        // outstanding, and nothing is both received and consumed.
        let acked = self.issuer.acked_ranges();
        for a in &acked {
            for o in self.issuer.outstanding_ranges() {
                assert!(!a.overlaps(&o), "double custody: {a} is acked and outstanding");
            }
        }
        let received = self.holder.received_ranges();
        for a in &received {
            for c in self.holder.consumed_ranges() {
                assert!(!a.overlaps(&c), "double custody: {a} is received and consumed");
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut ctx = Ctx::new();
    let mut chunks = data.chunks_exact(9);
    let mut i = 0usize;
    for op in &mut chunks {
        let opcode = op[0] % 21;
        let a = u16::from_le_bytes([op[1], op[2]]);
        let b = u16::from_le_bytes([op[3], op[4]]);
        let c = u16::from_le_bytes([op[5], op[6]]);
        let d = u16::from_le_bytes([op[7], op[8]]);
        ctx.run(opcode, a, b, c, d);
        if i % 32 == 31 {
            ctx.fork_check();
        }
        if i % 8 == 7 {
            ctx.verify_disjoint();
        }
        ctx.verify();
        i += 1;
    }
    ctx.verify_disjoint();
    ctx.fork_check();
});
