//! Fuzz target: the establishment layer (t3s-establish) - the three span
//! state machines driven with adversarial message schedules at randomized
//! depth (the DD-23 harness style: replay action sequences, assert the
//! invariant set after every step), plus the wire message layer
//! (REQ / BRIDGE / DELIVERY / FINISH) under hostile bytes.
//!
//! Oracles:
//! 1. Any successful establishment: both endpoints hold the same stream
//!    id, epoch label, tier, and KSV (mutual FINISH is the in-library
//!    check that the material agrees; these checks pin the metadata).
//! 2. Prep (15 §5): one-time-open - the second open of a half is
//!    refused; a delivered label matches its carve; both halves of one
//!    slot ride the same stream id; revoke burns every sealed half.
//! 3. Wire REQ/BRIDGE: a freshly encoded message decodes byte-exactly,
//!    verifies against the entry KDC exactly once (positional pad), and a
//!    replayed or corrupted message is refused - clean errors, never a
//!    panic.
//! 4. Wire DELIVERY: encode/decode round-trips byte-exactly; a corrupted
//!    share is refused with BadDeliveryTag; pad parity holds through a
//!    failed receive (the tag pad is consumed whether the verify passes
//!    or fails); the endpoint ledger stays conservant.
//! 5. Wire FINISH (RESE-28 F-2): the tag covers the epoch label - a
//!    rewritten epoch0 / stream id / msgs_per_epoch fails the check.
//! 6. Supersession / exhaustion / threshold-edge schedules: clean errors,
//!    never a panic.
//!
//! Input: op program, 13 bytes per op:
//! `[op u8][a u16][b u16][c u16][d u16][e u16][f u16]` (LE).
#![no_main]

use libfuzzer_sys::fuzz_target;
use t3s_core::carve::{CarveLayout, SessionCarve};
use t3s_core::field::FieldElem;
use t3s_core::mac::{message_blocks, AffineKey, Direction, Tag};
use t3s_core::pad::{PadStream, StreamId};
use t3s_establish::kdc::{
    check_finish, endpoint_receive_share, make_finish, BridgeTape, FinishIdentity, FinishProof,
    KdcId, KdcNode, MaskedShare,
};
use t3s_establish::prep::{PrepSide, PrepWindow};
use t3s_establish::source::DeterministicSource;
use t3s_establish::span::{
    EpochLabel, EstablishedSession, EstablishmentSpan, FederatedSpan, PhysicsSpan, RingSpan,
    SpanError, Tier,
};
use t3s_establish::split::SplitStyle;
use t3s_establish::wire::{delivery_decode, delivery_encode, finish_decode, finish_encode, BridgeMessage, ReqCaps, ReqMessage};
use t3s_tape::EndpointTag;

const LAYOUT: CarveLayout = CarveLayout::DEFAULT;
const FINISH_PAD: usize = 5 * 1024; // LAYOUT.total() (CarveLayout::DEFAULT)

/// Tape commission lengths: below TAPE_MIN_BYTES (304) are hostile (clean
/// error), the rest build real delivery depth.
const TAPE_LENS: [usize; 10] = [0, 1, 32, 304, 512, 1024, 4096, 8192, 16384, 32768];
/// Ring pad lengths: around the 5120-byte layout total (hostile short,
/// exact, one over, multiples for deep session counts).
const RING_LENS: [usize; 8] = [0, 1, 5119, 5120, 5121, 20480, 51200, 65536];

fn audit_key() -> AffineKey {
    AffineKey { a: FieldElem(1), b: FieldElem(2) }
}

struct Ctx {
    span: FederatedSpan,
    ring: RingSpan,
    physics: PhysicsSpan,
    window: Option<PrepWindow>,
    /// Per prep slot: the stream id the first opened half rode (both
    /// halves of one slot must agree).
    slot_ids: Vec<Option<StreamId>>,
    eps: [EndpointTag; 2],
    mpe_fed: u32,
    mpe_ring: u32,
    mpe_physics: u32,
    /// The epoch policy of the span that DELIVERED the current prep
    /// window: the label rides the delivering span, not the current one
    /// (a federation rebuild does not invalidate delivered prep stock).
    window_mpe: u32,
    /// Set when a synthetic share desynced an endpoint's delivery pads
    /// from the KDC's (the payload-equality oracle needs lockstep).
    desynced: [bool; 2],
    finish_counter: u64,
}

impl Ctx {
    fn federation(n: usize, seed: u64) -> FederatedSpan {
        let nodes: Vec<KdcNode> = (0..n)
            .map(|i| {
                let src: Box<DeterministicSource> =
                    Box::new(DeterministicSource::seeded(seed + i as u64));
                KdcNode::new(KdcId([i as u8 + 1; 8]), src)
            })
            .collect();
        FederatedSpan::new(nodes, LAYOUT, audit_key()).expect("federation of ≥ 2")
    }

    fn ring(len: usize, mpe: u32) -> RingSpan {
        let bytes: Vec<u8> =
            (0..len).map(|i| (i as u8).wrapping_mul(29).wrapping_add(0x5d)).collect();
        let a = PadStream::new(StreamId([0xAA; 16]), bytes.clone().into_boxed_slice());
        let b = PadStream::new(StreamId([0xBB; 16]), bytes.into_boxed_slice());
        RingSpan::new(a, b, LAYOUT).with_msgs_per_epoch(mpe)
    }

    fn new() -> Ctx {
        Ctx {
            span: Self::federation(3, 1_000),
            ring: Self::ring(51200, 16),
            physics: PhysicsSpan::new(
                Box::new(DeterministicSource::seeded(7)),
                LAYOUT,
                audit_key(),
            )
            .with_msgs_per_epoch(16),
            window: None,
            slot_ids: Vec::new(),
            eps: [EndpointTag([1; 8]), EndpointTag([2; 8])],
            mpe_fed: 16,
            mpe_ring: 16,
            mpe_physics: 16,
            window_mpe: 16,
            desynced: [false, false],
            finish_counter: 0,
        }
    }

    fn check_established(
        &self,
        a: &EstablishedSession,
        b: &EstablishedSession,
        want: Tier,
        mpe: u32,
        ksv: bool,
    ) {
        assert_eq!(a.stream_id, b.stream_id, "both endpoints must hold the same stream id");
        assert_eq!(a.tier, want, "tier label must be the span's");
        assert_eq!(b.tier, want, "tier label must be the span's");
        assert_eq!(a.label, b.label, "both endpoints must ride the same epoch label");
        assert_eq!(a.label.stream_id, a.stream_id, "label must name the session's stream");
        assert_eq!(a.label.epoch0, 0, "a fresh session opens at epoch 0");
        assert_eq!(a.label.msgs_per_epoch, mpe, "label must carry the span's epoch policy");
        if ksv {
            assert!(
                a.ksv.is_some() && b.ksv.is_some(),
                "federated/physics establish carries a KSV"
            );
            assert_eq!(a.ksv, b.ksv, "KSV tags must agree across endpoints");
        } else {
            assert!(
                a.ksv.is_none() && b.ksv.is_none(),
                "ring establish carries no KSV (mutual FINISH is the check)"
            );
        }
    }

    fn establish(&mut self, which: u8, a: u16, b: u16) {
        let (ea, eb) = (self.eps[(a % 2) as usize], self.eps[(b % 2) as usize]);
        match which {
            0 => {
                let mpe = self.mpe_fed;
                match self.span.establish_pair(ea, eb) {
                    Ok((sa, sb)) => self.check_established(&sa, &sb, Tier::Federated, mpe, true),
                    Err(_) => {}
                }
            }
            1 => {
                let mpe = self.mpe_ring;
                match self.ring.establish_pair(ea, eb) {
                    Ok((sa, sb)) => self.check_established(&sa, &sb, Tier::Ring, mpe, false),
                    Err(_) => {}
                }
            }
            _ => {
                let mpe = self.mpe_physics;
                match self.physics.establish_pair(ea, eb) {
                    Ok((sa, sb)) => self.check_established(&sa, &sb, Tier::Physics, mpe, true),
                    Err(_) => {}
                }
            }
        }
    }

    /// Endpoint receive: the endpoint's first tape vs the KDC's delivery.
    fn receive(&mut self, ep: EndpointTag, share: &MaskedShare) -> Result<Vec<u8>, SpanError> {
        let tapes = self.span.endpoint_tapes.get_mut(&ep);
        let Some(tapes) = tapes else { return Err(SpanError::NoEndpointTapes(ep)) };
        if tapes.is_empty() {
            return Err(SpanError::NoEndpointTapes(ep));
        }
        endpoint_receive_share(&mut tapes[0], share)
    }

    fn delivery_pad_position(&mut self, ep: EndpointTag) -> u64 {
        let tapes = self.span.endpoint_tapes.get_mut(&ep).expect("endpoint tape vec");
        tapes[0].delivery_pads.next_offset()
    }

    // -- wire: REQ ----------------------------------------------------------

    fn wire_req(&mut self, a: u16, b: u16, c: u16) {
        const WIRE_LEN: usize = 51;
        let ep = self.eps[(a % 2) as usize];
        let peer = self.eps[(a % 2) as usize ^ 1];
        // The KDC's verify pads must cover: fresh verify + replay + corrupt.
        let pads = self.span.kcds[0].tape_audit(ep).map_or(0, |t| t.req_pads_remaining);
        if pads < 3 {
            return;
        }
        let caps = [
            ReqCaps(0),
            ReqCaps(ReqCaps::PREP),
            ReqCaps(ReqCaps::THRESHOLD),
            ReqCaps(ReqCaps::PREP | ReqCaps::THRESHOLD),
        ];
        let msg = ReqMessage {
            requester: ep,
            peer,
            nonce: [b as u8; 16],
            caps: caps[(b % 4) as usize],
            epoch_count: c,
        };
        let wire = {
            let Some(tapes) = self.span.endpoint_tapes.get_mut(&ep) else { return };
            if tapes.is_empty() {
                return;
            }
            msg.encode(&mut tapes[0])
        };
        let Ok(wire) = wire else { return };
        let (decoded, _) = ReqMessage::decode(&wire).expect("a freshly encoded REQ must decode");
        assert_eq!(decoded, msg, "REQ decode must round-trip byte-exactly");
        let mut long = wire.clone();
        long.push(0);
        assert!(ReqMessage::decode(&wire[..WIRE_LEN - 1]).is_err(), "truncated REQ refused");
        assert!(ReqMessage::decode(&long).is_err(), "REQ with trailing bytes refused");

        let node = &mut self.span.kcds[0];
        if let Ok(got) = ReqMessage::decode_verify(&wire, node) {
            assert_eq!(got, msg, "the KDC's verified REQ must equal the endpoint's");
            assert!(
                ReqMessage::decode_verify(&wire, node).is_err(),
                "a replayed REQ must be refused (positional pad, REPLAY-IMPOSSIBLE)"
            );
        }
        let mut corrupt = wire.clone();
        let pos = (a as usize) % WIRE_LEN;
        corrupt[pos] ^= 0x80;
        assert!(
            ReqMessage::decode_verify(&corrupt, node).is_err(),
            "a corrupted REQ must be refused"
        );
    }

    // -- wire: BRIDGE -------------------------------------------------------

    fn wire_bridge(&mut self, a: u16, b: u16) {
        let k0 = self.span.kcds[0].id;
        let k1 = self.span.kcds[1].id;
        let ep = self.eps[(a % 2) as usize];
        let peer = self.eps[(a % 2) as usize ^ 1];
        // (Re)commission the bridge tape; a short length is a clean error.
        let len = 304 + (b as usize) % 4096;
        let env = self.span.kcds[0].commission_bridge(k1, len);
        let Ok(env) = env else { return };
        self.span
            .kcds[1]
            .install_bridge(BridgeTape::from_envelope(k1, k0, env.into_boxed_slice()));
        let msg = BridgeMessage { requester: ep, peer, req_id: [b as u8; 16] };
        let wire = msg.encode(&mut self.span.kcds[0], k1);
        let Ok(wire) = wire else { return };
        let (decoded, _) = BridgeMessage::decode(&wire).expect("a freshly encoded BRIDGE must decode");
        assert_eq!(decoded, msg, "BRIDGE decode must round-trip byte-exactly");
        let node = &mut self.span.kcds[1];
        if let Ok(got) = BridgeMessage::decode_verify(&wire, node, k0) {
            assert_eq!(got, msg, "the receiving KDC's verified BRIDGE must equal the sender's");
            assert!(
                BridgeMessage::decode_verify(&wire, node, k0).is_err(),
                "a replayed BRIDGE must be refused (positional pad)"
            );
        }
        let mut corrupt = wire.clone();
        let pos = (a as usize) % wire.len();
        corrupt[pos] ^= 0x80;
        assert!(
            BridgeMessage::decode_verify(&corrupt, node, k0).is_err(),
            "a corrupted BRIDGE must be refused"
        );
    }

    // -- wire: DELIVERY -----------------------------------------------------

    fn wire_delivery(&mut self, a: u16, b: u16, c: u16) {
        let ep_i = (a % 2) as usize;
        let ep = self.eps[ep_i];
        let payload_len = 16 + (c as usize) % 4096;
        let payload: Vec<u8> =
            (0..payload_len).map(|i| (i as u8).wrapping_mul(b as u8).wrapping_add(0x31)).collect();

        // A generated share round-trips on the wire byte-exactly.
        let share = self.span.kcds[0].deliver_share(ep, &payload);
        let Ok(share) = share else { return };
        let wire = delivery_encode(&share).expect("a generated share must encode");
        let decoded = delivery_decode(&wire).expect("a generated share must decode");
        assert_eq!(decoded, share, "delivery encode/decode must round-trip byte-exactly");
        let mut truncated = wire.clone();
        truncated.pop();
        assert!(delivery_decode(&truncated).is_err(), "truncated delivery refused");

        match c % 4 {
            0 | 1 => {
                // Valid path: the MAC holds, the ledger moves, the payload
                // survives the unmask (when in lockstep).
                if !self.desynced[ep_i] {
                    match self.receive(ep, &share) {
                        Ok(unmasked) => {
                            assert_eq!(unmasked, payload, "unmasking must recover the payload");
                        }
                        Err(_) => self.desynced[ep_i] = true,
                    }
                } else {
                    let _ = self.receive(ep, &share);
                }
            }
            2 => {
                // Corrupted masked bytes: refused with BadDeliveryTag, pad
                // parity preserved (the failed receive consumed its region).
                let mut corrupt = wire.clone();
                let pos = 44 + (b as usize) % share.masked.len().max(1);
                corrupt[pos] ^= 0x80;
                let bad = delivery_decode(&corrupt).expect("a corrupted delivery still decodes");
                let before = self.delivery_pad_position(ep);
                let res = self.receive(ep, &bad);
                assert!(res.is_err(), "a corrupted share must be refused cleanly");
                if matches!(res, Err(SpanError::BadDeliveryTag)) {
                    // Pad parity: a failed delivery tag still consumes its
                    // region (the take happened before the verify). When the
                    // refusal is exhaustion the mask region was never
                    // consumed, so parity is asserted only on the MAC path.
                    let after = self.delivery_pad_position(ep);
                    assert_eq!(
                        after,
                        before + 16 + bad.masked.len() as u64,
                        "pad parity: a failed delivery tag still consumes its region"
                    );
                }
            }
            _ => {
                // Synthetic share with a hostile length and a correctly
                // computed tag: the MAC accepts what it genuinely
                // authenticates; the ledger must stay conservant.
                let hostile_len = 1 + (b as usize) % 8192;
                let k0 = self.span.kcds[0].id;
                let tapes = self.span.endpoint_tapes.get_mut(&ep).expect("endpoint tape vec");
                if tapes.is_empty() {
                    return;
                }
                let tape = &mut tapes[0];
                let Some(mut tag_pad) = tape.delivery_pads.take(16) else { return };
                let base = tag_pad.offset + 16;
                let masked = vec![0u8; hostile_len];
                let mut mac_input = Vec::with_capacity(16 + 8 + 8 + hostile_len);
                mac_input.extend_from_slice(&tape.stream.0);
                mac_input.extend_from_slice(&base.to_be_bytes());
                mac_input.extend_from_slice(&(hostile_len as u64).to_be_bytes());
                mac_input.extend_from_slice(&masked);
                let blocks = message_blocks(&mac_input);
                let pad_bytes = tag_pad.bytes[..16].try_into().expect("16");
                let tag = tape.tag_key().sign_folded(&blocks, Tag(pad_bytes));
                tag_pad.erase();
                let forged = MaskedShare { from: k0, to: ep, stream: tape.stream, base, masked, tag };
                if endpoint_receive_share(tape, &forged).is_ok() {
                    assert_eq!(
                        tape.ledger.check_conservation(),
                        Ok(()),
                        "the endpoint ledger must stay conservant through a hostile-tag delivery"
                    );
                }
                self.desynced[ep_i] = true;
            }
        }
    }

    // -- wire: FINISH -------------------------------------------------------

    fn wire_finish(&mut self, a: u16, b: u16, c: u16, d: u16) {
        let id = StreamId([0xF1; 16]);
        let seed = self.finish_counter as u8;
        self.finish_counter += 1;
        let (requester, peer) = (self.eps[0], self.eps[1]);
        let bytes: Vec<u8> =
            (0..FINISH_PAD).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed)).collect();
        let mut carve_a =
            SessionCarve::carve(PadStream::new(id, bytes.clone().into_boxed_slice()), LAYOUT)
                .expect("finish carve a");
        let mut carve_b =
            SessionCarve::carve(PadStream::new(id, bytes.clone().into_boxed_slice()), LAYOUT)
                .expect("finish carve b");
        let mut mac_a = carve_a.session_mac(Direction::Send).expect("send mac a");
        let mut mac_b = carve_b.session_mac(Direction::Send).expect("send mac b");
        let nonce = [a as u8; 16];
        let label =
            EpochLabel { stream_id: id, epoch0: (b as u32) | ((c as u32) << 16), msgs_per_epoch: 1 + (d % 16) as u32 };
        // RESE-34 D-8's full-tuple identity context: the MAC binds
        // requester ‖ peer ‖ direction on top of nonce ‖ stream id ‖
        // epoch0 ‖ msgs/epoch.
        let identity = FinishIdentity { requester, peer, direction: Direction::Send };
        let proof = make_finish(&mut mac_a, nonce, &label, &identity).expect("finish sign");
        let wire = finish_encode(&proof, &label, &identity);
        let fm = finish_decode(&wire).expect("FINISH decode");
        assert_eq!(fm.label, label, "FINISH decode must round-trip the epoch label");
        assert_eq!(fm.requester, requester, "FINISH decode must round-trip the requester");
        assert_eq!(fm.peer, peer, "FINISH decode must round-trip the peer");
        assert_eq!(fm.nonce, nonce, "FINISH decode must round-trip the nonce");
        assert_eq!(fm.tag, proof.tag, "FINISH decode must round-trip the tag");
        let mut truncated = wire.clone();
        truncated.pop();
        assert!(finish_decode(&truncated).is_err(), "truncated FINISH refused");
        assert!(
            check_finish(&mut mac_b, &proof, &label, &identity).expect("finish check"),
            "a valid FINISH must verify"
        );
        // RESE-28 F-2: the tag covers the epoch label. Any rewrite fails.
        let mut label2 = label;
        label2.epoch0 = label.epoch0.wrapping_add(1);
        assert!(
            !check_finish(&mut mac_b, &proof, &label2, &identity).expect("finish check"),
            "a rewritten epoch0 must fail the FINISH check"
        );
        let mut label3 = label;
        label3.stream_id.0[0] ^= 0x80;
        assert!(
            !check_finish(&mut mac_b, &proof, &label3, &identity).expect("finish check"),
            "a rewritten stream id must fail the FINISH check"
        );
        let mut label4 = label;
        label4.msgs_per_epoch = label.msgs_per_epoch.wrapping_add(1);
        assert!(
            !check_finish(&mut mac_b, &proof, &label4, &identity).expect("finish check"),
            "a rewritten msgs_per_epoch must fail the FINISH check"
        );
        let mut nonce2 = nonce;
        nonce2[0] ^= 0x80;
        assert!(
            !check_finish(&mut mac_b, &FinishProof { nonce: nonce2, tag: proof.tag }, &label, &identity)
                .expect("finish check"),
            "a corrupted nonce must fail the FINISH check"
        );
        let mut tag2 = proof.tag;
        tag2.0[0] ^= 0x80;
        assert!(
            !check_finish(&mut mac_b, &FinishProof { nonce, tag: tag2 }, &label, &identity)
                .expect("finish check"),
            "a corrupted tag must fail the FINISH check"
        );
        // D-8's identity half: each misbound context must fail - and every
        // check (pass or fail) consumes its verifier's slice, so each gets
        // a fresh carve of the same bytes.
        let wrong_peer =
            FinishIdentity { requester, peer: EndpointTag([7; 8]), direction: Direction::Send };
        let mut carve_p =
            SessionCarve::carve(PadStream::new(id, bytes.clone().into_boxed_slice()), LAYOUT)
                .expect("finish carve p");
        let mut mac_p = carve_p.session_mac(Direction::Send).expect("send mac p");
        assert!(
            !check_finish(&mut mac_p, &proof, &label, &wrong_peer).expect("finish check"),
            "a FINISH proof must not verify under a wrong peer identity"
        );
        let wrong_requester =
            FinishIdentity { requester: EndpointTag([7; 8]), peer, direction: Direction::Send };
        let mut carve_q =
            SessionCarve::carve(PadStream::new(id, bytes.clone().into_boxed_slice()), LAYOUT)
                .expect("finish carve q");
        let mut mac_q = carve_q.session_mac(Direction::Send).expect("send mac q");
        assert!(
            !check_finish(&mut mac_q, &proof, &label, &wrong_requester).expect("finish check"),
            "a FINISH proof must not verify under a wrong requester identity"
        );
        // Direction confusion: a Send-signed proof never verifies under the
        // Recv context (15 §3.3 binds both endpoint identities).
        let id_recv = FinishIdentity { requester, peer, direction: Direction::Recv };
        let mut carve_r =
            SessionCarve::carve(PadStream::new(id, bytes.into_boxed_slice()), LAYOUT)
                .expect("finish carve r");
        let mut mac_r = carve_r.session_mac(Direction::Recv).expect("recv mac r");
        assert!(
            !check_finish(&mut mac_r, &proof, &label, &id_recv).expect("finish check"),
            "a Send-signed FINISH must not verify under the Recv context"
        );
    }

    // -- prep ---------------------------------------------------------------

    fn prep_deliver(&mut self, a: u16, b: u16, depth: usize) {
        let (ea, eb) = (self.eps[(a % 2) as usize], self.eps[(b % 2) as usize]);
        match PrepWindow::deliver(&mut self.span, ea, eb, depth) {
            Ok(window) => {
                assert_eq!(window.depth, depth, "the window's depth is the requested depth");
                assert_eq!(window.sealed_count(), depth, "a fresh window is fully sealed");
                self.slot_ids = vec![None; depth];
                self.window_mpe = self.mpe_fed;
                self.window = Some(window);
            }
            Err(_) => {}
        }
    }

    fn prep_open(&mut self, a: u16, b: u16) {
        let Some(window) = &mut self.window else { return };
        let side = if a % 2 == 0 { PrepSide::A } else { PrepSide::B };
        let idx = (b as usize) % 130;
        if let Ok((carve, label)) = window.open(side, idx) {
            assert_eq!(
                label.stream_id, carve.stream_id,
                "a prep label must name its carve's stream id"
            );
            assert_eq!(label.epoch0, 0, "prep opens at epoch 0 of its own session");
            assert_eq!(
                label.msgs_per_epoch, self.window_mpe,
                "prep label carries the DELIVERING span's epoch policy"
            );
            assert!(
                window.open(side, idx).is_err(),
                "one-time-open: the second open of a half must be refused"
            );
            if let Some(slot) = self.slot_ids.get_mut(idx) {
                if let Some(prev) = slot {
                    assert_eq!(
                        *prev, carve.stream_id,
                        "both halves of one slot ride the same stream id"
                    );
                }
                *slot = Some(carve.stream_id);
            }
        }
    }

    fn prep_revoke(&mut self) {
        if let Some(window) = &mut self.window {
            // revoke returns the burned-HALF count (each sealed half is
            // one revocation unit); sealed_count counts slots. They agree
            // only on a fully-fresh window - count halves exactly.
            let halves: usize = (0..window.depth)
                .map(|i| {
                    window.is_sealed(PrepSide::A, i) as usize
                        + window.is_sealed(PrepSide::B, i) as usize
                })
                .sum();
            let burned = window.revoke();
            assert_eq!(burned, halves, "revoke burns every still-sealed half");
            assert_eq!(window.sealed_count(), 0, "revoke leaves nothing sealed");
            for i in 0..130 {
                assert!(
                    window.open(PrepSide::A, i).is_err() && window.open(PrepSide::B, i).is_err(),
                    "revoked material never opens"
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut ctx = Ctx::new();
    for op in data.chunks_exact(13) {
        let opcode = op[0] % 14;
        let a = u16::from_le_bytes([op[1], op[2]]);
        let b = u16::from_le_bytes([op[3], op[4]]);
        let c = u16::from_le_bytes([op[5], op[6]]);
        let d = u16::from_le_bytes([op[7], op[8]]);
        match opcode {
            0 => {
                // Rebuild the federation at adversarial size (randomized depth).
                let n = 2 + (a % 4) as usize;
                let mpe = 1 + (b % 8) as u32;
                ctx.span = Ctx::federation(n, 1_000 + a as u64).with_msgs_per_epoch(mpe);
                ctx.mpe_fed = mpe;
                ctx.desynced = [false, false];
            }
            1 => {
                let len = TAPE_LENS[(b as usize) % TAPE_LENS.len()];
                let ep = ctx.eps[(a % 2) as usize];
                if let Ok(()) = ctx.span.commission(ep, len) {
                    let audit = ctx.span.kcds[0].tape_audit(ep).expect("tape audited");
                    assert!(
                        audit.delivery_bytes_remaining + audit.delivery_bytes_erased > 0,
                        "a commissioned tape holds delivery material"
                    );
                }
                ctx.desynced = [false, false];
            }
            2 => ctx.establish(0, a, b),
            3 => ctx.establish(1, a, b),
            4 => ctx.establish(2, a, b),
            5 => {
                // The split-style seam (DD-24), including the threshold edges.
                let n = ctx.span.kcds.len();
                let style =
                    if a % 2 == 0 { SplitStyle::Threshold { t: (c % 10) as usize } } else { SplitStyle::XorAll };
                let taken = std::mem::replace(&mut ctx.span, Ctx::federation(2, 1_000));
                match style {
                    SplitStyle::XorAll => {
                        ctx.span = taken.with_split_style(style).expect("XorAll accepted");
                    }
                    SplitStyle::Threshold { t } if t >= 1 && t <= n => {
                        ctx.span = taken.with_split_style(style).expect("valid threshold accepted");
                    }
                    SplitStyle::Threshold { .. } => {
                        // Out-of-range threshold: the builder refuses. The
                        // taken span comes back (the builder's only error
                        // path drops self, so exercise it on a throwaway).
                        assert!(
                            Ctx::federation(n, 1_000).with_split_style(style).is_err(),
                            "out-of-range threshold refused"
                        );
                        ctx.span = taken;
                    }
                }
            }
            6 => ctx.prep_deliver(a, b, (c as usize) % 130),
            7 => ctx.prep_open(a, b),
            8 => ctx.prep_revoke(),
            9 => ctx.wire_req(a, b, c),
            10 => ctx.wire_bridge(a, b),
            11 => ctx.wire_delivery(a, b, c),
            12 => ctx.wire_finish(a, b, c, d),
            13 => {
                // Rebuild the ring at a fresh depth (randomized depth knob).
                let len = RING_LENS[(b as usize) % RING_LENS.len()];
                let mpe = 1 + (c % 8) as u32;
                ctx.ring = Ctx::ring(len, mpe);
                ctx.mpe_ring = mpe;
            }
            _ => unreachable!("opcode masked to 0..=13"),
        }
    }
});
