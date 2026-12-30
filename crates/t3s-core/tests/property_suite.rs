//! Property and fuzz suite for the t3s-core data path (first-wave hardening item).
//!
//! Deterministic xorshift inputs (no external fuzzing dependency, the dep
//! list is the thesis, nothing computational rides the data path). What each
//! section mirrors:
//!
//! * NO-REUSE (I1; `PadTapeRatchet.tla` 1.2 `NoPadReuse` =
//!   `sendCt = Cardinality(sentAll)`, 1.3 `NoCarveOverlap`): every consumed
//!   pad byte offset is handed out exactly once; consumption is a monotone
//!   prefix walk; storage conservation `next + remaining = total` and
//!   `erased_so_far = next` hold after every operation (the F-05 ledger
//!   conservation touch: pad pointers are double-entered, nothing vanishes
//!   or doubles).
//! * Prefix discipline (1.6 `AcceptPrefix`/`SendPrefix`): exhaustion returns
//!   `None`, never wraparound, never skip; a failed carve leaves the
//!   pointer and the data untouched.
//! * Encryptor roundtrip under random message splits (paired streams move in
//!   lockstep, the wire parity the transport relies on).
//! * WC-MAC sensitivity: any single-bit flip in any block is rejected with
//!   the observed tag (deterministic, not statistical).
//! * I11 universal-hash certificate, small-state form: the affine family's
//!   exactly-one-key property (`affineFamily_key_unique`) is checked
//!   exhaustively over GF(2^4) for EVERY message pair, and by occupancy-grid
//!   bijection over sampled pairs in the crate's real GF(2^8); the
//!   `polyFamily_difference_card` ≤ n-key bound is checked exhaustively over
//!   all 256 keys of GF(2^8) for random message pairs, the small-state
//!   verification of the forgery bounds (the full GF(2^128) statement is the
//!   Lean cluster's, machine-checked).

use t3s_core::encrypt::OtpCryptor;
use t3s_core::field::FieldElem;
use t3s_core::field8::Gf8;
use t3s_core::mac::{message_blocks, AffineKey, Direction, PolyMac, SessionMac, Tag};
use t3s_core::pad::{PadStream, StreamId};

/// Deterministic xorshift64*, test inputs only (entropy enters the protocol
/// exclusively through a `KeySource`; nothing here needs entropy quality).
struct Xs(u64);
impl Xs {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    fn elem(&mut self) -> FieldElem {
        FieldElem(((self.next_u64() as u128) << 64) | self.next_u64() as u128)
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

fn sid(n: u8) -> StreamId {
    StreamId([n; 16])
}

// ---------------------------------------------------------------------------
// NO-REUSE + conservation: randomized consumption sequences
// ---------------------------------------------------------------------------

/// One randomized op sequence against a `PadStream`, with a coverage bitmap:
/// every byte offset handed out is marked; a second hand-out of the same
/// offset is the NO-REUSE violation (`NoPadReuse`: consumption count =
/// distinct-offset count).
#[test]
fn pad_stream_no_reuse_and_conservation_under_random_ops() {
    let mut rng = Xs(0xd00d_0001);
    for case in 0..40 {
        let total = 1 + rng.below(600) as usize;
        let pad: Vec<u8> = rng.bytes(total);
        let mut stream = PadStream::new(sid(case as u8), pad.clone().into_boxed_slice());
        let mut covered = vec![false; total];
        let mut ops = 0;
        while ops < 200 {
            ops += 1;
            let op = rng.below(10);
            let consumed_before = stream.next_offset();
            if op < 5 {
                // carve
                let len = rng.below(80) as usize;
                let remaining_before = stream.remaining();
                match stream.take(len) {
                    Some(slice) => {
                        assert_eq!(slice.offset, consumed_before);
                        for i in 0..slice.bytes.len() {
                            let idx = consumed_before as usize + i;
                            assert!(!covered[idx], "offset {} re-served (NO-REUSE)", idx);
                            covered[idx] = true;
                            // Carved bytes must equal the delivered pad at
                            // that offset, positional carving, no derivation.
                            assert_eq!(slice.bytes[i], pad[idx]);
                        }
                        assert_eq!(
                            stream.next_offset(),
                            consumed_before + slice.bytes.len() as u64
                        );
                    }
                    None => {
                        // Refusal: must be exhaustion, must move nothing.
                        assert!(
                            stream.remaining() < len as u64,
                            "refusal without exhaustion"
                        );
                        assert_eq!(stream.next_offset(), consumed_before);
                        assert_eq!(stream.remaining(), remaining_before);
                    }
                }
            } else if op < 8 {
                // XOR (the encryptor hot path)
                let len = rng.below(120) as usize;
                let mut data = rng.bytes(len);
                let before: Vec<u8> = data.clone();
                match stream.xor_into(&mut data) {
                    Some(()) => {
                        for i in 0..len {
                            let idx = consumed_before as usize + i;
                            assert!(!covered[idx], "offset {} re-xored (NO-REUSE)", idx);
                            covered[idx] = true;
                            assert_eq!(data[i], before[i] ^ pad[idx]);
                        }
                    }
                    None => {
                        assert!(stream.remaining() < len as u64);
                        assert_eq!(stream.next_offset(), consumed_before);
                        assert_eq!(data, before, "failed xor must not touch data");
                    }
                }
            } else {
                // Burn (resync forward-align; the burned bytes are consumed
                // and erased exactly as delivered ones are)
                let len = rng.below(60) as usize;
                match stream.take(len) {
                    Some(burned) => {
                        for (i, b) in burned.bytes.iter().enumerate() {
                            let idx = burned.offset as usize + i;
                            assert!(!covered[idx], "offset {} re-burned (NO-REUSE)", idx);
                            covered[idx] = true;
                            assert_eq!(
                                *b, pad[idx],
                                "burn serves the delivered bytes positionally"
                            );
                        }
                    }
                    None => assert!(stream.remaining() < len as u64),
                }
            }
            // Conservation after EVERY op (the F-05 touch): the pointer is
            // monotone, storage accounting balances, erasure tracks the
            // pointer exactly.
            assert!(
                stream.next_offset() >= consumed_before,
                "pointer must be monotone"
            );
            assert_eq!(
                stream.next_offset() + stream.remaining(),
                total as u64,
                "pad byte conservation: consumed + unconsumed = delivered"
            );
            assert_eq!(
                stream.erased_so_far(),
                stream.next_offset(),
                "every consumed byte is erased exactly once"
            );
        }
        // The prefix walk covered exactly the consumed prefix, in order.
        let consumed = stream.next_offset() as usize;
        assert!(
            covered[..consumed].iter().all(|&c| c),
            "every consumed offset served"
        );
        assert!(
            !covered[consumed..].iter().any(|&c| c),
            "nothing beyond the pointer served"
        );
    }
}

/// Paired encryptor/decryptor streams under random message splits: XOR
/// roundtrip restores plaintext, pointers stay in lockstep, exhaustion is
/// simultaneous and refused (never a partial-consume reuse).
#[test]
fn paired_encryptor_roundtrip_under_random_splits() {
    let mut rng = Xs(0xd00d_0002);
    for case in 0..30 {
        let total = 64 + rng.below(2000) as usize;
        let pad: Vec<u8> = rng.bytes(total);
        let id = sid(case as u8);
        let mut seal = OtpCryptor::new(PadStream::new(id, pad.clone().into_boxed_slice()));
        let mut open = OtpCryptor::new(PadStream::new(id, pad.into_boxed_slice()));
        let mut sent = 0u64;
        while sent < total as u64 {
            let len = rng.below(300) as usize;
            let mut msg = rng.bytes(len);
            let plain = msg.clone();
            let seal_ok = seal.seal(&mut msg).is_some();
            assert_eq!(
                seal_ok,
                (total as u64 - sent) >= len as u64,
                "seal availability"
            );
            if !seal_ok {
                break;
            }
            if len > 0 {
                assert_ne!(msg, plain);
            }
            assert!(
                open.open(&mut msg).is_some(),
                "peer pad consumed the same prefix"
            );
            assert_eq!(msg, plain);
            assert_eq!(seal.next_offset(), open.next_offset(), "pointer lockstep");
            sent += len as u64;
        }
        // Both sides exhaust together: a 1-byte probe succeeds on both or
        // fails on both, and the pointers stay equal afterwards.
        let mut probe_s = [0xaau8; 1];
        let mut probe_o = [0xaau8; 1];
        assert_eq!(
            seal.seal(&mut probe_s).is_some(),
            open.open(&mut probe_o).is_some()
        );
        assert_eq!(seal.next_offset(), open.next_offset());
    }
}

/// skip burns exactly `bytes` and erases them: the pointer moves forward by
/// exactly the burned amount and the peer must skip the same amount to stay
/// aligned (the resync forward-align discipline, never a rewind).
#[test]
fn skip_burns_exactly_and_peers_stay_aligned() {
    let mut rng = Xs(0xd00d_0003);
    for _ in 0..20 {
        let total = 400 + rng.below(2000) as usize;
        let pad: Vec<u8> = rng.bytes(total);
        let id = sid(9);
        let mut a = OtpCryptor::new(PadStream::new(id, pad.clone().into_boxed_slice()));
        let mut b = OtpCryptor::new(PadStream::new(id, pad.into_boxed_slice()));
        let burn = rng.below(500);
        assert_eq!(a.skip(burn).is_some(), burn <= total as u64);
        assert_eq!(b.skip(burn).is_some(), burn <= total as u64);
        if burn <= total as u64 {
            assert_eq!(a.next_offset(), burn);
            assert_eq!(a.next_offset(), b.next_offset());
            assert_eq!(a.stream_id(), b.stream_id());
            // Post-burn traffic roundtrips on the aligned remainder.
            let mut msg = rng.bytes(32);
            let plain = msg.clone();
            assert!(a.seal(&mut msg).is_some() || a.remaining() < 32);
            if a.remaining() >= 32 {
                assert!(b.open(&mut msg).is_some());
                assert_eq!(msg, plain);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SessionMac + MAC sensitivity fuzz
// ---------------------------------------------------------------------------

#[test]
fn session_mac_roundtrip_and_bitflip_rejection_fuzz() {
    let mut rng = Xs(0xd00d_0004);
    for case in 0..40 {
        // Sender and receiver hold identical tagpad copies (the direction
        // pairing, `Direction::Send` ↔ `Direction::Recv`); sign consumes the
        // sender's slot, verify consumes the SAME slot on the receiver side.
        let tagpad: Vec<u8> = rng.bytes(16 * 8);
        let key = AffineKey {
            a: rng.elem(),
            b: rng.elem(),
        };
        let id = sid(case as u8);
        let mut sender = SessionMac::new(
            key,
            PadStream::new(id, tagpad.clone().into_boxed_slice()),
            Direction::Send,
        );
        let mut receiver = SessionMac::new(
            key,
            PadStream::new(id, tagpad.into_boxed_slice()),
            Direction::Recv,
        );
        let payload_len = 1 + rng.below(200) as usize;
        let payload = rng.bytes(payload_len);
        let blocks = message_blocks(&payload);
        let tag = sender.sign(&blocks).expect("tagpad has 8 slices");
        assert!(receiver.verify(&blocks, &tag).unwrap(), "honest verify");
        // Any single-bit flip in any payload byte is rejected with the
        // observed tag (the SU2 certificate at the message level).
        let bit = rng.below(payload_len as u64 * 8) as usize;
        let mut tampered = payload.clone();
        tampered[bit / 8] ^= 1u8 << (bit % 8);
        assert!(
            !receiver.verify(&message_blocks(&tampered), &tag).unwrap(),
            "single-bit flip in payload byte {} must be rejected",
            bit / 8
        );
        // A single-bit flip in the tag itself is also rejected.
        let mut tampered_tag = tag;
        let tb = rng.below(16) as usize;
        tampered_tag.0[tb] ^= 1u8 << rng.below(8);
        assert!(
            !receiver.verify(&blocks, &tampered_tag).unwrap(),
            "tampered tag rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// I11: universal-hash certificate, small-state form
// ---------------------------------------------------------------------------

/// GF(2^4) over x^4 + x + 1 (x^4 ≡ x + 1, reduction constant 0x3), the tiny
/// mirror field for exhaustive certificate checks.
struct Gf4(pub u8);
impl Gf4 {
    fn mul(self, other: Gf4) -> Gf4 {
        let (mut a, mut b) = (self.0, other.0);
        let mut p: u8 = 0;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x8;
            a = (a << 1) & 0xF;
            if hi != 0 {
                a ^= 0x3;
            }
            b >>= 1;
        }
        Gf4(p)
    }
    fn xor(self, other: Gf4) -> Gf4 {
        Gf4(self.0 ^ other.0)
    }
}

/// `affineFamily_key_unique` (I11): for EVERY distinct message pair over the
/// tiny field, the map key ↦ (tag(x), tag(x')) is a bijection on tag pairs:
/// exactly one key satisfies any two tag equations. This is the exhaustive
/// small-state verification of the 1/q substitution bound.
#[test]
fn affine_family_exactly_one_key_exhaustive_over_gf4() {
    let q = 16usize;
    for x in 0..q {
        for x2 in 0..q {
            if x == x2 {
                continue;
            }
            let mut seen = vec![false; q * q];
            for a in 0..q {
                for b in 0..q {
                    let y = Gf4(a as u8).mul(Gf4(x as u8)).xor(Gf4(b as u8)).0 as usize;
                    let y2 = Gf4(a as u8).mul(Gf4(x2 as u8)).xor(Gf4(b as u8)).0 as usize;
                    assert!(
                        !seen[y * q + y2],
                        "key collision at x={x} x'={x2} tag=({y},{y2})"
                    );
                    seen[y * q + y2] = true;
                }
            }
            assert!(
                seen.iter().all(|&s| s),
                "map is a bijection for every x != x'"
            );
        }
    }
}

/// The same certificate over the crate's real GF(2^8) (`field8`), by
/// occupancy-grid bijection on sampled distinct message pairs.
#[test]
fn affine_family_bijection_over_sampled_gf8_pairs() {
    let mut rng = Xs(0xd00d_0005);
    let q = 256usize;
    for _ in 0..48 {
        let x = rng.below(q as u64) as u8;
        let x2 = {
            let mut c = x;
            while c == x {
                c = rng.below(q as u64) as u8;
            }
            c
        };
        let mut seen = vec![false; q * q];
        for a in 0..q {
            for b in 0..q {
                let y = Gf8(a as u8).mul(Gf8(x)).xor(Gf8(b as u8)).0 as usize;
                let y2 = Gf8(a as u8).mul(Gf8(x2)).xor(Gf8(b as u8)).0 as usize;
                assert!(!seen[y * q + y2], "key collision at x={x} x'={x2}");
                seen[y * q + y2] = true;
            }
        }
        assert!(seen.iter().all(|&s| s));
    }
}

/// `polyFamily_difference_card` (I11): over ALL 256 keys of the crate's
/// GF(2^8), for random distinct message pairs of every block count n ∈ 1..=6
/// and every random target Δ, at most n keys satisfy the forgery equation:
/// the small-state verification of the ≤ n/q substitution bound (with the
/// multiply-last Horner the n = 1 case holds too; the add-after-multiply
/// skeleton form failed exactly here).
#[test]
fn poly_family_difference_bound_exhaustive_over_gf8_keys() {
    let mut rng = Xs(0xd00d_0006);
    let fold = |k: Gf8, blocks: &[Gf8]| -> Gf8 {
        let mut acc = Gf8::ZERO;
        for &m in blocks {
            acc = acc.xor(m).mul(k);
        }
        acc
    };
    for _ in 0..120 {
        let n = 1 + rng.below(6) as usize;
        let m: Vec<Gf8> = (0..n).map(|_| Gf8(rng.below(256) as u8)).collect();
        let m2: Vec<Gf8> = {
            let mut v = m.clone();
            let i = rng.below(n as u64) as usize;
            v[i] = {
                let mut c = v[i];
                while c == m[i] {
                    c = Gf8(rng.below(256) as u8);
                }
                c
            };
            v
        };
        let delta = Gf8(rng.below(256) as u8);
        let mut hits = 0;
        for k in 0..=255u8 {
            if fold(Gf8(k), &m2).xor(fold(Gf8(k), &m)) == delta {
                hits += 1;
            }
        }
        assert!(hits <= n, "difference bound violated: n={n} hits={hits}");
    }
}

/// The same bound must hold for the crate's production `PolyMac` shape on a
/// small field: with multiply-last Horner the single-block difference is a
/// degree-1 polynomial in k (≤ 1 key hits any target), not the key-free
/// constant the skeleton's add-after-multiply form produced.
#[test]
fn poly_mac_single_block_difference_is_key_carried() {
    // k·m' ⊕ k·m = k·(m'⊕m): the forgery equation has exactly one
    // solution k for any target Δ ≠ 0 (multiplication by a nonzero element
    // is a bijection), the ≤ n = 1 bound, tight.
    let m = Gf8(0x5a);
    let m2 = Gf8(0xa5);
    let delta = Gf8(0x3c);
    let mut hits = 0;
    for k in 0..=255u8 {
        if Gf8(k).mul(m2).xor(Gf8(k).mul(m)) == delta {
            hits += 1;
        }
    }
    assert_eq!(
        hits, 1,
        "exactly one key satisfies the single-block equation"
    );
}

// ---------------------------------------------------------------------------
// message_blocks injectivity (the encoding the bounds assume)
// ---------------------------------------------------------------------------

#[test]
fn message_blocks_is_injective_over_random_payloads() {
    let mut rng = Xs(0xd00d_0007);
    // Equal-length distinct payloads must encode distinctly (the length
    // prefix plus zero-padding is injective per length class).
    for _ in 0..200 {
        let len = rng.below(300) as usize;
        let a = rng.bytes(len);
        if len == 0 {
            // The empty payload encodes to the length block alone; a
            // distinct encoding needs a different length, checked below.
            continue;
        }
        let mut b = a.clone();
        let flip = rng.below(len as u64) as usize;
        b[flip] ^= 0x01;
        assert_ne!(message_blocks(&a), message_blocks(&b));
    }
    // Distinct lengths carry distinct length blocks even when the payloads
    // zero-pad to the same shape.
    assert_ne!(message_blocks(&[0u8; 16])[0], message_blocks(&[0u8; 17])[0]);
}

// ---------------------------------------------------------------------------
// chunked-fold equivalence (the perf branch's evaluation-order change)
// ---------------------------------------------------------------------------

/// The 4-way chunked `poly_at_key` evaluation must be BIT-IDENTICAL to the
/// sequential Horner fold, the perf change is an evaluation order only, so
/// every Lean forgery bound (a statement about the sum's value) applies
/// verbatim. Pinned over every small shape (including the sequential-path
/// sizes below 16 and the chunk-boundary sizes around it), power-of-two
/// shapes, and random mid-size shapes.
#[test]
fn poly_fold_chunked_equals_sequential_over_shapes() {
    let mut rng = Xs(0x5eed_f01d_2026_0001);
    let mut shapes: Vec<usize> = vec![
        0, 1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 63, 64, 65, 95, 96, 512, 513, 1024, 4096, 4097,
    ];
    for _ in 0..20 {
        shapes.push(rng.below(600) as usize);
    }
    for &n in &shapes {
        let key = rng.elem();
        let blocks: Vec<FieldElem> = (0..n).map(|_| rng.elem()).collect();
        // Sequential reference (multiply-last Horner, the exact `polyFamily`
        // form): with a zero pad the tag IS the fold value.
        let mut acc = FieldElem::ZERO;
        for &m in &blocks {
            acc = acc.xor(m).mul(key);
        }
        let mac = PolyMac { k: key };
        let tag = mac.sign(&blocks, Tag([0u8; 16]));
        assert_eq!(tag.0, acc.to_be_bytes(), "chunked fold diverged at n={n}");
        // And the affine folded path (the transport's deployed signer) with
        // a zero pad folds to the same value masked by b: pin b=0 too.
        let key2 = AffineKey {
            a: key,
            b: FieldElem::ZERO,
        };
        let tag2 = key2.sign_folded(&blocks, Tag([0u8; 16]));
        assert_eq!(tag2.0, acc.to_be_bytes(), "affine folded diverged at n={n}");
    }
}

/// `fold_message` over sliced parts must be BIT-IDENTICAL to the
/// materialized encoding `message_blocks(&concat(parts))`, the zero-copy
/// framing path folds the same virtual blocks (length block ‖ zero-padded
/// 16-byte windows of the concatenation). Pinned over random part counts
/// and sizes, with part boundaries deliberately placed at non-multiple-of-
/// 16 offsets (the transport's 34-byte header straddles on every frame).
#[test]
fn fold_message_equals_materialized_encoding() {
    let mut rng = Xs(0x5eed_face_2026_0003);
    for _ in 0..400 {
        let nparts = 1 + rng.below(4) as usize;
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for _ in 0..nparts {
            let len = rng.below(400) as usize;
            parts.push(rng.bytes(len));
        }
        // Force straddling boundaries: shrink one part to 34 bytes (the
        // transport header size) and one to 3 bytes.
        if parts.len() >= 2 {
            parts[0] = rng.bytes(34);
        }
        if parts.len() >= 3 {
            parts[1] = rng.bytes(3);
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let concat: Vec<u8> = parts.iter().flatten().copied().collect();
        let key = rng.elem();
        let materialized = message_blocks(&concat);
        let mac = PolyMac { k: key };
        let tag = mac.sign(&materialized, Tag([0u8; 16]));
        let virt = t3s_core::mac::fold_message(key, &refs);
        assert_eq!(
            tag.0,
            virt.to_be_bytes(),
            "fold_message diverged (parts={nparts:?})"
        );
    }
}

/// `fold_combine` over fanned chunk ranges must be bit-identical to the
/// sequential fold: random keys, random chunk boundaries, shapes across the
/// chunking threshold. This is the cross-core fan's algebraic pin.
#[test]
fn fold_combine_equals_sequential_over_random_splits() {
    let mut rng = Xs(0x5eed_fa00_2026_0005);
    for _ in 0..200 {
        let n = (rng.below(1200) as usize).max(1);
        let key = rng.elem();
        let blocks: Vec<FieldElem> = (0..n).map(|_| rng.elem()).collect();
        // 1 to 5 random ordered chunk boundaries (every block covered once).
        let mut bounds = vec![0usize, n];
        let w = 1 + rng.below(4) as usize;
        for _ in 0..w {
            bounds.push(rng.below(n as u64) as usize);
        }
        bounds.sort_unstable();
        bounds.dedup();
        if bounds.len() < 2 {
            continue;
        }
        let mut partials = Vec::new();
        for w in bounds.windows(2) {
            let (s, e) = (w[0], w[1]);
            if s == e {
                continue;
            }
            partials.push((t3s_core::mac::fold_range(key, &blocks, s, e), e));
        }
        let mac = PolyMac { k: key };
        let expect = mac.sign(&blocks, Tag([0u8; 16]));
        let got = t3s_core::mac::fold_combine(key, &partials, n);
        assert_eq!(
            got.to_be_bytes(),
            expect.0,
            "fold_combine diverged at n={n}"
        );
        // And the materialized parts path: message_blocks_of must equal the
        // concat-based encoding, fold for fold.
        let total: usize = blocks.len() * 16;
        let bytes: Vec<u8> = blocks
            .iter()
            .flat_map(|b| b.to_be_bytes())
            .take(total.min(700))
            .collect();
        let (cut_a, cut_b) = ((total.min(700) / 2).min(34), total.min(700));
        let parts = [&bytes[..cut_a], &bytes[cut_a..cut_b]];
        let virt = t3s_core::mac::fold_message(key, &parts);
        let mat = t3s_core::mac::message_blocks_of(&parts);
        assert_eq!(
            virt.to_be_bytes(),
            mac.sign(&mat, Tag([0u8; 16])).0,
            "message_blocks_of diverged"
        );
    }
}

/// Regression review: a chunk end BEYOND the message's block count made
/// `fold_combine` compute `n - end` with plain subtraction, a debug panic
/// (subtract with overflow) and a release wrap into a garbage weight
/// exponent. The saturating contract pins a defined, profile independent
/// result instead: an out-of-range end clamps to weight k^0, so the
/// partial contributes raw, deterministically in both profiles.
#[test]
fn fold_combine_chunk_end_beyond_n_is_defined_not_a_panic() {
    let mut rng = Xs(0x5eed_fa01_2026_0006);
    for _ in 0..20 {
        let n = 1 + rng.below(64) as usize;
        let key = rng.elem();
        let p = rng.elem();
        let end = n + 1 + rng.below(64) as usize;
        let got = t3s_core::mac::fold_combine(key, &[(p, end)], n);
        assert_eq!(
            got, p,
            "end {} beyond n {} must clamp to weight k^0 (raw partial), got {:?}",
            end, n, got
        );
    }
}

/// An empty chunk contributes nothing under ANY weight, the fan may hand
/// back zero-width ranges and the combine must stay exact: appending
/// (ZERO, e) partials at arbitrary ends never moves the fold value.
#[test]
fn fold_combine_ignores_empty_partials_at_any_end() {
    let mut rng = Xs(0x5eed_fa02_2026_0007);
    for _ in 0..50 {
        let n = 1 + rng.below(300) as usize;
        let key = rng.elem();
        let blocks: Vec<FieldElem> = (0..n).map(|_| rng.elem()).collect();
        let mac = PolyMac { k: key };
        let expect = mac.sign(&blocks, Tag([0u8; 16]));
        let mut partials = vec![(t3s_core::mac::fold_range(key, &blocks, 0, n), n)];
        for _ in 0..4 {
            let e = rng.below(n as u64 + 1) as usize;
            partials.push((FieldElem::ZERO, e));
        }
        let got = t3s_core::mac::fold_combine(key, &partials, n);
        assert_eq!(
            got.to_be_bytes(),
            expect.0,
            "empty partial moved the fold at n={n}"
        );
    }
}

/// The equivalence pin must reach beyond the 4097-block shapes the first
/// pass pinned: the fan threshold sits at 1024 blocks and the wire's bulk
/// records run far past it, so large shapes are part of the algebra's
/// contract (no size-dependent hazard is expected, this test would catch
/// one if a future rewrite introduced it).
#[test]
fn chunked_and_combine_folds_hold_at_fan_and_bulk_shapes() {
    let mut rng = Xs(0x5eed_fa03_2026_0008);
    for &n in &[1025usize, 2048, 16385, 65537] {
        let key = rng.elem();
        let mac = PolyMac { k: key };
        let blocks: Vec<FieldElem> = (0..n).map(|_| rng.elem()).collect();
        // Zero pad: the tag IS the fold value (the same probe the shapes
        // test below the fan threshold uses).
        let mut acc = FieldElem::ZERO;
        for &m in &blocks {
            acc = acc.xor(m).mul(key);
        }
        assert_eq!(
            mac.sign(&blocks, Tag([0u8; 16])).0,
            acc.to_be_bytes(),
            "chunked fold diverged at n={n}"
        );
        let expect = mac.sign(&blocks, Tag([0u8; 16]));
        // The fan-shaped combine: 4 contiguous chunks over the same bounds
        // fold_chunks uses (n/4 sizing), plus empty partials interleaved.
        let q = n / 4;
        let r = n % 4;
        let mut bounds = vec![0usize];
        for c in 0..4 {
            bounds.push(bounds[c] + q + if c < r { 1 } else { 0 });
        }
        let mut partials = Vec::new();
        for w in bounds.windows(2) {
            let (s, e) = (w[0], w[1]);
            if s == e {
                partials.push((FieldElem::ZERO, e));
            } else {
                partials.push((t3s_core::mac::fold_range(key, &blocks, s, e), e));
            }
        }
        partials.insert(2, (FieldElem::ZERO, bounds[2]));
        let got = t3s_core::mac::fold_combine(key, &partials, n);
        assert_eq!(got.to_be_bytes(), expect.0, "combine diverged at n={n}");
    }
}

/// `SessionMac::sign_message`/`verify_message` must produce and accept the
/// same tags as `sign`/`verify` over the materialized blocks, consuming pad
/// in lockstep: four MACs over identical tagpads, a sign pair and a verify
/// pair, each round consuming the same slice index, tags compared and
/// verifies pinned.
#[test]
fn session_mac_message_paths_match_block_paths_in_lockstep() {
    let mut rng = Xs(0x5eed_10c4_2026_0004);
    let key = AffineKey {
        a: rng.elem(),
        b: rng.elem(),
    };
    let tagpad: Vec<u8> = (0..16 * 64).map(|i| (i * 13 + 5) as u8).collect();
    // Fresh MACs every round, so every consume in the round is slice 1 on
    // its own identical pad, the sign pair and the verify pair stay at the
    // same slice index by construction.
    let mk = |d: Direction| {
        SessionMac::new(
            key,
            PadStream::new(StreamId([9; 16]), tagpad.clone().into_boxed_slice()),
            d,
        )
    };
    for _ in 0..60 {
        let p0 = rng.bytes(34);
        let len1 = rng.below(300) as usize;
        let p1 = rng.bytes(len1);
        let parts = [p0.as_slice(), p1.as_slice()];
        let concat: Vec<u8> = p0.iter().chain(p1.iter()).copied().collect();
        let blocks = message_blocks(&concat);
        let mut a_sign = mk(Direction::Send);
        let mut b_sign = mk(Direction::Recv);
        let mut a_ver = mk(Direction::Recv);
        let mut b_ver = mk(Direction::Send);
        let tag_virt = a_sign.sign_message(&parts).expect("tagpad");
        let tag_mat = b_sign.sign(&blocks).expect("tagpad");
        assert_eq!(tag_virt, tag_mat, "virtual and materialized tags diverged");
        // The verify pair sits at the same slice index the sign pair just
        // consumed, so each verify consumes that slice exactly once.
        let v = a_ver.verify_message(&parts, &tag_mat).expect("tagpad");
        let m = b_ver.verify(&blocks, &tag_virt).expect("tagpad");
        assert!(v && m);
        assert_eq!(
            a_sign.consumed(),
            b_sign.consumed(),
            "sign pair pointers drifted"
        );
        assert_eq!(
            a_ver.consumed(),
            b_ver.consumed(),
            "verify pair pointers drifted"
        );
        // A flipped tag byte must be rejected, and burn the slice exactly
        // as a success does, identically on both paths (fresh aligned pair).
        let mut bad = tag_mat;
        bad.0[3] ^= 0x40;
        let mut a_bad = mk(Direction::Recv);
        let mut b_bad = mk(Direction::Send);
        let ra = a_bad.verify_message(&parts, &bad);
        let rb = b_bad.verify(&blocks, &bad.clone());
        assert_eq!(ra, rb, "paths disagree on the flipped tag");
        assert_eq!(ra, Some(false), "a flipped tag must be rejected");
        assert_eq!(
            a_bad.consumed(),
            b_bad.consumed(),
            "failed verify must burn the slice on both paths"
        );
    }
}

// ---------------------------------------------------------------------------
// The fold-multiply kernel: bit-identity with the sequential definition
// ---------------------------------------------------------------------------

/// The grouped kernel's value equals `fold_message`'s for EVERY message
/// size: the sweep below covers every tail shape below 49 bytes, then every
/// exact block count around the width tiers and a few multiples of the
/// group width, each also with every non-multiple tail (the shapes a
/// wire batch actually produces).
#[test]
fn kernel_equals_sequential_over_group_boundary_shapes() {
    let mut rng = Xs(0x5eed_face_2026_0101);
    let key = rng.elem();
    let powers = t3s_core::mac::KeyPowers::new(key);
    for size in 0..=48usize {
        let payload = rng.bytes(size);
        let got = t3s_core::mac::fold_parts_kernel(&powers, &[&payload]);
        let want = t3s_core::mac::fold_message(key, &[&payload]);
        assert_eq!(got, want, "kernel diverged at size {size}");
    }
    for &n in &[
        95usize, 255, 256, 257, 1023, 1024, 1025, 4095, 4096, 4097,
    ] {
        let size = (n - 1) * 16;
        let payload = rng.bytes(size);
        let got = t3s_core::mac::fold_parts_kernel(&powers, &[&payload]);
        let want = t3s_core::mac::fold_message(key, &[&payload]);
        assert_eq!(got, want, "kernel diverged at {n} blocks");
        for r in 1..16usize {
            let payload = rng.bytes(size + r);
            let got = t3s_core::mac::fold_parts_kernel(&powers, &[&payload]);
            let want = t3s_core::mac::fold_message(key, &[&payload]);
            assert_eq!(got, want, "kernel diverged at {n} blocks +{r} bytes");
        }
    }
}

/// The kernel over multi-part encodings, boundary straddles forced, against
/// the sequential fold (the same input class the materialized-encoding test
/// uses for `fold_message` itself).
#[test]
fn kernel_parts_twin_matches_fold_message_over_random_parts() {
    let mut rng = Xs(0x5eed_face_2026_0102);
    for _ in 0..400 {
        let nparts = 1 + rng.below(4) as usize;
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for _ in 0..nparts {
            let len = rng.below(400) as usize;
            parts.push(rng.bytes(len));
        }
        if parts.len() >= 2 {
            parts[0] = rng.bytes(34);
        }
        if parts.len() >= 3 {
            parts[1] = rng.bytes(3);
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let key = rng.elem();
        let powers = t3s_core::mac::KeyPowers::new(key);
        let got = t3s_core::mac::fold_parts_kernel(&powers, &refs);
        let want = t3s_core::mac::fold_message(key, &refs);
        assert_eq!(got, want, "kernel diverged (parts={nparts:?})");
    }
}

/// The kernel's batch twin against `fold_parts_interleaved` over random
/// frame batches (1 to 8 frames, random part counts, straddles included).
#[test]
fn kernel_interleaved_matches_parts_interleaved_over_random_batches() {
    let mut rng = Xs(0x5eed_face_2026_0103);
    for _ in 0..120 {
        let k = 1 + rng.below(8) as usize;
        let frames: Vec<Vec<Vec<u8>>> = (0..k)
            .map(|_| {
                let nparts = 1 + rng.below(3) as usize;
                (0..nparts)
                    .map(|_| {
                        let len = rng.below(300) as usize;
                        rng.bytes(len)
                    })
                    .collect()
            })
            .collect();
        let views: Vec<Vec<&[u8]>> = frames
            .iter()
            .map(|fs| fs.iter().map(|p| p.as_slice()).collect())
            .collect();
        let refs: Vec<&[&[u8]]> = views.iter().map(|v| v.as_slice()).collect();
        let key = rng.elem();
        let powers = t3s_core::mac::KeyPowers::new(key);
        let got = t3s_core::mac::fold_parts_interleaved_kernel(&powers, &refs);
        let want = t3s_core::mac::fold_parts_interleaved(key, &refs);
        assert_eq!(got, want, "kernel batch twin diverged (k={k})");
    }
}
