//! The fold-multiply kernel: powers-grouped Horner with one delayed
//! modular reduction per group of blocks.
//!
//! The sequential Horner fold (`fold_range_virt`, the mathematical
//! definition kept verbatim in `mac`) pays the full field-multiply chain
//! once per block: one carry-less product plus the `x^128` reduction and
//! the product assembly, all on the serial dependency path. This kernel
//! regroups the same sum over fixed powers of the session key so that a
//! group of `g` blocks costs ONE multiply on the serial chain and one
//! reduction, with the `g-1` independent block-weight products running
//! off-path:
//!
//! ```text
//! sum_{i<n} m_i k^{n-i} = (... ((0 ^ m_0) k ^ m_1) k ...) k          (per block)
//!                       = y_in * k^g  ^  sum_t m_{s+t} * k^{g-t}      (per group)
//! ```
//!
//! The block-weight products are accumulated UNREDUCED (a 256-bit
//! polynomial sum, plain XOR), the chained `y * k^g` product stays
//! unreduced too, and the group's output is reduced exactly once by the
//! same `reduce_hi` arithmetic `mul_pmull` has always used. Evaluation
//! order only: the value is bit-identical to the sequential fold for every
//! input, pinned by the differential property suite (multiple-of-group
//! and non-multiple tail shapes both) - the same argument class the
//! chunked fold landed with, so the Lean forgery bounds carry verbatim.
//!
//! Constant-time shape (DD-22 access-flat): every loop bound derives from
//! the message length (public wire metadata, the stance `ct_eq` and
//! `poly_pow` already take); there are no branches on block or key values,
//! no secret-indexed addressing, and the product is one fixed instruction
//! sequence. The width tiers (`g = 4` below 256 blocks, `g = 8` at or
//! above) and the group count derive from the public length alone.
//!
//! Anchors: eprint 2025/2171 section 3.1 (recurrence expansion over fixed
//! key powers, all products computed in parallel on a superscalar
//! processor) and the RustCrypto universal-hashes POLYVAL kernel work.

use crate::field::{reduce_hi, FieldElem};
use crate::mac::PartsWindows;

/// The per-session powers of the fold point: `weights[i] = h^i` for
/// `i = 0..=8` (`weights[0] = ONE`). Built once per session key from seven
/// field multiplies; the fold then spends one multiply on its serial chain
/// per group of blocks instead of one per block.
#[derive(Clone, Copy, Debug)]
pub struct KeyPowers {
    h: FieldElem,
    weights: [FieldElem; 9],
}

impl KeyPowers {
    /// The multiply the power table is raised with: the real field multiply
    /// in every build EXCEPT the kani proof build, where the vector
    /// intrinsic is not a construct the verifier can translate - there the
    /// identical soft product (test-pinned to the pmull form by
    /// `product256_forms_are_identical`) plus the same reduction produces
    /// the identical table.
    pub fn new(h: FieldElem) -> Self {
        fn field_mul_ref(a: u128, b: u128) -> u128 {
            #[cfg(kani)]
            {
                let (lo, hi) = product256(a, b);
                lo ^ crate::field::reduce_hi(hi)
            }
            #[cfg(not(kani))]
            {
                FieldElem(a).mul(FieldElem(b)).0
            }
        }
        let mut weights = [FieldElem::ZERO; 9];
        weights[0] = FieldElem::ONE;
        weights[1] = h;
        weights[2] = FieldElem(field_mul_ref(h.0, h.0));
        for i in 3..9 {
            let prev = weights[i - 1].0;
            weights[i] = FieldElem(field_mul_ref(prev, h.0));
        }
        KeyPowers { h, weights }
    }

    /// The fold point the powers were raised from (the session's secret
    /// affine fold point `a`, public within the session like the key).
    pub fn key(&self) -> FieldElem {
        self.h
    }
}

/// The unreduced 128x128 carry-less product as `(low, high)` 128-bit
/// halves. aarch64 with the `aes` target feature: three `vmull.p64`
/// (Karatsuba, the measured winner at both chain and independent
/// positions on this silicon). Everywhere else, and in the `kani` proof
/// build (where the vector intrinsic is not available to the verifier),
/// the same Karatsuba shape over a shift-add 64x64 primitive - the two
/// forms are pinned identical by `product256_forms_are_identical`.
#[cfg(any(
    not(all(target_arch = "aarch64", target_feature = "aes")),
    kani,
    test
))]
pub(crate) mod soft {
    fn pmul64_soft(a: u64, b: u64) -> u128 {
        let mut acc: u128 = 0;
        let mut a = a as u128;
        let mut i = 0;
        while i < 64 {
            acc ^= a & (((b >> i) & 1) as u128).wrapping_neg();
            a <<= 1;
            i += 1;
        }
        acc
    }

    pub fn product256_soft(a: u128, b: u128) -> (u128, u128) {
        let (a0, a1) = (a as u64, (a >> 64) as u64);
        let (b0, b1) = (b as u64, (b >> 64) as u64);
        let l = pmul64_soft(a0, b0);
        let h = pmul64_soft(a1, b1);
        let m = pmul64_soft(a0 ^ a1, b0 ^ b1) ^ l ^ h;
        (l ^ (m << 64), h ^ (m >> 64))
    }
}

#[cfg(any(
    not(all(target_arch = "aarch64", target_feature = "aes")),
    kani,
    test
))]
use soft::product256_soft;

#[cfg(any(
    not(all(target_arch = "aarch64", target_feature = "aes")),
    kani
))]
#[inline]
fn product256(a: u128, b: u128) -> (u128, u128) {
    product256_soft(a, b)
}

#[cfg(all(target_arch = "aarch64", target_feature = "aes", not(kani)))]
#[inline]
fn product256(a: u128, b: u128) -> (u128, u128) {
    let clmul = t3s_clmul::pmul64;
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let l = clmul(a0, b0);
    let h = clmul(a1, b1);
    let m = clmul(a0 ^ a1, b0 ^ b1) ^ l ^ h;
    (l ^ (m << 64), h ^ (m >> 64))
}

/// The grouped kernel over `n` blocks of a virtual source. Widths: `g = 4`
/// below 256 blocks, `g = 8` at or above; every group (the final short one
/// included) takes the same shape, so the tail a batch does not divide
/// evenly is just a smaller group with the same algebra.
pub(crate) fn fold_grouped(
    key: &KeyPowers,
    n: usize,
    block: &impl Fn(usize) -> FieldElem,
) -> FieldElem {
    let g = if n < 256 { 4 } else { 8 };
    let mut y = FieldElem::ZERO;
    let mut s = 0;
    while s < n {
        let t = (n - s).min(g);
        // The group's block-weight products, accumulated unreduced: each
        // block m_{s+i} carries weight k^{t-i}.
        let mut w0 = 0u128;
        let mut w1 = 0u128;
        for i in 0..t {
            let (pl, ph) = product256(block(s + i).0, key.weights[t - i].0);
            w0 ^= pl;
            w1 ^= ph;
        }
        // One chained multiply by k^t, fold the weights in, reduce once.
        let (cl, ch) = product256(y.0, key.weights[t].0);
        y = FieldElem((cl ^ w0) ^ reduce_hi(ch ^ w1));
        s += t;
    }
    y
}

/// The grouped kernel applied to the message encoding of `parts`, exactly
/// the encoding [`crate::mac::fold_message`] evaluates (length block, then
/// zero-padded 16-byte windows over the concatenated parts). The blocks
/// are read lazily from the parts' own memory: no block vector is
/// materialized, so the kernel path drops the per-frame 16-byte-per-block
/// copy the transport used to pay before folding. The two-part shape the
/// transport actually folds (a short header part and the payload) takes a
/// specialized reader with no part-boundary walk; every other shape walks
/// the general windows.
pub fn fold_parts_kernel(key: &KeyPowers, parts: &[&[u8]]) -> FieldElem {
    if let [hdr, payload] = parts {
        if hdr.len() < 16 {
            return fold_two_part_kernel(key, hdr, payload);
        }
    }
    if let [only] = parts {
        // One part encodes exactly like the two-part shape with an empty
        // header (the empty part contributes no bytes to the concatenation).
        return fold_two_part_kernel(key, &[], only);
    }
    assert!(parts.len() <= 8, "fold_parts_kernel supports at most 8 parts");
    let w = PartsWindows::new(parts);
    fold_grouped(key, w.count(), &|i| w.block(i))
}

/// The two-part reader: block 0 is the length block, later blocks are
/// 16-byte windows over `hdr || payload` with at most the first one
/// straddling the boundary (the header is under 16 bytes on every transport
/// frame). Lengths are public wire metadata, so branching on them is the
/// established public-metadata stance.
fn fold_two_part_kernel(key: &KeyPowers, hdr: &[u8], payload: &[u8]) -> FieldElem {
    let total = hdr.len() + payload.len();
    let n = 1 + total.div_ceil(16);
    let hlen = hdr.len();
    let block = |i: usize| -> FieldElem {
        if i == 0 {
            let mut len_block = [0u8; 16];
            len_block[8..].copy_from_slice(&(total as u64).to_be_bytes());
            return FieldElem::from_be_bytes(&len_block);
        }
        let lo = (i - 1) * 16;
        let hi = (lo + 16).min(total);
        if lo >= hlen && hi - lo == 16 {
            let off = lo - hlen;
            FieldElem::from_be_bytes(
                payload[off..off + 16]
                    .try_into()
                    .expect("full 16-byte window"),
            )
        } else {
            let mut blk = [0u8; 16];
            let mut written = 0;
            if lo < hlen {
                written = hlen - lo;
                blk[..written].copy_from_slice(&hdr[lo..hlen]);
            }
            let off = lo.saturating_sub(hlen);
            blk[written..hi - lo].copy_from_slice(&payload[off..off + (hi - lo - written)]);
            FieldElem::from_be_bytes(&blk)
        }
    };
    fold_grouped(key, n, &block)
}

/// The grouped kernel over a MATERIALIZED block vector, the twin of
/// [`crate::mac::fold_range`] (same value for the same range; pinned by the
/// differential suite).
pub fn fold_blocks_kernel(key: &KeyPowers, blocks: &[FieldElem]) -> FieldElem {
    fold_grouped(key, blocks.len(), &|i| blocks[i])
}

/// The kernel twin of [`crate::mac::fold_parts_interleaved`]: frame f's
/// value is bit-identical to `fold_message(key, frames[f])` (pinned by the
/// differential suite), evaluated one frame at a time by the grouped
/// kernel - the group's independent weight products already keep the
/// multiplier pipe fed, so no cross-frame lockstep is needed.
pub fn fold_parts_interleaved_kernel(
    key: &KeyPowers,
    frames: &[&[&[u8]]],
) -> alloc::vec::Vec<FieldElem> {
    frames
        .iter()
        .map(|fs| fold_parts_kernel(key, fs))
        .collect()
}

#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
#[cfg(test)]
mod tests {
    use super::*;

    /// The portable product form (what the kani proof build evaluates) is
    /// IDENTICAL to the shipped pmull form, over random operands.
    #[test]
    fn product256_forms_are_identical() {
        let mut x: u64 = 0x5eed_1234_abcd_0001;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..200 {
            let a = ((next() as u128) << 64) | next() as u128;
            let b = ((next() as u128) << 64) | next() as u128;
            assert_eq!(product256(a, b), product256_soft(a, b));
        }
    }
}
