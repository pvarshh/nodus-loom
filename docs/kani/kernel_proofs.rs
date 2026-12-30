//! Kani bounded proofs - the fold-multiply kernel's recombine and reduction
//! arithmetic.
//!
//! Wiring: declared from `crates/t3s-core/src/lib.rs` as
//! `#[cfg(kani)] #[path = "../../../docs/kani/kernel_proofs.rs"] mod kani_kernel_proofs;`
//! so ordinary builds and tests never compile this file; only `cargo kani` does.
//!
//! What is proven here is the KERNEL'S ALGEBRA: the delayed group reduction
//! and the powers-grouped recombine, against in-harness reference forms
//! built from the 128-iteration mask shift-add multiply (`mul_shift_add`'s
//! shape, the mathematical definition's portable twin). The shipped pmull
//! product form's identity with this shift-add reference is pinned
//! separately by the unit tests (`mul_matches_branched_reference_over_
//! random_operands` and the kernel's `product256_forms_are_identical`), so
//! the two together close the chain from the hardware instruction to the
//! group algebra. The kernel compiles its shift-add product form under
//! `cfg(kani)` precisely so this harness can reason about it without the
//! verifier modeling the vector intrinsic.
//!
//! Unwinding discipline (per docs/kani/core_proofs.rs): bounds are sized to
//! the worst-case cumulative trip count of the hottest loop head; a harness
//! counts as verified ONLY with zero "Not unwinding" warnings in its log.

use crate::field::{reduce_hi, FieldElem};
use crate::kernel::{fold_parts_kernel, KeyPowers};

/// The 128-iteration mask-selected shift-and-add field multiply, the
/// mathematical definition's portable form (verbatim `mul_shift_add`
/// shape), written here so the proof compares the kernel against an
/// independent reference rather than against itself.
fn ref_mul(a: u128, b: u128) -> u128 {
    let mut acc: u128 = 0;
    let mut a = a;
    let b = b;
    let mut i = 0;
    while i < 128 {
        acc ^= a & ((b >> i) & 1).wrapping_neg();
        let top = a >> 127;
        a <<= 1;
        a ^= top.wrapping_neg() & FieldElem::REDUCE_LOW;
        i += 1;
    }
    acc
}

/// Proof 1: the delayed group reduction `reduce_hi` is exactly
/// `hi * (x^7 + x^2 + x + 1) mod x^128` for arbitrary 128-bit hi. The
/// reference builds the FULL 256-bit product with the shift-add primitive
/// (an independent accumulator shape: low half, high half, one re-entry of
/// the top spill, which is at most 7 bits and cannot spill again - the
/// proof checks that arithmetic fact numerically for symbolic inputs).
#[kani::proof]
#[kani::unwind(64)]
fn kernel_reduction_is_the_field_reduction() {
    let hi: u128 = kani::any();
    let c: u128 = FieldElem::REDUCE_LOW;
    // Full 256-bit product of hi and the 8-bit constant, shift-add.
    let mut lo: u128 = 0;
    let mut top: u128 = 0;
    let mut i = 0;
    while i < 8 {
        let mask = (((c >> i) & 1) as u128).wrapping_neg();
        lo ^= (hi << i) & mask;
        if i > 0 {
            top ^= (hi >> (128 - i)) & mask;
        }
        i += 1;
    }
    // One re-entry of the high half (<= 7 bits): its product with the
    // constant fits in 14 bits, no second spill.
    let mut reentry: u128 = 0;
    let mut j = 0;
    while j < 8 {
        let mask = (((c >> j) & 1) as u128).wrapping_neg();
        reentry ^= (top << j) & mask;
        j += 1;
    }
    assert_eq!(reduce_hi(hi), lo ^ reentry);
}

/// Check 2 (concrete shapes, not a symbolic proof): the powers-grouped
/// kernel equals the sequential definition on concrete inputs at one full
/// group and at a group-plus-tail shape. This exercises the real wiring -
/// the weights table, the unreduced weight accumulation, the chained
/// multiply, and the delayed reduction - against the shift-add reference;
/// the symbolic core of the algebra is Proof 1 above, and the runtime
/// differential suite pins every shape.
#[kani::proof]
#[kani::unwind(600)]
fn kernel_grouped_matches_sequential_concrete_shapes() {
    // One full group of 4 (g = 4 tier).
    let blocks: [u128; 4] = [
        0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210_fedc_ba98_7654_3210,
        0x0f0f_0f0f_f0f0_f0f0_5555_5555_aaaa_aaaa,
        0xdead_beef_cafe_f00d_1234_5678_9abc_def0,
    ];
    let h: u128 = 0xa5a5_5a5a_5a5a_a5a5_a5a5_5a5a_5a5a_a5a5;
    let mut bytes = [0u8; 64];
    for (i, blk) in blocks.iter().enumerate() {
        bytes[i * 16..(i + 1) * 16].copy_from_slice(&blk.to_be_bytes());
    }
    let powers = KeyPowers::new(FieldElem(h));
    let got = fold_parts_kernel(&powers, &[&bytes]);
    // The parts encoding prepends the length block (total big-endian in
    // the low 8 bytes), then the windows: the reference walks the same
    // encoding through the shift-add multiply.
    let mut want: u128 = ref_mul(64, h);
    for blk in blocks {
        want = ref_mul(want ^ blk, h);
    }
    assert_eq!(got, FieldElem(want));

    // Four blocks plus a 5-block tail (a group boundary + a short tail
    // group, the shape a wire batch leaves behind).
    let mut bytes9 = [0u8; 144];
    for i in 0..9 {
        bytes9[i * 16..(i + 1) * 16].copy_from_slice(&blocks[i % 4].to_be_bytes());
    }
    let got9 = fold_parts_kernel(&powers, &[&bytes9]);
    let mut want9: u128 = ref_mul(144, h);
    for i in 0..9 {
        want9 = ref_mul(want9 ^ blocks[i % 4], h);
    }
    assert_eq!(got9, FieldElem(want9));
}
