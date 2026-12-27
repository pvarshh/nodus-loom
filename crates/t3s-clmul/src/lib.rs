//! The workspace's single quarantined `unsafe` site.
//!
//! `t3s-core` and `t3s-groups` hold `#![forbid(unsafe_code)]`, the whole
//! data path is unsafe-free by construction, and that guarantee survives
//! every optimization. The ONE instruction that cannot be expressed safely
//! is the AArch64 polynomial multiply (`vmull.p64` / FEAT_PMULL): the
//! hardware carry-less multiplier that turns a ~128-iteration shift-and-add
//! field multiply into three instructions. It is wrapped here as a single
//! safe function, so the data-path crates stay unsafe-free while calling it.
//!
//! Nothing cryptographic lives in this crate, there is no key material, no
//! protocol logic, no state: it is one pure arithmetic instruction over two
//! `u64`s, the same operation the shift-and-add loop performs bit by bit.
//! Bit-identity with the software path is pinned by the differential tests
//! in both consuming crates (`mul_matches_branched_reference_…`), which keep
//! the original branched loop as the mathematical definition.
//!
//! The `allow(unsafe_code)` is crate-scoped and load-bearing ONLY for the
//! one function below; the safety comment there is the audited surface.
#![no_std]
#![allow(unsafe_code)]

/// The 64×64→128 carry-less product: bit `i` of the result is the
/// coefficient of `x^i` of the polynomial product of `a` and `b` read as
/// bit-strings over GF(2). Data-independent by construction: one vector
/// instruction, no branches, no memory access.
///
/// This function is compiled only under the same gate the consumers apply:
/// `target_arch = "aarch64"` with the `aes` target feature (which carries
/// FEAT_PMULL on every ARMv8.0+ CPU rustc models; Apple silicon qualifies at
/// baseline). On any other target this crate compiles to an empty unit and
/// consumers use their software multiply.
#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
pub fn pmul64(a: u64, b: u64) -> u128 {
    // SAFETY: `vmull_p64` is a pure arithmetic vector instruction over two
    // plain `u64`s, no memory access, no branches, no state. Its `unsafe`
    // attests only the required target feature, which the cfg gate above
    // guarantees at compile time (`aes` implies `pmull` in rustc's AArch64
    // feature graph).
    unsafe { core::arch::aarch64::vmull_p64(a, b) }
}

/// XOR equal-length buffers in place, 16 bytes per iteration: one NEON
/// load, one `veor`, one store. Strictly sequential addresses, no branches,
/// no data-shaped control flow (DD-22 access-flat by construction). NEON is
/// baseline on every aarch64 target rustc models, so this is gated only on
/// the architecture, unlike the PMULL multiply.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn xor16(dst: &mut [u8], src: &[u8]) {
    use core::arch::aarch64::{vld1q_u8, veorq_u8, vst1q_u8};
    debug_assert_eq!(dst.len(), src.len());
    let n = dst.len() - dst.len() % 16;
    let (d16, dtail) = dst.split_at_mut(n);
    let (s16, stail) = src.split_at(n);
    for (d, s) in d16.chunks_exact_mut(16).zip(s16.chunks_exact(16)) {
        // SAFETY: plain aligned-size loads and stores of 16 bytes through
        // borrowed slices; the intrinsics' `unsafe` attests nothing beyond
        // running on aarch64, which the cfg gate guarantees.
        unsafe {
            let dv = vld1q_u8(d.as_ptr());
            let sv = vld1q_u8(s.as_ptr());
            vst1q_u8(d.as_mut_ptr(), veorq_u8(dv, sv));
        }
    }
    for (d, s) in dtail.iter_mut().zip(stail) {
        *d ^= *s;
    }
}
