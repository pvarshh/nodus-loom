//! The workspace's single quarantined `unsafe` site.
//!
//! `t3s-core` and `t3s-groups` hold `#![forbid(unsafe_code)]`  - the whole
//! data path is unsafe-free by construction, and that guarantee survives
//! every optimization. The ONE instruction that cannot be expressed safely
//! is the AArch64 polynomial multiply (`vmull.p64` / FEAT_PMULL): the
//! hardware carry-less multiplier that turns a ~128-iteration shift-and-add
//! field multiply into three instructions. It is wrapped here as a single
//! safe function, so the data-path crates stay unsafe-free while calling it.
//!
//! Nothing cryptographic lives in this crate  - there is no key material, no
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
/// This function is compiled only under the same gate the consumers apply  - 
/// `target_arch = "aarch64"` with the `aes` target feature (which carries
/// FEAT_PMULL on every ARMv8.0+ CPU rustc models; Apple silicon qualifies at
/// baseline). On any other target this crate compiles to an empty unit and
/// consumers use their software multiply.
#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
pub fn pmul64(a: u64, b: u64) -> u128 {
    // SAFETY: `vmull_p64` is a pure arithmetic vector instruction over two
    // plain `u64`s  - no memory access, no branches, no state. Its `unsafe`
    // attests only the required target feature, which the cfg gate above
    // guarantees at compile time (`aes` implies `pmull` in rustc's AArch64
    // feature graph).
    unsafe { core::arch::aarch64::vmull_p64(a, b) }
}
