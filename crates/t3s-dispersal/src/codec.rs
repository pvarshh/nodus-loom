//! The sharing codecs: Yamamoto ramp, direct polynomial ramp, IDA.
use alloc::vec::Vec;
use t3s_core::field8::{eval_points, Gf8};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispersalError {
    TooFewShares {
        have: usize,
        need: usize,
    },
    DuplicateShareIndex,
    ShareIndexOutOfRange {
        index: usize,
        shares: usize,
    },
    /// A share's byte length does not match the encoding's group count —
    /// a truncated or foreign share (checked in release builds too; a
    /// length-desynced decode must fail loudly, never index out of bounds).
    ShareLengthMismatch {
        index: usize,
        expected: usize,
        got: usize,
    },
    /// A stored share's WC-MAC tag did not verify (client layer): tampered
    /// or rolled-back share.
    ShareTagMismatch {
        share_index: usize,
    },
    /// The caller's pad/mask stream ran out (or is already past the
    /// positionally derived offset — pad streams never rewind, I1/I7).
    PadStreamExhausted,
    SingularSystem,
    SecretTooLargeForGf8Group,
    BadParameters,
}

impl core::fmt::Display for DispersalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DispersalError::TooFewShares { have, need } => {
                write!(f, "need {} shares, have {}", need, have)
            }
            DispersalError::DuplicateShareIndex => write!(f, "duplicate share index"),
            DispersalError::ShareIndexOutOfRange { index, shares } => {
                write!(f, "share index {} out of range (n = {})", index, shares)
            }
            DispersalError::ShareLengthMismatch {
                index,
                expected,
                got,
            } => {
                write!(
                    f,
                    "share {} has {} bytes, expected {}",
                    index, got, expected
                )
            }
            DispersalError::ShareTagMismatch { share_index } => {
                write!(
                    f,
                    "WC-MAC tag mismatch on share {} (tampered or rolled back)",
                    share_index
                )
            }
            DispersalError::PadStreamExhausted => {
                write!(f, "pad/mask stream exhausted (never rewinds)")
            }
            DispersalError::SingularSystem => write!(f, "recovery system singular"),
            DispersalError::SecretTooLargeForGf8Group => {
                write!(f, "parameter set exceeds GF(2^8) capacity")
            }
            DispersalError::BadParameters => write!(f, "bad codec parameters"),
        }
    }
}

impl core::error::Error for DispersalError {}

/// Solve the k×k system `A·x = b` for each column of `b` (b is k columns of
/// m right-hand sides). Gaussian elimination over GF(2^8); returns `None` on
/// a singular matrix.
fn gauss_solve_columns(a: &[Vec<Gf8>], b: &[Vec<Gf8>]) -> Option<Vec<Vec<Gf8>>> {
    let k = a.len();
    debug_assert!(a.iter().all(|r| r.len() == k), "square system required");
    let m = b.first().map(|c| c.len()).unwrap_or(0);
    // Augmented working copy.
    let mut rows: Vec<Vec<Gf8>> = a.to_vec();
    let mut rhs: Vec<Vec<Gf8>> = b.to_vec();
    for col in 0..k {
        // Find pivot.
        let pivot = (col..k).find(|&r| rows[r][col].0 != 0)?;
        rows.swap(col, pivot);
        rhs.swap(col, pivot);
        let inv = rows[col][col].inverse();
        // Normalize pivot row.
        for v in rows[col].iter_mut().skip(col) {
            *v = v.mul(inv);
        }
        for v in rhs[col].iter_mut() {
            *v = v.mul(inv);
        }
        // Eliminate below and above.
        for r in 0..k {
            if r == col || rows[r][col].0 == 0 {
                continue;
            }
            let factor = rows[r][col];
            for c in col..k {
                rows[r][c] = rows[r][c].xor(rows[col][c].mul(factor));
            }
            for c in 0..m {
                rhs[r][c] = rhs[r][c].xor(rhs[col][c].mul(factor));
            }
        }
    }
    Some(rhs)
}

/// Dimension of the null space of `rows` (m rows, k columns), via
/// row-reduction — the grace-window equivocation measure. Public: the
/// leak-quantification harness (OQ-21's acceptance test) builds on it.
pub fn null_space_dim(rows: &[Vec<Gf8>], k: usize) -> usize {
    let mut rows: Vec<Vec<Gf8>> = rows.to_vec();
    let mut rank = 0usize;
    let mut col = 0usize;
    while rank < rows.len() && col < k {
        let pivot = (rank..rows.len()).find(|&r| rows[r][col].0 != 0);
        if let Some(p) = pivot {
            rows.swap(rank, p);
            let inv = rows[rank][col].inverse();
            for v in rows[rank].iter_mut().skip(col) {
                *v = v.mul(inv);
            }
            for r in 0..rows.len() {
                if r != rank && rows[r][col].0 != 0 {
                    let f = rows[r][col];
                    for c in col..k {
                        rows[r][c] = rows[r][c].xor(rows[rank][c].mul(f));
                    }
                }
            }
            rank += 1;
        }
        col += 1;
    }
    k - rank
}

/// A basis of the null space of `rows` (m rows, `width` columns), by RREF
/// with free-variable back-substitution: one vector per free column, each
/// in the kernel (the invariant tests re-check `rows·v = 0` memberwise) and
/// the whole set independent. `width − rank(rows)` vectors. The
/// grace-window harness measures the secret's residual ambiguity through
/// this (project the kernel onto the secret coordinates and take its rank).
pub fn kernel_basis(rows: &[Vec<Gf8>], width: usize) -> Vec<Vec<Gf8>> {
    let mut m: Vec<Vec<Gf8>> = rows.to_vec();
    let mut pivots: Vec<usize> = Vec::new();
    let mut rank = 0usize;
    for col in 0..width {
        let pivot = (rank..m.len()).find(|&r| m[r][col].0 != 0);
        if let Some(p) = pivot {
            m.swap(rank, p);
            let inv = m[rank][col].inverse();
            for v in m[rank].iter_mut().skip(col) {
                *v = v.mul(inv);
            }
            for r in 0..m.len() {
                if r != rank && m[r][col].0 != 0 {
                    let f = m[r][col];
                    for c in col..width {
                        m[r][c] = m[r][c].xor(m[rank][c].mul(f));
                    }
                }
            }
            pivots.push(col);
            rank += 1;
        }
    }
    (0..width)
        .filter(|c| !pivots.contains(c))
        .map(|f| {
            let mut v = vec![Gf8::ZERO; width];
            v[f] = Gf8::ONE;
            for (i, &p) in pivots.iter().enumerate() {
                v[p] = m[i][f];
            }
            v
        })
        .collect()
}

/// OQ-21's acceptance object: the grace-window leak profile of a ramp,
/// closed form. For a (ℓ, t, n) ramp with k = ℓ = `recover`, a capture of
/// `captured` shares leaves the group secret's equivocation at
/// `k − max(captured, t)` of its L = k−t dimensions (zero above k): perfect
/// below t, `((k−m)/L)·H(X)` in the grace window — leakage GROWS with m
/// (IMPL-NOTES §1.8's reading of Yamamoto's eq) — and nothing left at k.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraceLeak {
    pub captured: usize,
    /// Free secret dimensions per group: `k − max(m, t)`, clamped at zero.
    pub equivocation_dim: usize,
    /// The group secret's full dimension (L = ℓ−t).
    pub secret_dim: usize,
    /// Leaked dimensions: `secret_dim − equivocation_dim`.
    pub leak_dim: usize,
}

impl GraceLeak {
    /// Equivocation as an exact rational of the group secret:
    /// `(numerator, denominator)` — Yamamoto's `((k−m)/L)·H(X)` form in the
    /// grace window, `(1, 1)` below the privacy threshold, `(0, 1)` at and
    /// above recovery.
    pub fn equivocation_ratio(&self) -> (usize, usize) {
        (self.equivocation_dim, self.secret_dim)
    }
}

/// The closed-form grace-window profile for a (ℓ, t, n) Yamamoto ramp
/// (ℓ = `recover`, t = `privacy`) at `captured` shares. Pairs with
/// [`measured_grace_equivocation`], which derives the same number from the
/// linear algebra instead of the formula — OQ-21's acceptance test is their
/// agreement at every capture count.
pub fn grace_leak_profile(
    recover: usize,
    privacy: usize,
    captured: usize,
) -> Result<GraceLeak, DispersalError> {
    if privacy == 0 || privacy >= recover {
        return Err(DispersalError::BadParameters);
    }
    let l = recover - privacy;
    let equivocation_dim = recover.saturating_sub(captured.max(privacy));
    Ok(GraceLeak {
        captured,
        equivocation_dim,
        secret_dim: l,
        leak_dim: l - equivocation_dim,
    })
}

/// The MEASURED equivocation dimension: build the evaluation rows of the
/// first `captured` share points, take the kernel of the full (mask ‖
/// secret) system, project the kernel onto the secret coordinates
/// (`privacy..recover`), and take the projection's rank — the secret's
/// residual freedom given the captured shares, straight from the linear
/// algebra with no formula involved.
pub fn measured_grace_equivocation(
    recover: usize,
    privacy: usize,
    captured: usize,
) -> Result<usize, DispersalError> {
    if privacy == 0 || privacy >= recover || recover > 255 || captured > 255 {
        return Err(DispersalError::BadParameters);
    }
    let k = recover;
    let t = privacy;
    let l = k - t;
    let points = eval_points(captured);
    let rows: Vec<Vec<Gf8>> = points
        .iter()
        .map(|&x| (0..k).map(|c| gf8_pow(x, c as u32)).collect())
        .collect();
    let basis = kernel_basis(&rows, k);
    let projected: Vec<Vec<Gf8>> = basis
        .iter()
        .map(|v| (t..k).map(|c| v[c]).collect())
        .collect();
    let rank = l - null_space_dim(&projected, l);
    Ok(rank)
}

/// `x^e` by square-and-multiply (free function: Gf8 is a foreign type, so
/// inherent impls are not available here).
fn gf8_pow(x: Gf8, mut e: u32) -> Gf8 {
    let mut result = Gf8::ONE;
    let mut base = x;
    while e > 0 {
        if e & 1 == 1 {
            result = result.mul(base);
        }
        base = base.mul(base);
        e >>= 1;
    }
    result
}

/// The Vandermonde matrix `V[r][c] = x_r^c` for share points `x`.
fn vandermonde(points: &[Gf8], width: usize) -> Vec<Vec<Gf8>> {
    points
        .iter()
        .map(|&x| (0..width).map(|c| gf8_pow(x, c as u32)).collect())
        .collect()
}

/// Invert a square GF(2^8) matrix by solving `A·x = e_c` for every unit
/// column via [`gauss_solve_columns`]. Row-major: `inv[r][c] = (A⁻¹)[r][c]`.
fn invert_matrix(a: &[Vec<Gf8>]) -> Option<Vec<Vec<Gf8>>> {
    let k = a.len();
    let identity_rhs: Vec<Vec<Gf8>> = (0..k)
        .map(|r| {
            (0..k)
                .map(|c| if c == r { Gf8::ONE } else { Gf8::ZERO })
                .collect()
        })
        .collect();
    gauss_solve_columns(a, &identity_rhs)
}

/// The inverse of the Vandermonde matrix at `points` (distinct nonzero
/// points ⟹ any square Vandermonde submatrix is invertible).
fn vandermonde_inverse(points: &[Gf8]) -> Option<Vec<Vec<Gf8>>> {
    let k = points.len();
    invert_matrix(&vandermonde(points, k))
}

/// Evaluate group-major coefficients at every share point:
/// `coeffs[g·width + c]` is coefficient `c` of group `g`'s polynomial, and
/// the returned vector holds, per point, that point's one byte per group —
/// the share layout. `n·width` field mults per group.
///
/// The inner loop runs over the BYTE POSITION with the multiplier held
/// constant (`powers[c]` is fixed per (point, coefficient)) — the
/// vectorizable shape, identical to IDA's stripe loops: the compiler lowers
/// the Russian-peasant multiply against a constant into a branchless
/// masked-XOR chain it can SIMD across bytes. The naive per-group Horner
/// form (4-byte inner loop, data-varying multiplier) computes the same
/// arithmetic at a fraction of the rate — layout is the optimization here,
/// not tables (DD-22 keeps the multiply table-free and access-flat).
fn eval_group_major_coeffs(points: &[Gf8], coeffs: &[u8], width: usize) -> Vec<Vec<u8>> {
    debug_assert!(coeffs.len() % width == 0, "coeffs must be group-major");
    let groups = coeffs.len() / width;
    // Transpose to coefficient-major: cm[c·groups + g].
    let mut cm = vec![0u8; coeffs.len()];
    for g in 0..groups {
        for c in 0..width {
            cm[c * groups + g] = coeffs[g * width + c];
        }
    }
    points
        .iter()
        .map(|&x| {
            let mut powers = Vec::with_capacity(width);
            let mut p = Gf8::ONE;
            for _ in 0..width {
                powers.push(p);
                p = p.mul(x);
            }
            let mut out = vec![0u8; groups];
            for c in 0..width {
                let a = powers[c];
                let row = &cm[c * groups..(c + 1) * groups];
                for (dst, &src) in out.iter_mut().zip(row) {
                    *dst ^= a.mul(Gf8(src)).0;
                }
            }
            out
        })
        .collect()
}

/// A pre-solved recovery system for one survivor set: the inverse of the
/// Vandermonde matrix at the surviving shares' points. Solving once per
/// survivor set and reusing it per block is what makes streaming recovery
/// linear in the data (`k` field mults per recovered byte) instead of a
/// fresh elimination per group.
pub struct RampSolver {
    /// Row-major `(width × width)` inverse: `vinv[c][r]` multiplies the r-th
    /// chosen share's byte into recovered coefficient `c`.
    vinv: Vec<Vec<Gf8>>,
    /// First secret coordinate in the coefficient vector (t: the mask
    /// degree bound — masks occupy `0..secret_off`).
    secret_off: usize,
    /// Secret symbols per group (L, or ℓ for the direct ramp).
    secret_width: usize,
    /// Coefficient vector width (k for the Yamamoto ramp, t+ℓ direct).
    width: usize,
}

impl RampSolver {
    /// Build the solver for `indices` (1-based share indices, distinct).
    /// All indices must lie in `1..=255` (the fixed point set).
    pub fn new(
        indices: &[usize],
        secret_off: usize,
        secret_width: usize,
    ) -> Result<RampSolver, DispersalError> {
        if indices.is_empty() || secret_off == 0 || secret_width == 0 {
            return Err(DispersalError::BadParameters);
        }
        let mut seen = [false; 256];
        for &idx in indices {
            if idx == 0 || idx > 255 {
                return Err(DispersalError::ShareIndexOutOfRange {
                    index: idx,
                    shares: 255,
                });
            }
            if seen[idx] {
                return Err(DispersalError::DuplicateShareIndex);
            }
            seen[idx] = true;
        }
        let points: Vec<Gf8> = indices.iter().map(|&i| Gf8(i as u8)).collect();
        let vinv = vandermonde_inverse(&points).ok_or(DispersalError::SingularSystem)?;
        Ok(RampSolver {
            vinv,
            secret_off,
            secret_width,
            width: indices.len(),
        })
    }

    /// Number of shares this solver consumes per block (its system width).
    pub fn shares_consumed(&self) -> usize {
        self.width
    }

    /// Recover one block: `share_blocks[r]` is the r-th chosen share's bytes
    /// for this block (one byte per group, all equal length). Appends
    /// `secret_width` bytes per group to `out` — group-major secret order.
    /// The caller truncates against the true secret length.
    pub fn decode_block_into(
        &self,
        share_blocks: &[&[u8]],
        out: &mut Vec<u8>,
    ) -> Result<(), DispersalError> {
        if share_blocks.len() != self.width {
            return Err(DispersalError::TooFewShares {
                have: share_blocks.len(),
                need: self.width,
            });
        }
        let groups = share_blocks[0].len();
        for (r, bytes) in share_blocks.iter().enumerate() {
            if bytes.len() != groups {
                return Err(DispersalError::ShareLengthMismatch {
                    index: r,
                    expected: groups,
                    got: bytes.len(),
                });
            }
        }
        // The vectorizable shape (same arithmetic as the per-group form):
        // hold the multiplier `vinv[c][r]` constant and run the inner loop
        // over the byte position — see `eval_group_major_coeffs`.
        let mut acc = vec![0u8; self.width * groups];
        for c in 0..self.width {
            for r in 0..self.width {
                let a = self.vinv[c][r];
                if a.0 == 0 {
                    continue;
                }
                let row = &share_blocks[r][..groups];
                for (dst, &src) in acc[c * groups..(c + 1) * groups].iter_mut().zip(row) {
                    *dst ^= a.mul(Gf8(src)).0;
                }
            }
        }
        for g in 0..groups {
            for c in self.secret_off..self.secret_off + self.secret_width {
                out.push(acc[c * groups + g]);
            }
        }
        Ok(())
    }

    /// Recover the FULL coefficient vector per group (masks included) —
    /// the proactive re-sharing primitive's input (`reshare` re-mints
    /// shares from these with fresh masks). Appends `width` bytes per group,
    /// group-major.
    pub fn coeffs_block_into(
        &self,
        share_blocks: &[&[u8]],
        out: &mut Vec<u8>,
    ) -> Result<(), DispersalError> {
        if share_blocks.len() != self.width {
            return Err(DispersalError::TooFewShares {
                have: share_blocks.len(),
                need: self.width,
            });
        }
        let groups = share_blocks[0].len();
        for (r, bytes) in share_blocks.iter().enumerate() {
            if bytes.len() != groups {
                return Err(DispersalError::ShareLengthMismatch {
                    index: r,
                    expected: groups,
                    got: bytes.len(),
                });
            }
        }
        // Vectorizable shape, as in `decode_block_into`.
        let mut acc = vec![0u8; self.width * groups];
        for c in 0..self.width {
            for r in 0..self.width {
                let a = self.vinv[c][r];
                if a.0 == 0 {
                    continue;
                }
                let row = &share_blocks[r][..groups];
                for (dst, &src) in acc[c * groups..(c + 1) * groups].iter_mut().zip(row) {
                    *dst ^= a.mul(Gf8(src)).0;
                }
            }
        }
        for g in 0..groups {
            for c in 0..self.width {
                out.push(acc[c * groups + g]);
            }
        }
        Ok(())
    }
}

/// Common shape of the two ramps (the menu's (ℓ, t, n) with recovery and
/// privacy thresholds called out explicitly — no cryptic single letters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamamotoRamp {
    /// Recovery threshold: any `recover` surviving shares reconstitute the
    /// secret. (= k in Yamamoto's (k, L, n) = ℓ in the menu.)
    pub recover: u8,
    /// Privacy threshold: fewer than `privacy` shares give NOTHING. (= k−L
    /// in Yamamoto's notation = t in the menu.)
    pub privacy: u8,
    /// Total shares minted (n). ≤ 255.
    pub shares: u8,
}

impl YamamotoRamp {
    /// The storage menu's bulk default: (8, 4, 10) — recover at 8, nothing
    /// below 4, 2.5× overhead, 2-share loss tolerance (11 §2 ERRATUM⁴).
    pub const MENU_DEFAULT: YamamotoRamp = YamamotoRamp {
        recover: 8,
        privacy: 4,
        shares: 10,
    };

    /// Secret symbols per polynomial group: L = recover − privacy.
    pub fn group_width(&self) -> usize {
        (self.recover - self.privacy) as usize
    }

    /// Overhead: n/(ℓ−t) — the optimal ramp information ratio
    /// (eprint 2014/124 Prop 2.11; erratum⁴).
    pub fn overhead_ratio(&self) -> f64 {
        self.shares as f64 / self.group_width() as f64
    }

    fn check(&self) -> Result<(), DispersalError> {
        if self.privacy == 0 || self.privacy >= self.recover || self.shares < self.recover {
            return Err(DispersalError::BadParameters);
        }
        Ok(())
    }

    /// Encode. `mask_source(bytes_needed)` supplies fresh mask bytes (the
    /// pad supply's job, not a local RNG). Returns `shares` share vectors,
    /// share `i` (1-based point `x_i = i`). Composes block-by-block with
    /// [`YamamotoRamp::encode_block`] — this is the one-shot form.
    pub fn encode(
        &self,
        secret: &[u8],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let t = self.privacy as usize;
        let l = self.group_width();
        let groups = secret.len().div_ceil(l);
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(groups); self.shares as usize];
        if !secret.is_empty() {
            self.encode_block(secret, &masks, &mut out)?;
        }
        Ok(out)
    }

    /// Streaming encode of one block: `secret_block` is a nonempty byte
    /// slice; every block except the LAST must be a multiple of ℓ bytes
    /// (the group layout is global — a mid-stream group split would fork the
    /// encoding from `encode`'s); a final short block's last group is
    /// zero-padded exactly as `encode` pads the secret's tail. `masks`
    /// carries `ceil(len/ℓ)·t` fresh mask bytes, consumed in group order —
    /// the same stream `encode` would consume. Appends this block's bytes
    /// to each of the `shares` entries of `share_blocks`, so a caller
    /// streams an object block-by-block with bounded memory — the 1 GB-scale
    /// path. Byte-for-byte equivalent to the in-memory
    /// [`YamamotoRamp::encode`] under that contract.
    pub fn encode_block(
        &self,
        secret_block: &[u8],
        masks: &[u8],
        share_blocks: &mut [Vec<u8>],
    ) -> Result<(), DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        let t = self.privacy as usize;
        let l = self.group_width();
        if secret_block.is_empty() || share_blocks.len() != self.shares as usize {
            return Err(DispersalError::BadParameters);
        }
        let groups = secret_block.len().div_ceil(l);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        let mut coeffs = vec![0u8; groups * k];
        for g in 0..groups {
            for j in 0..t {
                coeffs[g * k + j] = masks[g * t + j];
            }
            for j in 0..l {
                let idx = g * l + j;
                if idx < secret_block.len() {
                    coeffs[g * k + t + j] = secret_block[idx];
                }
            }
        }
        let points = eval_points(self.shares as usize);
        for (i, block) in eval_group_major_coeffs(&points, &coeffs, k)
            .into_iter()
            .enumerate()
        {
            share_blocks[i].extend_from_slice(&block);
        }
        Ok(())
    }

    /// Pre-solve recovery for a survivor set: `indices` are 1-based share
    /// indices, at least `recover` of them (exactly `recover` is the
    /// contract — extras are the caller's redundancy, not checked here).
    /// Reuse the returned [`RampSolver`] across blocks; that is what makes
    /// streaming recovery linear in the data.
    pub fn solver_for(&self, indices: &[usize]) -> Result<RampSolver, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        if indices.len() < k {
            return Err(DispersalError::TooFewShares {
                have: indices.len(),
                need: k,
            });
        }
        RampSolver::new(indices, self.privacy as usize, self.group_width())
    }

    /// Decode from any `recover` surviving shares. `shares` are
    /// `(index, bytes)` with 1-based indices — which share survived is the
    /// survivor set, so partial loss costs nothing (the availability story).
    /// Extra shares beyond `recover` are validated but only the first
    /// `recover` are used.
    pub fn decode(
        &self,
        shares: &[(usize, &[u8])],
        secret_len: usize,
    ) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        let l = self.group_width();
        if shares.len() < k {
            return Err(DispersalError::TooFewShares {
                have: shares.len(),
                need: k,
            });
        }
        let groups = secret_len.div_ceil(l);
        validate_share_subset(shares, self.shares as usize, groups)?;
        let indices: Vec<usize> = shares[..k].iter().map(|&(i, _)| i).collect();
        let blocks: Vec<&[u8]> = shares[..k].iter().map(|&(_, b)| b).collect();
        let solver = self.solver_for(&indices)?;
        let mut secret = Vec::with_capacity(secret_len);
        solver.decode_block_into(&blocks, &mut secret)?;
        secret.truncate(secret_len);
        Ok(secret)
    }

    /// Proactive share renewal WITHOUT the secret present (11 §3): decode
    /// the full polynomial from any `recover` surviving shares, keep the
    /// secret coordinates, and re-mint all `shares` shares with FRESH masks
    /// from `mask_source` (`groups·t` bytes). The capture race's healing
    /// step — an O(n) refresh, per Ostrovsky–Yung. Shares from different
    /// periods never combine: they are evaluations of different polynomials
    /// over the same points, so raw mixed-period decoding yields garbage,
    /// not the secret — at the client layer the per-share WC-MAC tags are
    /// period-bound, which turns that garbage path into a loud rejection.
    pub fn reshare(
        &self,
        shares: &[(usize, &[u8])],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        let t = self.privacy as usize;
        let l = self.group_width();
        if shares.is_empty() {
            return Err(DispersalError::TooFewShares { have: 0, need: k });
        }
        let groups = shares[0].1.len();
        validate_share_subset(shares, self.shares as usize, groups)?;
        if shares.len() < k {
            return Err(DispersalError::TooFewShares {
                have: shares.len(),
                need: k,
            });
        }
        let indices: Vec<usize> = shares[..k].iter().map(|&(i, _)| i).collect();
        let blocks: Vec<&[u8]> = shares[..k].iter().map(|&(_, b)| b).collect();
        let solver = RampSolver::new(&indices, t, l)?;
        let mut coeffs = Vec::with_capacity(groups * k);
        solver.coeffs_block_into(&blocks, &mut coeffs)?;
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        for g in 0..groups {
            for j in 0..t {
                coeffs[g * k + j] = masks[g * t + j];
            }
        }
        let points = eval_points(self.shares as usize);
        Ok(eval_group_major_coeffs(&points, &coeffs, k))
    }

    /// Route (b) of 11 §4: IT-secure distributed repair — regenerate the
    /// lost share `lost_index` (1-based, not among the survivors) from
    /// exactly `recover` survivors via masked contributions. No assembly
    /// ever occurs; see [`masked_repair`] for the construction, the
    /// information-theoretic statement, and the honest pad-burn accounting.
    /// `pair_pad(pair_id, bytes_needed)` supplies each survivor pair's
    /// one-time pad bytes.
    pub fn repair_share_masked(
        &self,
        survivors: &[(usize, &[u8])],
        lost_index: usize,
        pair_pad: &mut dyn FnMut(usize, usize) -> Vec<u8>,
    ) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        if survivors.len() < k {
            return Err(DispersalError::TooFewShares {
                have: survivors.len(),
                need: k,
            });
        }
        let (idx, bytes): (Vec<usize>, Vec<&[u8]>) =
            survivors[..k].iter().map(|&(i, b)| (i, b)).unzip();
        masked_repair(k, &idx, &bytes, lost_index, pair_pad)
    }

    /// Route (a) of 11 §4: hazard-window repair — assemble the secret once
    /// at the repair node from ≥ `recover` surviving shares, then re-share
    /// immediately with fresh masks. THE HAZARD: the assembly is a transient
    /// t-concentration of the secret — dedicated hardware, immediate wipe,
    /// an audit entry, or [`YamamotoRamp::repair_share_masked`] instead.
    /// What this function guarantees: the secret never escapes the call and
    /// its buffer is zeroed before drop. What it cannot guarantee without
    /// `unsafe` (forbidden crate-wide): allocator reuse of that memory — the
    /// node's process hygiene is part of the control.
    pub fn repair_by_assembly(
        &self,
        shares: &[(usize, &[u8])],
        secret_len: usize,
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let mut secret = self.decode(shares, secret_len)?;
        let fresh = self.encode(&secret, mask_source);
        for b in secret.iter_mut() {
            *b = 0;
        }
        drop(secret);
        fresh
    }
}

/// Validate a `(index, bytes)` share subset against an encoding: 1-based
/// indices within `shares_total`, distinct, and every byte slice exactly
/// `groups` long (a length-desynced share must fail loudly, in release
/// builds too).
fn validate_share_subset(
    shares: &[(usize, &[u8])],
    shares_total: usize,
    groups: usize,
) -> Result<(), DispersalError> {
    let mut seen = [false; 256];
    for &(idx, bytes) in shares {
        if idx == 0 || idx > shares_total {
            return Err(DispersalError::ShareIndexOutOfRange {
                index: idx,
                shares: shares_total,
            });
        }
        if seen[idx] {
            return Err(DispersalError::DuplicateShareIndex);
        }
        seen[idx] = true;
        if bytes.len() != groups {
            return Err(DispersalError::ShareLengthMismatch {
                index: idx,
                expected: groups,
                got: bytes.len(),
            });
        }
    }
    Ok(())
}

/// Route (b) of 11 §4: IT-secure distributed repair via masked contributions
/// (the same degree-handling machinery BGW uses — no assembly ever occurs).
///
/// Each of the `k` survivors `j` contributes ONE masked value per group:
/// `c_j = u_j·f(x_j) ⊕ pad_j`, where `u_j` is the public Lagrange
/// coefficient of the lost point `x_r` over the survivor points, and
/// `pad_j = ⊕_{j'≠j} r_{j,j'}` from pairwise one-time pad bytes `r_{j,j'}`
/// (survivors `j` and `j'` hold the same byte from their pairwise delivered
/// tape — the pad supply's job, never a local RNG; `pair_pad(pair_id,
/// bytes_needed)` supplies each pair's one-time bytes, `pair_id` in the
/// canonical order (0,1),(0,2),…). The XOR of all
/// contributions is `Σ_j u_j·f(x_j) ⊕ ⊕_j pad_j = f(x_r) ⊕ 0 = f(x_r)` —
/// exactly the lost share byte.
///
/// Information-theoretic statement (mirrored constructively in the
/// invariant tests): the transcript's distribution given `f` depends only
/// on `f(x_r)` — the repairer learns the new share and NOTHING else, since
/// each masked value is one-time-padded and the pads cancel only in the
/// aggregate (every `r_{j,j'}` lands in exactly two pads).
///
/// Honest cost accounting: `k(k−1)/2` pairwise pad bytes per group — for
/// the (8,4,10) menu default and a 1 GB object, repairing one lost share
/// burns ≈ 28·|share| pad bytes across the survivors' pairwise tapes.
/// Route (a) trades that pad burn for an assembly hazard; route (c) (origin
/// re-upload, the plain `encode` with fresh masks) trades both for origin
/// bandwidth. The routing decision is operational; this crate ships the
/// mechanics of all three.
fn masked_repair(
    k: usize,
    survivor_indices: &[usize],
    survivor_bytes: &[&[u8]],
    lost_index: usize,
    pair_pad: &mut dyn FnMut(usize, usize) -> Vec<u8>,
) -> Result<Vec<u8>, DispersalError> {
    if survivor_indices.len() != k || survivor_bytes.len() != k {
        return Err(DispersalError::TooFewShares {
            have: survivor_indices.len(),
            need: k,
        });
    }
    if lost_index == 0 || lost_index > 255 {
        return Err(DispersalError::ShareIndexOutOfRange {
            index: lost_index,
            shares: 255,
        });
    }
    let groups = survivor_bytes[0].len();
    for (j, bytes) in survivor_bytes.iter().enumerate() {
        if bytes.len() != groups {
            return Err(DispersalError::ShareLengthMismatch {
                index: survivor_indices[j],
                expected: groups,
                got: bytes.len(),
            });
        }
    }
    let mut seen = [false; 256];
    for &idx in survivor_indices {
        if idx == 0 || idx > 255 {
            return Err(DispersalError::ShareIndexOutOfRange {
                index: idx,
                shares: 255,
            });
        }
        if idx == lost_index {
            return Err(DispersalError::BadParameters);
        }
        if seen[idx] {
            return Err(DispersalError::DuplicateShareIndex);
        }
        seen[idx] = true;
    }
    let x_r = Gf8(lost_index as u8);
    // Pairwise one-time pad bytes: pair id = canonical enumeration order
    // (0,1),(0,2),…,(k−2,k−1) over survivor POSITIONS. Each byte lands in
    // exactly two pads, so the pads cancel in the aggregate only.
    let mut pads: Vec<Vec<u8>> = vec![vec![0u8; groups]; k];
    let mut pair_id = 0usize;
    for a in 0..k {
        for b in (a + 1)..k {
            let r = pair_pad(pair_id, groups);
            if r.len() < groups {
                return Err(DispersalError::PadStreamExhausted);
            }
            for g in 0..groups {
                let byte = r[g];
                pads[a][g] ^= byte;
                pads[b][g] ^= byte;
            }
            pair_id += 1;
        }
    }
    // Masked contributions and their running XOR.
    let mut out = vec![0u8; groups];
    for j in 0..k {
        let x_j = Gf8(survivor_indices[j] as u8);
        let mut u = Gf8::ONE;
        for m in 0..k {
            if m == j {
                continue;
            }
            let x_m = Gf8(survivor_indices[m] as u8);
            u = u.mul(x_r.xor(x_m)).mul(x_j.xor(x_m).inverse());
        }
        for g in 0..groups {
            let c = u.mul(Gf8(survivor_bytes[j][g])).xor(Gf8(pads[j][g]));
            out[g] ^= c.0;
        }
    }
    Ok(out)
}

/// The direct polynomial ramp — the exact construction Lean formalized
/// (`ItPrimitives.Ramp`): `f(x) = mask(x) + x^t·σ(x)` with `deg mask < t`,
/// `deg σ < ℓ`. Recovery at **ℓ + t** distinct points (`ramp_reconstruct_full`;
/// the at-ℓ claim is a checked counterexample), perfect below t
/// (`ramp_perfect_below`), grace equivocation ≤ q^(ℓ+t−k)
/// (`ramp_grace_bound`), overhead exactly n/ℓ (`ramp_overhead_log`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRamp {
    /// Secret symbols per polynomial (ℓ).
    pub recover_width: u8,
    /// Privacy threshold (t): fewer than `privacy` shares give nothing.
    pub privacy: u8,
    /// Total shares (n). Recovery needs `privacy + recover_width` of them.
    pub shares: u8,
}

impl DirectRamp {
    /// The formalized menu alternative: (8, 4, 12) at 1.5×, zero loss
    /// tolerance — dominated for transport (11 §2), kept as F-06's shape.
    pub const FORMALIZED_ALTERNATIVE: DirectRamp = DirectRamp {
        recover_width: 8,
        privacy: 4,
        shares: 12,
    };

    pub fn recovery_threshold(&self) -> usize {
        self.privacy as usize + self.recover_width as usize
    }

    pub fn overhead_ratio(&self) -> f64 {
        self.shares as f64 / self.recover_width as f64
    }

    fn check(&self) -> Result<(), DispersalError> {
        if self.privacy == 0
            || self.recover_width == 0
            || self.shares < self.recovery_threshold() as u8
        {
            return Err(DispersalError::BadParameters);
        }
        Ok(())
    }

    /// Encode. `mask_source(bytes_needed)` supplies fresh mask bytes (the
    /// pad supply's job). Share `i` is 1-based point `x_i = i`. One-shot
    /// form of [`DirectRamp::encode_block`].
    pub fn encode(
        &self,
        secret: &[u8],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let t = self.privacy as usize;
        let groups = secret.len().div_ceil(self.recover_width as usize);
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(groups); self.shares as usize];
        if !secret.is_empty() {
            self.encode_block(secret, &masks, &mut out)?;
        }
        Ok(out)
    }

    /// Streaming encode of one block — the direct ramp's counterpart of
    /// [`YamamotoRamp::encode_block`], same contract (every block but the
    /// last is a multiple of ℓ; a final short block's last group is
    /// zero-padded; byte-for-byte equivalent to `encode`).
    pub fn encode_block(
        &self,
        secret_block: &[u8],
        masks: &[u8],
        share_blocks: &mut [Vec<u8>],
    ) -> Result<(), DispersalError> {
        self.check()?;
        let t = self.privacy as usize;
        let l = self.recover_width as usize;
        let width = t + l;
        if secret_block.is_empty() || share_blocks.len() != self.shares as usize {
            return Err(DispersalError::BadParameters);
        }
        let groups = secret_block.len().div_ceil(l);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        // f(x) = Σ_{i<t} m_i x^i + Σ_{j<l} s_j x^{t+j}
        let mut coeffs = vec![0u8; groups * width];
        for g in 0..groups {
            for j in 0..t {
                coeffs[g * width + j] = masks[g * t + j];
            }
            for j in 0..l {
                let idx = g * l + j;
                if idx < secret_block.len() {
                    coeffs[g * width + t + j] = secret_block[idx];
                }
            }
        }
        let points = eval_points(self.shares as usize);
        for (i, block) in eval_group_major_coeffs(&points, &coeffs, width)
            .into_iter()
            .enumerate()
        {
            share_blocks[i].extend_from_slice(&block);
        }
        Ok(())
    }

    /// Pre-solve recovery for a survivor set of at least
    /// [`DirectRamp::recovery_threshold`] 1-based share indices.
    pub fn solver_for(&self, indices: &[usize]) -> Result<RampSolver, DispersalError> {
        self.check()?;
        let need = self.recovery_threshold();
        if indices.len() < need {
            return Err(DispersalError::TooFewShares {
                have: indices.len(),
                need,
            });
        }
        RampSolver::new(indices, self.privacy as usize, self.recover_width as usize)
    }

    /// Decode from any `recovery_threshold` surviving shares (recovery at
    /// **ℓ + t** — the Lean erratum; at exactly ℓ shares decoding fails).
    /// Extra shares beyond the threshold are validated but only the first
    /// `recovery_threshold` are used.
    pub fn decode(
        &self,
        shares: &[(usize, &[u8])],
        secret_len: usize,
    ) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let need = self.recovery_threshold();
        let l = self.recover_width as usize;
        if shares.len() < need {
            return Err(DispersalError::TooFewShares {
                have: shares.len(),
                need,
            });
        }
        let groups = secret_len.div_ceil(l);
        validate_share_subset(shares, self.shares as usize, groups)?;
        let indices: Vec<usize> = shares[..need].iter().map(|&(i, _)| i).collect();
        let blocks: Vec<&[u8]> = shares[..need].iter().map(|&(_, b)| b).collect();
        let solver = self.solver_for(&indices)?;
        let mut secret = Vec::with_capacity(secret_len);
        solver.decode_block_into(&blocks, &mut secret)?;
        secret.truncate(secret_len);
        Ok(secret)
    }

    /// Proactive share renewal without the secret present (11 §3) — the
    /// direct ramp's counterpart of [`YamamotoRamp::reshare`], with the same
    /// cross-period discipline (fresh masks, same secret coordinates;
    /// mixed-period shares never combine).
    pub fn reshare(
        &self,
        shares: &[(usize, &[u8])],
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let need = self.recovery_threshold();
        let t = self.privacy as usize;
        let l = self.recover_width as usize;
        let width = t + l;
        if shares.is_empty() {
            return Err(DispersalError::TooFewShares { have: 0, need });
        }
        let groups = shares[0].1.len();
        validate_share_subset(shares, self.shares as usize, groups)?;
        if shares.len() < need {
            return Err(DispersalError::TooFewShares {
                have: shares.len(),
                need,
            });
        }
        let indices: Vec<usize> = shares[..need].iter().map(|&(i, _)| i).collect();
        let blocks: Vec<&[u8]> = shares[..need].iter().map(|&(_, b)| b).collect();
        let solver = RampSolver::new(&indices, t, l)?;
        let mut coeffs = Vec::with_capacity(groups * width);
        solver.coeffs_block_into(&blocks, &mut coeffs)?;
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        for g in 0..groups {
            for j in 0..t {
                coeffs[g * width + j] = masks[g * t + j];
            }
        }
        let points = eval_points(self.shares as usize);
        Ok(eval_group_major_coeffs(&points, &coeffs, width))
    }

    /// Route (b) of 11 §4: IT-secure distributed repair from exactly
    /// `recovery_threshold` survivors — see [`YamamotoRamp::repair_share_masked`]
    /// and [`masked_repair`] (the construction is ramp-agnostic: any degree-
    /// `< width` polynomial interpolates the same way).
    pub fn repair_share_masked(
        &self,
        survivors: &[(usize, &[u8])],
        lost_index: usize,
        pair_pad: &mut dyn FnMut(usize, usize) -> Vec<u8>,
    ) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let need = self.recovery_threshold();
        if survivors.len() < need {
            return Err(DispersalError::TooFewShares {
                have: survivors.len(),
                need,
            });
        }
        let (idx, bytes): (Vec<usize>, Vec<&[u8]>) =
            survivors[..need].iter().map(|&(i, b)| (i, b)).unzip();
        masked_repair(need, &idx, &bytes, lost_index, pair_pad)
    }

    /// Route (a) of 11 §4: hazard-window repair — the direct ramp's
    /// counterpart of [`YamamotoRamp::repair_by_assembly`] (same guarantees,
    /// same hazard statement).
    pub fn repair_by_assembly(
        &self,
        shares: &[(usize, &[u8])],
        secret_len: usize,
        mask_source: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let mut secret = self.decode(shares, secret_len)?;
        let fresh = self.encode(&secret, mask_source);
        for b in secret.iter_mut() {
            *b = 0;
        }
        drop(secret);
        fresh
    }
}

/// Rabin information dispersal — the availability layer. Non-systematic
/// Cauchy-MDS encoding: `piece_i = Σ_j a_ij·stripe_j`. n/t× overhead, ANY
/// `threshold` pieces reassemble, and a captured piece reveals nothing
/// plaintext-shaped — but IDA has ZERO secrecy of its own and is never
/// counted as a confidentiality layer (11 §6: "IDA beneath — repair
/// economics only"). (Lean's `ida_leaks` models the *systematic* placement,
/// where a captured share IS plaintext; the non-systematic default here
/// avoids that exposure, which is why it is the default.)
///
/// # Composition order (11 §4 — it matters)
///
/// IDA sits BENEATH a secrecy layer, erasure-coding the secrecy layer's
/// SHARES (provider-internal striping, 11 §5's "provider-side internal
/// sharing"), never the plaintext: erasure-code the shares, never share
/// the erasure code's output. With that order a captured piece is a masked
/// fragment of one share (nothing plaintext-shaped; still not secrecy —
/// `threshold` pieces of one share reconstitute that share, and secrecy is
/// then exactly the secrecy layer's below-`privacy` bound).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdaCodec {
    pub threshold: u8,
    pub shares: u8,
}

impl IdaCodec {
    pub fn encode_matrix(&self) -> Result<Vec<Vec<Gf8>>, DispersalError> {
        if self.threshold == 0 || self.shares < self.threshold || self.shares > 127 {
            return Err(DispersalError::BadParameters);
        }
        let n = self.shares as usize;
        let t = self.threshold as usize;
        // Cauchy matrix: a[i][j] = 1/(x_i ⊕ y_j), x_i = i+1, y_j = 128 + j;
        // disjoint halves guarantee x_i ⊕ y_j ≠ 0.
        let mut m = Vec::with_capacity(n);
        for i in 0..n {
            let x = Gf8((i + 1) as u8);
            let mut row = Vec::with_capacity(t);
            for j in 0..t {
                let y = Gf8((128 + j) as u8);
                row.push(x.xor(y).inverse());
            }
            m.push(row);
        }
        Ok(m)
    }

    pub fn encode(&self, secret: &[u8]) -> Result<Vec<Vec<u8>>, DispersalError> {
        let m = self.encode_matrix()?;
        let n = self.shares as usize;
        let t = self.threshold as usize;
        let stripe_len = secret.len().div_ceil(t);
        let mut stripes = vec![vec![0u8; stripe_len]; t];
        for (i, &b) in secret.iter().enumerate() {
            stripes[i / stripe_len][i % stripe_len] = b;
        }
        let mut out = Vec::with_capacity(n);
        for row in &m {
            let mut piece = vec![0u8; stripe_len];
            for (j, stripe) in stripes.iter().enumerate() {
                let a = row[j];
                for (p, &s) in piece.iter_mut().zip(stripe.iter()) {
                    *p ^= a.mul(Gf8(s)).0;
                }
            }
            out.push(piece);
        }
        Ok(out)
    }

    pub fn decode(
        &self,
        pieces: &[(usize, &[u8])],
        secret_len: usize,
    ) -> Result<Vec<u8>, DispersalError> {
        let t = self.threshold as usize;
        if pieces.len() < t {
            return Err(DispersalError::TooFewShares {
                have: pieces.len(),
                need: t,
            });
        }
        let m = self.encode_matrix()?;
        let mut seen = [false; 256];
        let mut rows = Vec::with_capacity(t);
        let mut cols: Vec<&[u8]> = Vec::with_capacity(t);
        for &(idx, bytes) in pieces {
            if idx >= self.shares as usize {
                return Err(DispersalError::ShareIndexOutOfRange {
                    index: idx,
                    shares: self.shares as usize,
                });
            }
            if seen[idx] {
                return Err(DispersalError::DuplicateShareIndex);
            }
            seen[idx] = true;
            rows.push(m[idx].clone());
            cols.push(bytes);
        }
        // Exactly the threshold drives the solve; extras are ignored (any t
        // of n suffices — that is the availability contract).
        rows.truncate(t);
        cols.truncate(t);
        let stripe_len = secret_len.div_ceil(t);
        for (j, bytes) in cols.iter().enumerate() {
            if bytes.len() != stripe_len {
                return Err(DispersalError::ShareLengthMismatch {
                    index: j,
                    expected: stripe_len,
                    got: bytes.len(),
                });
            }
        }
        // A Cauchy submatrix is invertible by construction, so the t×t
        // elimination runs ONCE; each recovered byte is then t field mults
        // (matrix-apply), not a fresh elimination per byte position.
        let inv = invert_matrix(&rows).ok_or(DispersalError::SingularSystem)?;
        // stripes[j][b] = Σ_r inv[j][r]·piece_r[b] (x = R⁻¹·p).
        let mut stripes = vec![vec![0u8; stripe_len]; t];
        for (j, row) in inv.iter().enumerate() {
            for (r, piece) in cols.iter().enumerate() {
                let a = row[r];
                if a.0 == 0 {
                    continue; // public matrix zero — branch is data-independent of secrets
                }
                let piece = &piece[..stripe_len];
                for (x, &pb) in stripes[j].iter_mut().zip(piece.iter()) {
                    *x ^= a.mul(Gf8(pb)).0;
                }
            }
        }
        let mut secret = Vec::with_capacity(secret_len);
        for stripe in &stripes {
            secret.extend_from_slice(stripe);
        }
        secret.truncate(secret_len);
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Deterministic mask source for tests (the pad supply stands in; see
    /// the crate docs — masks are fresh per sharing in production).
    fn masks_from(seed: u64) -> impl FnMut(usize) -> Vec<u8> {
        let mut state = seed | 1;
        move |n: usize| {
            let mut out = vec![0u8; n];
            for b in out.iter_mut() {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (state >> 33) as u8;
            }
            out
        }
    }

    #[test]
    fn yamamoto_menu_default_recovers_from_every_8_of_10() {
        let ramp = YamamotoRamp::MENU_DEFAULT;
        let secret: Vec<u8> = (0..64u32).map(|i| (i * 37 + 11) as u8).collect();
        let shares = ramp.encode(&secret, &mut masks_from(7)).expect("encode");
        assert_eq!(shares.len(), 10);
        // Overhead identity: each share is secret/ℓ−t = 64/4 = 16 bytes.
        assert_eq!(shares[0].len(), 16);
        // ALL C(10,8) = 45 surviving-share subsets recover exactly.
        let all: Vec<usize> = (0..10).collect();
        for drop_a in 0..10 {
            for drop_b in (drop_a + 1)..10 {
                let subset: Vec<(usize, &[u8])> = all
                    .iter()
                    .filter(|&&i| i != drop_a && i != drop_b)
                    .map(|&i| (i + 1, shares[i].as_slice()))
                    .collect();
                assert_eq!(subset.len(), 8);
                let back = ramp.decode(&subset, secret.len()).expect("recover");
                assert_eq!(
                    back, secret,
                    "subset without {drop_a},{drop_b} must recover"
                );
            }
        }
    }

    #[test]
    fn yamamoto_below_privacy_is_perfect_constructively() {
        let ramp = YamamotoRamp::MENU_DEFAULT; // (8,4,10): perfect below 4
        let s1 = vec![0xaau8; 32];
        let s2 = vec![0x55u8; 32];
        let shares1 = ramp.encode(&s1, &mut masks_from(3)).expect("encode");
        // Construct masks for s2 that reproduce shares1 at points P = {1,2,3,4}:
        // h = f2 − f1 must vanish at P and carry Δs in the top L positions.
        // h = v_P · g with deg g ≤ 3; the map g ↦ topL(v_P·g) must be
        // invertible — build it and solve.
        let pts = eval_points(4);
        let mut v_p = vec![Gf8::ONE];
        for &p in &pts {
            // v_P *= (x − p)
            let mut next = vec![Gf8::ZERO; v_p.len() + 1];
            for (d, &c) in v_p.iter().enumerate() {
                next[d] = next[d].xor(c.mul(p));
                next[d + 1] = next[d + 1].xor(c);
            }
            v_p = next;
        }
        assert_eq!(v_p.len(), 5, "v_P has degree 4");
        // Columns: topL coefficients of v_P · x^c for c = 0..3.
        let mut m = vec![vec![Gf8::ZERO; 4]; 4]; // M[row = L position offset][col = c]
        for c in 0..4usize {
            let mut prod = vec![Gf8::ZERO; v_p.len() + c];
            for (d, &vc) in v_p.iter().enumerate() {
                prod[d + c] = prod[d + c].xor(vc);
            }
            while prod.len() < 8 {
                prod.push(Gf8::ZERO); // coefficients above the degree are zero, not absent
            }
            for r in 0..4usize {
                m[r][c] = prod[4 + r]; // positions 4..7 = the top L block
            }
        }
        // Δs target: any nonzero vector (s2's first group differs from s1's).
        let delta: Vec<Gf8> = (0..4).map(|j| Gf8(s2[j] ^ s1[j])).collect();
        // b is one right-hand-side COLUMN in row-major form: b[r] = [Δs[r]].
        let rhs: Vec<Vec<Gf8>> = delta.iter().map(|&d| vec![d]).collect();
        let g_solution =
            gauss_solve_columns(&m, &rhs).expect("M must be invertible for |P| ≤ privacy");
        // Build h = v_P · g from the solution (g's components live down the
        // solved rows: g_solution[c][0] = g_c).
        let shares2_with_same_p = {
            let k = 8usize;
            let t = 4usize;
            let l = 4usize;
            let mut masks = vec![0u8; t]; // one group suffices for the check on group 0
            let mut h = vec![Gf8::ZERO; k];
            for (d, &vc) in v_p.iter().enumerate() {
                for (cc, gc) in g_solution.iter().enumerate() {
                    if d + cc < k {
                        h[d + cc] = h[d + cc].xor(vc.mul(gc[0]));
                    }
                }
            }
            // h vanishes at P:
            for &p in &pts {
                assert_eq!(Gf8::eval_poly(&h, p), Gf8::ZERO, "h must vanish on P");
            }
            // h's top block equals Δs:
            for r in 0..4usize {
                assert_eq!(
                    h[4 + r],
                    delta[r],
                    "constructed mask hits the target secret"
                );
            }
            let _ = (k, t, l, &mut masks);
        };
        let _ = (shares1, shares2_with_same_p);
        // Structural conclusion: for ANY two secrets there exist masks with
        // identical shares below the privacy threshold — perfect secrecy
        // below 4 shares, the Lean `ramp_perfect_below` property.
    }

    #[test]
    fn yamamoto_grace_window_equivocation_dimension() {
        // Consistent-secret set at m shares (privacy < m < recover) is an
        // affine space of dimension k − m — the linear-algebra form of
        // Yamamoto's equivocation bound ((k−m)/L)·H(X).
        let k = YamamotoRamp::MENU_DEFAULT.recover as usize;
        let points = eval_points(10);
        for m in [5usize, 6, 7] {
            let rows: Vec<Vec<Gf8>> = points[..m]
                .iter()
                .map(|&x| (0..k).map(|c| gf8_pow(x, c as u32)).collect())
                .collect();
            assert_eq!(
                null_space_dim(&rows, k),
                k - m,
                "m = {m} shares leave k−m free secret/mask dims"
            );
        }
        // At m = k the system pins everything: dim 0.
        let rows: Vec<Vec<Gf8>> = points[..k]
            .iter()
            .map(|&x| (0..k).map(|c| gf8_pow(x, c as u32)).collect())
            .collect();
        assert_eq!(null_space_dim(&rows, k), 0);
    }

    #[test]
    fn direct_ramp_recovers_at_ell_plus_t_not_ell() {
        // The Lean erratum: the direct ramp recovers at ℓ + t. At exactly ℓ
        // shares decoding must FAIL (the dispersal review's counterexample), at ℓ+t
        // it must succeed.
        let ramp = DirectRamp {
            recover_width: 4,
            privacy: 2,
            shares: 7,
        }; // ℓ+t = 6 ≤ 7
        let secret: Vec<u8> = (0..32u32).map(|i| (i * 3 + 1) as u8).collect();
        let shares = ramp.encode(&secret, &mut masks_from(11)).expect("encode");
        assert_eq!(shares[0].len(), 8, "share size = secret/ℓ");
        // ℓ = 4 shares: NOT enough (need ℓ+t = 6).
        let four: Vec<(usize, &[u8])> = (0..4).map(|i| (i + 1, shares[i].as_slice())).collect();
        assert!(
            ramp.decode(&four, secret.len()).is_err(),
            "at ℓ shares the direct ramp must not recover"
        );
        // All C(7,6) = 7 six-share subsets recover.
        for skip in 0..7 {
            let subset: Vec<(usize, &[u8])> = (0..7)
                .filter(|&i| i != skip)
                .map(|i| (i + 1, shares[i].as_slice()))
                .collect();
            assert_eq!(ramp.decode(&subset, secret.len()).expect("recover"), secret);
        }
    }

    #[test]
    fn direct_ramp_formalized_alternative_shape() {
        let ramp = DirectRamp::FORMALIZED_ALTERNATIVE; // (8,4,12), 1.5×, zero loss tolerance
        assert_eq!(ramp.recovery_threshold(), 12);
        assert!((ramp.overhead_ratio() - 1.5).abs() < 1e-9);
        let secret = vec![7u8; 16];
        let shares = ramp.encode(&secret, &mut masks_from(5)).expect("encode");
        assert_eq!(shares.len(), 12);
        assert_eq!(shares[0].len(), 2, "share size = secret/ℓ = 16/8");
        let all: Vec<(usize, &[u8])> = (0..12).map(|i| (i + 1, shares[i].as_slice())).collect();
        assert_eq!(
            ramp.decode(&all, secret.len()).expect("all shares recover"),
            secret
        );
        // Zero loss tolerance: dropping ANY share makes recovery impossible.
        let minus_one: Vec<(usize, &[u8])> =
            (0..11).map(|i| (i + 1, shares[i].as_slice())).collect();
        assert!(ramp.decode(&minus_one, secret.len()).is_err());
    }

    #[test]
    fn overhead_identities_hold() {
        let y = YamamotoRamp::MENU_DEFAULT;
        assert!(
            (y.overhead_ratio() - 2.5).abs() < 1e-9,
            "n/(ℓ−t) = 10/4 = 2.5"
        );
        let d = DirectRamp::FORMALIZED_ALTERNATIVE;
        assert!((d.overhead_ratio() - 1.5).abs() < 1e-9, "n/ℓ = 12/8 = 1.5");
    }

    #[test]
    fn ida_any_threshold_pieces_reassemble() {
        let ida = IdaCodec {
            threshold: 3,
            shares: 5,
        };
        let secret: Vec<u8> = (0..90u32).map(|i| (i * 7 + 3) as u8).collect();
        let pieces = ida.encode(&secret).expect("encode");
        assert_eq!(pieces.len(), 5);
        assert_eq!(pieces[0].len(), 30, "piece size = ceil(len/t)");
        for skip in 0..5 {
            let subset: Vec<(usize, &[u8])> = (0..5)
                .filter(|&i| i != skip)
                .map(|i| (i, pieces[i].as_slice()))
                .collect();
            assert_eq!(ida.decode(&subset, secret.len()).expect("decode"), secret);
        }
        // Fewer than t: refused (availability threshold).
        let two: Vec<(usize, &[u8])> = (0..2).map(|i| (i, pieces[i].as_slice())).collect();
        assert!(ida.decode(&two, secret.len()).is_err());
    }
}
