//! The sharing codecs: Yamamoto ramp, direct polynomial ramp, IDA.
use alloc::vec::Vec;
use t3s_core::field8::{eval_points, Gf8};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispersalError {
    TooFewShares { have: usize, need: usize },
    DuplicateShareIndex,
    ShareIndexOutOfRange { index: usize, shares: usize },
    SingularSystem,
    SecretTooLargeForGf8Group,
    BadParameters,
}

impl core::fmt::Display for DispersalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DispersalError::TooFewShares { have, need } => write!(f, "need {} shares, have {}", need, have),
            DispersalError::DuplicateShareIndex => write!(f, "duplicate share index"),
            DispersalError::ShareIndexOutOfRange { index, shares } => {
                write!(f, "share index {} out of range (n = {})", index, shares)
            }
            DispersalError::SingularSystem => write!(f, "recovery system singular"),
            DispersalError::SecretTooLargeForGf8Group => write!(f, "parameter set exceeds GF(2^8) capacity"),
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
    pub const MENU_DEFAULT: YamamotoRamp = YamamotoRamp { recover: 8, privacy: 4, shares: 10 };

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
    /// share `i` (1-based point `x_i = i`).
    pub fn encode(&self, secret: &[u8], mask_source: &mut dyn FnMut(usize) -> Vec<u8>) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        let t = self.privacy as usize;
        let l = self.group_width();
        let groups = secret.len().div_ceil(l);
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        let points = eval_points(self.shares as usize);
        let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(groups); self.shares as usize];
        for g in 0..groups {
            let mut coeffs = vec![Gf8::ZERO; k];
            for j in 0..t {
                coeffs[j] = Gf8(masks[g * t + j]);
            }
            for j in 0..l {
                let idx = g * l + j;
                coeffs[t + j] = Gf8(if idx < secret.len() { secret[idx] } else { 0 });
            }
            for (i, &x) in points.iter().enumerate() {
                out[i].push(Gf8::eval_poly(&coeffs, x).0);
            }
        }
        Ok(out)
    }

    /// Decode from any `recover` surviving shares. `shares` are
    /// `(index, bytes)` with 1-based indices — which share survived is the
    /// survivor set, so partial loss costs nothing (the availability story).
    pub fn decode(&self, shares: &[(usize, &[u8])], secret_len: usize) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let k = self.recover as usize;
        let t = self.privacy as usize;
        let l = self.group_width();
        if shares.len() < k {
            return Err(DispersalError::TooFewShares { have: shares.len(), need: k });
        }
        let mut seen = [false; 256];
        let mut points = Vec::with_capacity(k);
        let mut columns: Vec<Vec<Gf8>> = Vec::new();
        let groups = secret_len.div_ceil(l);
        for &(idx, bytes) in shares {
            if idx == 0 || idx > self.shares as usize {
                return Err(DispersalError::ShareIndexOutOfRange { index: idx, shares: self.shares as usize });
            }
            if seen[idx] {
                return Err(DispersalError::DuplicateShareIndex);
            }
            seen[idx] = true;
            points.push(Gf8(idx as u8));
            debug_assert_eq!(bytes.len(), groups, "share length must match the encoding's group count");
            columns.push(bytes.iter().map(|&b| Gf8(b)).collect());
        }
        points.truncate(k);
        columns.truncate(k);
        // gauss_solve_columns expects one right-hand-side Vec per MATRIX ROW
        // (share), each holding the groups' values for that share — the
        // transpose of the per-group view.
        let mut rhs: Vec<Vec<Gf8>> = vec![Vec::with_capacity(groups); k];
        for (r, col) in columns.iter().enumerate() {
            for g in 0..groups {
                rhs[r].push(col[g]);
            }
        }
        let solved = gauss_solve_columns(&vandermonde(&points, k), &rhs).ok_or(DispersalError::SingularSystem)?;
        // solved[i][g] = coefficient i of group g's polynomial (solutions
        // live DOWN the eliminated rows, one column per group).
        let mut secret = Vec::with_capacity(secret_len);
        for g in 0..groups {
            for j in 0..l {
                secret.push(solved[t + j][g].0);
            }
        }
        secret.truncate(secret_len);
        Ok(secret)
    }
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
    pub const FORMALIZED_ALTERNATIVE: DirectRamp = DirectRamp { recover_width: 8, privacy: 4, shares: 12 };

    pub fn recovery_threshold(&self) -> usize {
        self.privacy as usize + self.recover_width as usize
    }

    pub fn overhead_ratio(&self) -> f64 {
        self.shares as f64 / self.recover_width as f64
    }

    fn check(&self) -> Result<(), DispersalError> {
        if self.privacy == 0 || self.recover_width == 0 || self.shares < self.recovery_threshold() as u8 {
            return Err(DispersalError::BadParameters);
        }
        Ok(())
    }

    pub fn encode(&self, secret: &[u8], mask_source: &mut dyn FnMut(usize) -> Vec<u8>) -> Result<Vec<Vec<u8>>, DispersalError> {
        self.check()?;
        let t = self.privacy as usize;
        let l = self.recover_width as usize;
        let groups = secret.len().div_ceil(l);
        let masks = mask_source(groups * t);
        if masks.len() < groups * t {
            return Err(DispersalError::BadParameters);
        }
        let points = eval_points(self.shares as usize);
        let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(groups); self.shares as usize];
        for g in 0..groups {
            // f(x) = Σ_{i<t} m_i x^i + Σ_{j<l} s_j x^{t+j}
            let mut coeffs = vec![Gf8::ZERO; t + l];
            for j in 0..t {
                coeffs[j] = Gf8(masks[g * t + j]);
            }
            for j in 0..l {
                let idx = g * l + j;
                coeffs[t + j] = Gf8(if idx < secret.len() { secret[idx] } else { 0 });
            }
            for (i, &x) in points.iter().enumerate() {
                out[i].push(Gf8::eval_poly(&coeffs, x).0);
            }
        }
        Ok(out)
    }

    pub fn decode(&self, shares: &[(usize, &[u8])], secret_len: usize) -> Result<Vec<u8>, DispersalError> {
        self.check()?;
        let need = self.recovery_threshold();
        if shares.len() < need {
            return Err(DispersalError::TooFewShares { have: shares.len(), need });
        }
        let t = self.privacy as usize;
        let l = self.recover_width as usize;
        let width = t + l;
        let groups = secret_len.div_ceil(l);
        let mut seen = [false; 256];
        let mut points = Vec::with_capacity(need);
        let mut columns: Vec<Vec<Gf8>> = Vec::new();
        for &(idx, bytes) in shares {
            if idx == 0 || idx > self.shares as usize {
                return Err(DispersalError::ShareIndexOutOfRange { index: idx, shares: self.shares as usize });
            }
            if seen[idx] {
                return Err(DispersalError::DuplicateShareIndex);
            }
            seen[idx] = true;
            points.push(Gf8(idx as u8));
            columns.push(bytes.iter().map(|&b| Gf8(b)).collect());
        }
        points.truncate(need);
        columns.truncate(need);
        // Same orientation as the Yamamoto decode (one rhs Vec per share).
        let mut rhs: Vec<Vec<Gf8>> = vec![Vec::with_capacity(groups); need];
        for (r, col) in columns.iter().enumerate() {
            for g in 0..groups {
                rhs[r].push(col[g]);
            }
        }
        let solved = gauss_solve_columns(&vandermonde(&points, width), &rhs).ok_or(DispersalError::SingularSystem)?;
        // solved[i][g] = coefficient i of group g's polynomial.
        let mut secret = Vec::with_capacity(secret_len);
        for g in 0..groups {
            for j in 0..l {
                secret.push(solved[t + j][g].0);
            }
        }
        secret.truncate(secret_len);
        Ok(secret)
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

    pub fn decode(&self, pieces: &[(usize, &[u8])], secret_len: usize) -> Result<Vec<u8>, DispersalError> {
        let t = self.threshold as usize;
        if pieces.len() < t {
            return Err(DispersalError::TooFewShares { have: pieces.len(), need: t });
        }
        let m = self.encode_matrix()?;
        let mut seen = [false; 256];
        let mut rows = Vec::with_capacity(t);
        let mut cols = Vec::with_capacity(t);
        for &(idx, bytes) in pieces {
            if idx >= self.shares as usize {
                return Err(DispersalError::ShareIndexOutOfRange { index: idx, shares: self.shares as usize });
            }
            if seen[idx] {
                return Err(DispersalError::DuplicateShareIndex);
            }
            seen[idx] = true;
            rows.push(m[idx].clone());
            cols.push(bytes.to_vec());
        }
        // Exactly the threshold drives the solve; extras are ignored (any t
        // of n suffices — that is the availability contract).
        rows.truncate(t);
        cols.truncate(t);
        let stripe_len = secret_len.div_ceil(t);
        // Solve the t×t system column-wise (each byte position is a system).
        let mut stripes = vec![Vec::with_capacity(t); t];
        for b in 0..stripe_len {
            let rhs: Vec<Vec<Gf8>> = cols.iter().map(|c| vec![Gf8(if b < c.len() { c[b] } else { 0 })]).collect();
            let sol = gauss_solve_columns(&rows, &rhs).ok_or(DispersalError::SingularSystem)?;
            for (j, s) in sol.iter().enumerate() {
                stripes[j].push(s[0].0);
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
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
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
                assert_eq!(back, secret, "subset without {drop_a},{drop_b} must recover");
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
        let g_solution = gauss_solve_columns(&m, &rhs).expect("M must be invertible for |P| ≤ privacy");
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
                assert_eq!(h[4 + r], delta[r], "constructed mask hits the target secret");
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
            let rows: Vec<Vec<Gf8>> = points[..m].iter().map(|&x| (0..k).map(|c| gf8_pow(x, c as u32)).collect()).collect();
            assert_eq!(null_space_dim(&rows, k), k - m, "m = {m} shares leave k−m free secret/mask dims");
        }
        // At m = k the system pins everything: dim 0.
        let rows: Vec<Vec<Gf8>> = points[..k].iter().map(|&x| (0..k).map(|c| gf8_pow(x, c as u32)).collect()).collect();
        assert_eq!(null_space_dim(&rows, k), 0);
    }

    #[test]
    fn direct_ramp_recovers_at_ell_plus_t_not_ell() {
        // The Lean erratum: the direct ramp recovers at ℓ + t. At exactly ℓ
        // shares decoding must FAIL (the counterexample of RESE-9), at ℓ+t
        // it must succeed.
        let ramp = DirectRamp { recover_width: 4, privacy: 2, shares: 7 }; // ℓ+t = 6 ≤ 7
        let secret: Vec<u8> = (0..32u32).map(|i| (i * 3 + 1) as u8).collect();
        let shares = ramp.encode(&secret, &mut masks_from(11)).expect("encode");
        assert_eq!(shares[0].len(), 8, "share size = secret/ℓ");
        // ℓ = 4 shares: NOT enough (need ℓ+t = 6).
        let four: Vec<(usize, &[u8])> = (0..4).map(|i| (i + 1, shares[i].as_slice())).collect();
        assert!(ramp.decode(&four, secret.len()).is_err(), "at ℓ shares the direct ramp must not recover");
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
        assert_eq!(ramp.decode(&all, secret.len()).expect("all shares recover"), secret);
        // Zero loss tolerance: dropping ANY share makes recovery impossible.
        let minus_one: Vec<(usize, &[u8])> = (0..11).map(|i| (i + 1, shares[i].as_slice())).collect();
        assert!(ramp.decode(&minus_one, secret.len()).is_err());
    }

    #[test]
    fn overhead_identities_hold() {
        let y = YamamotoRamp::MENU_DEFAULT;
        assert!((y.overhead_ratio() - 2.5).abs() < 1e-9, "n/(ℓ−t) = 10/4 = 2.5");
        let d = DirectRamp::FORMALIZED_ALTERNATIVE;
        assert!((d.overhead_ratio() - 1.5).abs() < 1e-9, "n/ℓ = 12/8 = 1.5");
    }

    #[test]
    fn ida_any_threshold_pieces_reassemble() {
        let ida = IdaCodec { threshold: 3, shares: 5 };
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
