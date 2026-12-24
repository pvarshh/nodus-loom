//! Entropy sources — the pluggable bottom of the whole stack (Layer 0).
//!
//! Rule (04 §3.1, 06 §2.3/§5): physical entropy only; anything stretched
//! computationally dies with the premise. Every source plugs into
//! [`KeySource`]; the session contract consumes source output only after it
//! has been certified and ledgered from birth (31's four-stage chain —
//! generation → certification → combination → ledger-from-birth; the
//! certification stage is a deployment artifact, not code).
//!
//! Honesty labels (claim classification per the repo contract):
//! * [`OsRngSource`] — the OS CSPRNG. **This is a simulator of the physics
//!   supply for development and CI.** It is not certified physical entropy;
//!   it sits behind the same trait so that swapping in a QKD/SKG/ceremony
//!   driver (ETSI GS QKD 014-shaped, DD-5) changes nothing above it.
//! * [`ConcatSource`] — multi-source XOR combination (04 §3.1's own design
//!   element): an adversarial source XOR-combined with an independent honest
//!   source yields uniform output — the chain-rule defense (F-11). Its
//!   security rests on the *independence premise*, which is empirical and
//!   continuously tested in deployment; this crate cannot test it.
//! * [`DeterministicSource`] — a seeded xorshift. **TEST AND DEMO ONLY.**
//!   It exists so benchmarks and the localhost demo are reproducible; using
//!   it for production key material would be a catastrophic footgun, and the
//!   name is the only guard. It is deliberately loud.
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// Where a source's entropy claims to come from. Honest bookkeeping: a
/// source that claims [`Provenance::PhysicalCertified`] must ship its
/// certification record out of band (SP 800-90B-lineage; 31 §generate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// Certified physical entropy (QRNG, SKG, PLS, ceremony hardware).
    PhysicalCertified,
    /// The OS CSPRNG — a development simulator of the physics supply.
    OsRngSimulator,
    /// XOR-combination of N ≥ 2 sources (per-source provenance recorded
    /// out of band).
    Combined,
    /// A seeded deterministic generator. Test/demo ONLY.
    TestDeterministic,
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Provenance::PhysicalCertified => write!(f, "physical/certified"),
            Provenance::OsRngSimulator => write!(f, "OS-RNG (development simulator of the physics supply)"),
            Provenance::Combined => write!(f, "combined (XOR of independent sources)"),
            Provenance::TestDeterministic => write!(f, "DETERMINISTIC — TEST/DEMO ONLY"),
        }
    }
}

#[derive(Debug)]
pub struct EntropyError(pub &'static str);

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entropy source error: {}", self.0)
    }
}

impl core::error::Error for EntropyError {}

/// A physical-entropy source behind one interface (DD-5's plugin point; QKD
/// enters here via an ETSI 014/004-shaped driver, never as a KDF input).
/// `Send` because federation state (and therefore sources) crosses threads
/// in any real service.
pub trait KeySource: Send {
    /// Fill `out` with fresh entropy. Implementations must not reuse state
    /// across calls beyond the source's own (certified) physics.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError>;

    /// Who claims to have made these bits, and how. Recorded in the ledger
    /// from birth (31).
    fn provenance(&self) -> Provenance;

    fn describe(&self) -> alloc::string::String {
        alloc::format!("KeySource({})", self.provenance())
    }
}

/// The OS CSPRNG backend (`getrandom`) — the default [`KeySource`].
///
/// **Honest scope:** this is a development/CI simulator of the physics
/// supply, not a certified entropy source. It exists so the whole stack is
/// runnable today (the same role the deep-space mission-key precedent plays
/// for the architecture: preloaded symmetric material works). Production
/// swaps in certified sources without touching anything above this trait.
pub struct OsRngSource;

impl KeySource for OsRngSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(out).map_err(|_| EntropyError("OS RNG unavailable"))
    }

    fn provenance(&self) -> Provenance {
        Provenance::OsRngSimulator
    }
}

/// XOR-combination of n sources (04 §3.1). Output is uniform if any ONE
/// source is honest and independent of the rest — the structural answer to
/// backdoored or weakened sources (31's "combine until no single trust
/// failure reaches the output"). Fills sequentially from each source to keep
/// peak memory at one buffer.
pub struct ConcatSource {
    sources: Vec<Box<dyn KeySource>>,
}

impl ConcatSource {
    /// At least two sources; one alone is not combination.
    pub fn new(sources: Vec<Box<dyn KeySource>>) -> Result<ConcatSource, EntropyError> {
        if sources.len() < 2 {
            return Err(EntropyError("ConcatSource needs ≥ 2 sources to combine"));
        }
        Ok(ConcatSource { sources })
    }
}

impl KeySource for ConcatSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        out.fill(0);
        for src in self.sources.iter_mut() {
            let mut chunk = alloc::vec![0u8; out.len()];
            src.fill(&mut chunk)?;
            for (o, c) in out.iter_mut().zip(chunk.iter()) {
                *o ^= *c;
            }
        }
        Ok(())
    }

    fn provenance(&self) -> Provenance {
        Provenance::Combined
    }
}

/// Seeded xorshift — **TEST/DEMO ONLY** (see module docs).
pub struct DeterministicSource {
    state: u64,
}

impl DeterministicSource {
    pub fn seeded(seed: u64) -> DeterministicSource {
        DeterministicSource { state: seed | 1 }
    }
}

impl KeySource for DeterministicSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out.iter_mut() {
            let mut x = self.state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.state = x;
            *b = (x >> 24) as u8;
        }
        Ok(())
    }

    fn provenance(&self) -> Provenance {
        Provenance::TestDeterministic
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_rng_fills_and_varies() {
        let mut src = OsRngSource;
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        src.fill(&mut a).expect("os rng");
        src.fill(&mut b).expect("os rng");
        assert_ne!(a, b, "two OS-RNG fills are never identical (256-bit collision odds)");
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn concat_combines_and_rejects_single_source() {
        assert!(ConcatSource::new(vec![Box::new(OsRngSource)]).is_err());
        let mut combined = ConcatSource::new(vec![
            Box::new(DeterministicSource::seeded(1)),
            Box::new(DeterministicSource::seeded(2)),
        ])
        .expect("two sources");
        let mut a = [0u8; 32];
        combined.fill(&mut a).expect("fill");
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn deterministic_is_reproducible_and_labeled() {
        let mut s1 = DeterministicSource::seeded(42);
        let mut s2 = DeterministicSource::seeded(42);
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        s1.fill(&mut a).unwrap();
        s2.fill(&mut b).unwrap();
        assert_eq!(a, b, "same seed ⟹ same stream (that is the point: reproducible tests)");
        assert_eq!(s1.provenance(), Provenance::TestDeterministic);
        assert_eq!(s1.provenance().to_string(), "DETERMINISTIC — TEST/DEMO ONLY");
    }
}
