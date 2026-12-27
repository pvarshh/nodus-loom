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
            Provenance::OsRngSimulator => {
                write!(f, "OS-RNG (development simulator of the physics supply)")
            }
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

/// An ETSI GS QKD 014-shaped QKD key-management link (DD-5's plug point;
/// 14 §6: QKD enters as a key source behind one interface, never as a KDF
/// input).
///
/// **TODO(SIM):** the link is a SIMULATOR — each `enc_keys` fetch is served
/// by an inner [`KeySource`] (default [`OsRngSource`]). Production replaces
/// the inner source with the certified ETSI 014 client (GET
/// `.../{sae_a}/{sae_b}/enc_keys` against the KMS, keys of `key_size` bytes,
/// monotone key ids); nothing above [`KeySource`] changes. A stub cannot
/// claim certification, so provenance stays honestly
/// [`Provenance::OsRngSimulator`].
pub struct QkdSource {
    local_sae: [u8; 8],
    remote_sae: [u8; 8],
    /// Bytes per key fetch (ETSI 014's default key size: 512 bits).
    key_size: usize,
    /// The key ids the real API would return, one per fetch.
    keys_served: u64,
    link: Box<dyn KeySource>,
}

/// ETSI 014's default key size: 512 bits.
pub const ETSI014_DEFAULT_KEY_BYTES: usize = 64;

/// The status payload of the 014-shaped link (`GET .../status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QkdStatus {
    pub local_sae: [u8; 8],
    pub remote_sae: [u8; 8],
    pub linked: bool,
    pub key_size: usize,
    pub keys_served: u64,
}

impl QkdSource {
    /// A 014-shaped link between two SAE ids (the API's key path elements).
    pub fn new(local_sae: [u8; 8], remote_sae: [u8; 8]) -> QkdSource {
        QkdSource {
            local_sae,
            remote_sae,
            key_size: ETSI014_DEFAULT_KEY_BYTES,
            keys_served: 0,
            link: Box::new(OsRngSource),
        }
    }

    /// Set the key size per fetch (ETSI 014 allows negotiating it).
    pub fn with_key_size(mut self, key_size: usize) -> QkdSource {
        assert!(
            (1..=4096).contains(&key_size),
            "key size must be 1..=4096 bytes"
        );
        self.key_size = key_size;
        self
    }

    /// Swap the simulated link for another [`KeySource`] (test rigs inject
    /// [`DeterministicSource`]; production injects the certified driver).
    pub fn with_link(mut self, link: Box<dyn KeySource>) -> QkdSource {
        self.link = link;
        self
    }

    /// The 014-shaped status probe.
    pub fn get_status(&self) -> QkdStatus {
        QkdStatus {
            local_sae: self.local_sae,
            remote_sae: self.remote_sae,
            linked: true,
            key_size: self.key_size,
            keys_served: self.keys_served,
        }
    }
}

impl KeySource for QkdSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        // One "enc_keys" fetch per key_size chunk; each fetch mints a key id
        // (TODO(SIM): the link is the OS CSPRNG behind the 014-shaped
        // interface — the certified driver replaces the inner source only).
        for chunk in out.chunks_mut(self.key_size) {
            self.link.fill(chunk)?;
            self.keys_served += 1;
        }
        Ok(())
    }

    fn provenance(&self) -> Provenance {
        Provenance::OsRngSimulator
    }

    fn describe(&self) -> alloc::string::String {
        alloc::format!(
            "QkdSource(ETSI GS QKD 014-shaped link, SIMULATED — TODO(SIM), SAE {:?} ↔ {:?})",
            self.local_sae,
            self.remote_sae
        )
    }
}

/// An SKG (secret-key generation from channel measurements; 13 §3) source.
///
/// **TODO(SIM):** each fill consumes one reconciliation window (the channel
/// measurement + information reconciliation + privacy amplification
/// pipeline's product, modeled as `window_bytes` per fill served by the
/// inner source — default [`OsRngSource`]). Production swaps in the SKG
/// driver behind the same [`KeySource`] trait; the stub cannot claim
/// certification, so provenance stays [`Provenance::OsRngSimulator`].
pub struct SkgSource {
    window_bytes: usize,
    windows_sampled: u64,
    link: Box<dyn KeySource>,
}

/// One SKG reconciliation window's safe output (13 §3's measured rates land
/// in the hundreds-of-bits-per-window class for real testbeds; the default
/// here is a conservative 32-byte window).
pub const SKG_DEFAULT_WINDOW_BYTES: usize = 32;

impl SkgSource {
    pub fn new() -> SkgSource {
        SkgSource {
            window_bytes: SKG_DEFAULT_WINDOW_BYTES,
            windows_sampled: 0,
            link: Box::new(OsRngSource),
        }
    }

    /// Set the bytes one reconciliation window yields.
    pub fn with_window_bytes(mut self, window_bytes: usize) -> SkgSource {
        assert!(
            (1..=4096).contains(&window_bytes),
            "window must be 1..=4096 bytes"
        );
        self.window_bytes = window_bytes;
        self
    }

    /// Swap the simulated channel for another [`KeySource`].
    pub fn with_link(mut self, link: Box<dyn KeySource>) -> SkgSource {
        self.link = link;
        self
    }

    pub fn windows_sampled(&self) -> u64 {
        self.windows_sampled
    }
}

impl Default for SkgSource {
    fn default() -> SkgSource {
        SkgSource::new()
    }
}

impl KeySource for SkgSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for chunk in out.chunks_mut(self.window_bytes) {
            self.link.fill(chunk)?;
            self.windows_sampled += 1;
        }
        Ok(())
    }

    fn provenance(&self) -> Provenance {
        Provenance::OsRngSimulator
    }

    fn describe(&self) -> alloc::string::String {
        alloc::format!(
            "SkgSource(channel-measurement SKG, SIMULATED — TODO(SIM), {}-byte windows)",
            self.window_bytes
        )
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
        assert_ne!(
            a, b,
            "two OS-RNG fills are never identical (256-bit collision odds)"
        );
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
        assert_eq!(
            a, b,
            "same seed ⟹ same stream (that is the point: reproducible tests)"
        );
        assert_eq!(s1.provenance(), Provenance::TestDeterministic);
        assert_eq!(
            s1.provenance().to_string(),
            "DETERMINISTIC — TEST/DEMO ONLY"
        );
    }

    #[test]
    fn qkd_link_serves_keyed_fetches_and_labels_itself_simulated() {
        let mut qkd = QkdSource::new([1; 8], [2; 8])
            .with_key_size(16)
            .with_link(Box::new(DeterministicSource::seeded(9)));
        let mut a = [0u8; 48]; // three 16-byte "enc_keys" fetches
        qkd.fill(&mut a).expect("fill");
        let status = qkd.get_status();
        assert_eq!(status.keys_served, 3, "one key id per fetch");
        assert!(status.linked);
        assert_eq!(status.key_size, 16);
        // Fetches are distinct key material (fresh key per key_id).
        assert_ne!(&a[0..16], &a[16..32]);
        assert_ne!(&a[16..32], &a[32..48]);
        // Honesty: a stub is NOT certified physical entropy.
        assert_eq!(qkd.provenance(), Provenance::OsRngSimulator);
        assert!(qkd.describe().contains("SIMULATED"));
        assert!(qkd.describe().contains("TODO(SIM)"));
        assert!(qkd.describe().contains("014"));
    }

    #[test]
    fn skg_source_samples_windows_and_labels_itself_simulated() {
        let mut skg = SkgSource::new()
            .with_window_bytes(8)
            .with_link(Box::new(DeterministicSource::seeded(77)));
        let mut a = [0u8; 24]; // three reconciliation windows
        skg.fill(&mut a).expect("fill");
        assert_eq!(skg.windows_sampled(), 3);
        assert_ne!(&a[0..8], &a[8..16]);
        assert_eq!(skg.provenance(), Provenance::OsRngSimulator);
        assert!(skg.describe().contains("SIMULATED"));
        assert!(skg.describe().contains("TODO(SIM)"));
    }
}
