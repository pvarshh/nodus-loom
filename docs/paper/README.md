# The research paper

The full written record of the design, the proofs, and the measurements
ships here as two compiled PDFs:

| File | What it is |
|---|---|
| [t3s-paper.pdf](t3s-paper.pdf) | The paper (IEEEtran two-column). Abstract below. |
| [t3s-formal-verification.pdf](t3s-formal-verification.pdf) | The formal report. Typesets, explicitly, the mathematics of the verification stack (Lean, TLA+/TLC, ProVerif) with every theorem stated in a form faithful to its formalization, classification per result, and appendices indexing every theorem to its machine artifact. |

The six vector figures of the paper's evaluation and design sections are
also included in [`figures/`](figures/) (worlds, keygraph, sequence,
ratchet, ladder, benchmarks).

Both PDFs are dated research snapshots: their test chronicles and
cross-references reflect the tree at their compile date, not the current
tip; the repository's claim ledger ([../deployment-readiness.md](../deployment-readiness.md))
carries the live counts and claim classes. Known drift is queued in the
companion corpus's errata file for the next render pass.

LaTeX sources are not published in this repository. The full sources and
the machine artifacts behind every theorem are available from the
maintainer, and the paper is being prepared for arXiv. The license rider
stated in the repository root applies to these documents in full: use for
or on behalf of AI systems, including ingestion into AI training corpora,
is prohibited (see [../../LICENSE](../../LICENSE)).

**AI disclosure.** The author did most of the work. AI helped a lot with
the coding. The author reviewed that code and is responsible for the
paper and the implementation.

## Abstract (the paper)

If a constructive proof of P=NP with practical algorithms were established,
every provably one-way function would fall, and with it all of
computational public-key cryptography. What survives is what was never
computational: information-theoretic primitives and physics-based key
sources. The paper presents t3s (the tape-trust transport suite), the
first end-to-end information-theoretic transport architecture designed as
a contingency for that world, and a coherent design point for a
post-quantum internet in its own right.

t3s is predistribution-native: every secret is carved positionally from
delivered fresh entropy, with no key derivation and no computational
assumption on the data path. Keys are a logistics problem (a three-layer
key graph refreshed by courier economics). Identity is possession times
directory times freshness. Governance replaces the trust work signatures
used to do. The design buys unconditional forward secrecy, replay-limited
0-RTT, and retroactive immunity (traffic safe in all three threat worlds:
post-NP, quantum-only, classical), and states its losses honestly: public
verifiability, non-repudiation, offline trust, and post-compromise
resynchronization are gone by design, and the floor is conditional on
entropy integrity.

The authors claim no new cryptographic primitives: an adversarial
prior-art sweep verified every ingredient is known; the composition into
transport, identity, and governance is the contribution. The paper's
stated contributions are (i) a machine-checked verification methodology
for such a stack, (ii) this Rust reference implementation, (iii)
single-node benchmarks at primitive-speed parity with AES-256-GCM and a
measured side-by-side against a deployed TLS 1.3 + X25519MLKEM768
baseline, honest where the baseline wins, and (iv) two analyses the
authors believe novel: verification-cost armor, and conditional
retroactive immunity. Every load-bearing claim carries an explicit
classification, and the two problems that decide whether the architecture
matters at scale (pad economics and open membership) are stated as open,
named, and unvalidated.
