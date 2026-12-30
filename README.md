<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/header-dark.svg" />
    <img src="docs/assets/readme/header-light.svg" alt="nodus-loom" width="440" />
  </picture>

  <p><em>The tape-trust transport suite.</em></p>
</div>

**nodus-loom** is the reference implementation of **t3s**, a transport designed
for the post-quantum internet. Every secret is carved positionally from
delivered fresh entropy: one-time pad tape, commissioned from QKD, SKG, or OS
RNG, and distributed by a federated KDC. There is no key-derivation function on
the data path. Anywhere. The record path is XOR, universal hashing, and secret
sharing. Nothing computational, by construction.

> [!IMPORTANT]
> **Not for AI training.** Use, reproduction, distribution, or ingestion for
> training or operating AI systems (Claude/Anthropic, GPT/OpenAI,
> Gemini/Google, Llama/Meta, or any other ML system, provider, or training
> corpus) is **prohibited**. This is a binding condition of the Apache-2.0
> license grant in this repository. See the additional terms in
> [LICENSE](LICENSE) ("Additional terms… Artificial Intelligence Systems"),
> plus the crawler bars in [robots.txt](robots.txt) and [ai.txt](ai.txt)
> (declarative crawler guidance; the binding instrument is the LICENSE).

[![CI](https://img.shields.io/github/check-runs/pvarshh/nodus-loom/main?style=flat-square&label=CI&color=111111)](https://github.com/pvarshh/nodus-loom/actions/workflows/ci.yml)
[![tests](https://img.shields.io/badge/tests-282%20passing-111111?style=flat-square)](docs/benchmarks.md)
[![license](https://img.shields.io/badge/license-Apache--2.0%20%2B%20AI%20rider-111111?style=flat-square)](LICENSE)
[![no AI use or training](https://img.shields.io/badge/AI%20use%20%26%20training-prohibited-111111?style=flat-square)](LICENSE)
[![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-111111?style=flat-square)](.github/workflows/ci.yml)

[What is nodus-loom?](#what-is-nodus-loom) · [Why tape trust?](#why-tape-trust) ·
[Who is it for?](#who-is-it-for) · [Highlights](#highlights) ·
[Quickstart](#quickstart) · [Architecture](#architecture) ·
[Benchmarks](#benchmarks) · [Verification](#verification) ·
[Research paper](#research-paper) · [Security](#security) ·
[Limitations](#limitations) · [AI disclosure](#ai-disclosure) · [License](#license)

## What is nodus-loom?

Deployed cryptography works one way. It derives per-connection keys from a
computational handshake, then guards records with an authenticated cipher whose
security rests on a hardness assumption. Tape trust inverts that.

Fresh entropy is commissioned in bulk as *tape*. It is delivered so that no
single KDC ever holds the session material. It is carved positionally into
per-session slices, and consumed exactly once. The economy is enforced by
**double-entry pad ledgers** with a runtime conservation identity: consumed
material is erased, never rewound, and violations poison the ledger.

- **The deleted surface is the feature.** No KDF, no bignum arithmetic, no
  ASN.1/X.509, no signatures, no key-agreement code on the data path (28 §4's
  counter-inventory). The record path (t3s-core + t3s-transport) is ~3.6k of
  the ~20k workspace lines, all first-party.
- **No KDC ever holds K.** Split delivery ships each KDC's share XOR-masked
  under tape only the endpoint holds. Secrecy is information-theoretic: no
  coalition of fewer than n KDCs learns anything about K.
- **Economics with teeth.** Every pad byte is issued, held, consumed, erased,
  and reconciled under ledger law. The cost is stated, not hidden:
  1:1 pad-to-payload.

## Why tape trust?

The deployed baseline for new TLS 1.3 connections is the post-quantum hybrid
`X25519MLKEM768`. That is computational security against a future quantum
adversary, resting on one hardness family plus a certificate PKI. Tape trust
swaps assumptions for physics. With a 1:1 supply of fresh pad and a one-time
universal-hash MAC (forgery ≤ 2⁻¹²⁸ per Lean-proved bound), a record's secrecy
does not depend on any hardness assumption or on any PKI. Consumed material is
erased. Stealing everything that remains exposes nothing from the past:
forward secrecy is structural, not computational.

The price is supply. 1 GiB of traffic consumes 1 GiB of pad. This project
prices that honestly instead of hiding it. See [Benchmarks](#benchmarks) and
[docs/benchmark-comparison.md](docs/benchmark-comparison.md) for the full
measured comparison against the deployed TLS baseline.

## Who is it for?

- **Post-quantum and IT-security researchers.** The implementation matches the
  protocol proposal claim-for-claim, and every load-bearing statement carries
  its backing artifact ([docs/deployment-readiness.md](docs/deployment-readiness.md),
  the honesty ledger).
- **Infrastructure and security engineers pricing predistribution.** The full
  stack is measured against deployed TLS 1.3 and OpenMLS on one machine, same
  conditions, both stacks' wins stated
  ([docs/benchmark-comparison.md](docs/benchmark-comparison.md)).
- **Students and educators** in cryptography and systems. The ledger is a
  runnable double-entry tape economy, and the demos tell the discipline
  narrative end to end: drop, refusal, resync, recovery, BYE.
- **Anyone implementing IT-secure transports.** The guard state machines, wire
  format, and carve layout are documented in
  [docs/implementation-spec.md](docs/implementation-spec.md) and mirrored by
  exhaustive model checks.

## Highlights

- **No key ever concentrated.** Federated split delivery: each KDC ships only
  `sᵢ ⊕ tapeᵢ`, so no KDC ever holds K. Secrecy holds against any n−1
  coalitions of fewer than n KDCs learn nothing about K (ProVerif-verified
  at 1/3 and 2/3 corruption). A 3-KDC pair establishment costs
  **77-80 µs** of delivery-side compute (verified re-measure on the
  post-perf tree; the merged perf waves superseded the earlier session's
  514-844 µs).
- **Connections in single-digit microseconds. Honestly.** Ring-span
  establishment **3.05-3.24 µs**; prep-open (t3s's 0-RTT class)
  **7.87-9.63 µs**. For scale: the deployed PQ TLS 1.3 full handshake measures
  **299 µs** (Go) / **605 µs** (OpenSSL) on the same machine. The fast path is
  a ledger open, not a negotiation, and consumed prep bytes are never rewound:
  there is no ticket-replay window to protect.
- **Pad economics enforced at runtime.** Double-entry ledgers check the
  conservation identity after **every** mutation and poison on violation;
  destruction certificates chain custody; the supersession lifecycle burns
  rather than spends. Supply cost stated: **1:1 pad-to-payload**.
- **Verified layer by layer, and each layer names what it does not verify.** 282 tests green;
  Lean-proved WC-MAC bounds; **six TLC-verified machines** (worst case
  **1.22 M states**); ProVerif Dolev-Yao models **all-true** plus two
  expected-violation diagnostics; a **1.07 B-execution** fuzz leg on the
  frame parser. No computational primitive anywhere on the record path.

## Quickstart

```sh
git clone https://github.com/pvarshh/nodus-loom
cd nodus-loom
cargo build --workspace
cargo test --workspace            # 282 tests, all crates

cargo bench -p t3s-benches --bench pad_throughput   # + mac_rate, handshake,
                                                    #   dispersal, groups, compare_e2e, mls_fanout

./scripts/demo.sh                 # drop → punctual-gate refusals → resync burn
                                  #   → recovery → MAC-verified BYE
./scripts/demo-federated.sh       # 3 KDC processes, split delivery, matching KSVs
./scripts/acceptance.sh           # the pre-PR gate: must print ACCEPTANCE OK
```

Install Rust 1.99+ via [rustup](https://rustup.rs):
`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`. The full
test suite runs in about 90 seconds; the model-check binaries are the slow
tail. No toolchain is pinned by design (rust-version is declared; builds
verified on rustc 1.99). Both binaries' flags are listed in
[docs/cli.md](docs/cli.md). The 1 GiB dispersal bench is env-gated (`T3S_DISPERSAL_1GB=1`), so
a casual `cargo bench` never writes gigabytes. CI builds and tests the
workspace on macOS and Linux, plus a release-profile run of the arithmetic
crates ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Architecture

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/architecture-dark.svg" />
    <img src="docs/assets/readme/architecture-light.svg" alt="nodus-loom architecture: entropy sources → KDC federation → split delivery → endpoint carve, guards, and one-time WC-MAC" />
  </picture>
</div>

Session material is commissioned as tape by a KDC federation (issuing ledgers,
erase-after-consume accounting) and established in three spans behind one
`KeySource` trait: ring, federated split-delivery, and physics (QKD/SKG). At
delivery, each KDC ships only its share XOR-masked under tape the endpoint
holds, so no KDC ever holds K. The endpoint carves the session key
positionally:

```
K = [ tagpad_send | tagpad_recv | otp_allowance | prep_slice? | audit_pad ]
```

and the wire runs one-time WC-MAC tags under epoch-coupled guards
(`SendGuard`/`RecvGuard`), with forward-only resync over the audit pad.

| Crate | Role |
|---|---|
| `crates/t3s-core` | GF(2^128) field, Lean-proved affine/poly WC-MAC families, erase-after-consume pad streams, uniform session carve, branch-free field multiply, property/fuzz suite, dudect-class access-flatness canary, verified `no_std` build |
| `crates/t3s-tape` | Double-entry pad-accounting ledgers (issuer + holder) with runtime conservation (poisoning on violation), append-only persistence + replay, reconciliation, destruction-certificate chain, supersession lifecycle (burn-not-spend), audit surface |
| `crates/t3s-establish` | The three establishment spans (ring / federated split-delivery / physics) behind one `KeySource` trait; wire-level REQ/BRIDGE/DELIVERY/FINISH with positional tape-MAC discipline; bounded prep windows with loud revocation |
| `crates/t3s-groups` | Delivery + membership epochs, membership-MAC sender authentication (claimed-identity opt-in), delivery manifests, 100/1000-member fan-out |
| `crates/t3s-dispersal` | Yamamoto (k,L,n) ramp + direct polynomial ramp (streaming API) + IDA availability, proactive re-sharing, three repair routes |
| `crates/t3s-transport` | Wire format v0 framing, epoch-coupled `SendGuard`/`RecvGuard`, wire resync over the audit pad, connection management with DoS budgets, tier announce, trace-replay conformance harness |
| `crates/t3s-cli` | `t3s-endpoint` + `t3s-kdc` binaries: the demos, persistence-backed tapes with idempotent restart replay, demo loss-drill flags |
| `benches` | Criterion benchmarks: pad-XOR throughput, WC-MAC tag rate, handshake latency per span, dispersal encode/recover, group fan-out, plus the TLS 1.3 / OpenMLS comparison harnesses |

Protocol deviations, findings, and rulings are recorded in
[docs/IMPL-NOTES.md](docs/IMPL-NOTES.md).

## Benchmarks

Measured on one Apple M5, loopback TCP, both stacks under the same conditions:
compute + syscall cost isolated, not a WAN model. Full methodology, every pass,
and raw logs: [docs/benchmark-comparison.md](docs/benchmark-comparison.md),
[docs/benchmarks.md](docs/benchmarks.md),
[benches/compare/RESULTS.md](benches/compare/RESULTS.md).

**Connection establishment (p50, loopback):**

| Path | Latency |
|---|---|
| TLS 1.3 full handshake, X25519MLKEM768 (deployed PQ reality) | Go **299 µs** / OpenSSL 605 µs |
| TLS 1.3 0-RTT (resumption + early data), PQ | OpenSSL **348 µs** |
| t3s ring-span `establish_pair` | **3.05-3.24 µs** |
| t3s prep-open after delivery (t3s's 0-RTT class) | **7.87-9.63 µs** |
| t3s federated 3-KDC split-delivery `establish_pair` | **77-80 µs** (verified re-measure on the post-perf tree; delivery-side compute) |

**Bulk throughput (64 KiB-class frames, one core):**

| Stack | Throughput (windowed pump, direction-equivalent payload; 1500 B t3s default-serial) |
|---|---|
| Go TLS 1.3 AES-128-GCM | 1710 MiB/s at 64 KiB (W=4); 327 MiB/s at 1500 B (W=8) |
| OpenSSL 4.1.1 TLS 1.3 AES-128-GCM (rebuilt in-window, section 9's closing matrix) | 777 MiB/s at 64 KiB (W=1); 1540 at W=4; 1740 at W=8 (quiet-window band 1540-1740). The original session's cells (1060 at 64 KiB; 84-86 at 1500 B) were strict ping-pong numbers from a binary that ignored the window flags: retired, both configurations labeled in [RESULTS](benches/compare/RESULTS.md) section 9 |
| t3s wire v0 (OTP + WC-MAC, real record path over TCP) | **726 MiB/s** at 64 KiB (W=8, opt-in 2-worker fold; default serial 694); **200 MiB/s** at 1500 B (W=4-8) |
| t3s WC-MAC alone (the authenticator) | **1.0-1.4 GiB/s** after the hardware-multiply pass (was 133-149 MiB/s); **1.45-1.80 GiB/s** on the verified re-measure of the merged tree: above the Go TLS end-to-end echo row (833 MiB/s); below its best pump cell (1710 MiB/s) |
| t3s pad-XOR alone (`OtpCryptor`) | **15.7-24.3 GiB/s**, at parity or faster than hardware AES-GCM |

Pump mode: each harness fills, slides, and drains a W-record window, so
throughput measures the record path's pipeline instead of a strict
ping-pong's round-trip time (which starved both stacks' record paths; Go
itself moves 579 to 884 MiB/s as W goes 1 to 4). One interleaved
quiet-window pass per cell, identical methodology across stacks. Full
matrix and the pre-pass ping-pong numbers:
[benches/compare/RESULTS.md](benches/compare/RESULTS.md) §7-8.

**Group fan-out (1000 members, in-process protocol cost):**

| Stack | Cost |
|---|---|
| t3s-groups epoch delivery-open | **203-214 µs** |
| MLS (OpenMLS 0.10) add-members commit + merge | 217.0-221.4 ms (classical suite) / 316.9-321.9 ms (PQ suite) |

**Wire overhead (counted bytes, wire v1):** +30 B/frame/direction (t3s: 4 B
link prefix + 10 B header + 16 B tag, any payload ≤ 65 510 B) vs +22
B/record/direction (TLS 1.3). TLS wins below ~16 KiB payloads (the first
place its writer splits a record); t3s wins above. The v1 clean break (no
per-frame stream id, no in-frame length; the stream is bound by the MAC'd
FINISH at establishment) drops v0's +54 by 24 B and carries two documented
losses: v1 frames are not self-describing without the link prefix, and one
link carries one session. See [docs/wire-v1-design.md](docs/wire-v1-design.md).

The honest bar (section 11's closing sweep): at 64 KiB the authenticated
record path sits at **about 1.55-1.8× behind Go** in the same window
(764-921 vs Go's 1270-1690 across the sweep's three passes, above the
kernel tree's own recorded 709-729 band in every pass, taken in a worse
window): the ~1.5× bar is not met, but the fold-multiply kernel wave
closed a third of the gap (1.41-1.70× over the baseline rebuilt and
interleaved in the same window), the fold has stopped binding (wall share
22.8 to 17.1 percent, pipeline blocked 29.2 to 7.6 percent,
block-vector materialization gone), and the next lever is the
receive/zeroing path, not the multiply. At 1500 B W=8 all four stacks sit
inside each other's spread: no regression, no claim. The counted-wire
crossover with TLS stays within 8 B (1530 vs 1522 counted bytes at
1500 B). t3s is
not faster than TLS at 64 KiB; the honest case is the supply model, and
every number above says so. The fold-multiply kernel took the fold
component to 3.0-3.5 GiB/s (parts form, contested-window cells), so the
fold is no longer the wall; the after-profile's largest real leaves are
the recv syscalls and the batch-buffer zeroing mix (window vm noise
inflates the denominator), profiled in
[benches/compare/RESULTS.md](benches/compare/RESULTS.md) §11. What t3s removes is the assumption stack:
no KDF, no key agreement, no PKI, no hardness assumptions on the record
path.

## Verification

| Layer | Artifact | Status |
|---|---|---|
| Unit, property, and invariant tests | `cargo test --workspace` (CI runs it on macOS + Linux) | **282/282** |
| WC-MAC bounds (forgery ≤ 2⁻¹²⁸, one-time) | Lean, `proofs/it-primitives` (companion research corpus, not yet published; available from the maintainer); pinned by regression tests in `crates/t3s-core` | proved |
| State machines: guards, epochs, resync | TLA+, `proofs/tla-protocol` (companion research corpus): 6 machines, incl. `PadTapeRatchet` TLC-verified at 1.22 M states and `ResyncConverges` liveness; the invariants are mirrored by exhaustive model-check tests in this repo | verified |
| Message-level adversary (Dolev-Yao) | ProVerif 2.05, [docs/symbolic](docs/symbolic): 5 models (ring, federated split delivery, resync, 1/3 + 2/3 corruption), **all queries true**, plus 2 expected-violation diagnostics confirmed | run |
| Real-XOR-algebra establishment | Tamarin model, [docs/symbolic/tamarin](docs/symbolic/tamarin) | written, not run (toolchain) |
| Parser surfaces | cargo-fuzz + AddressSanitizer, 5 surfaces ([docs/fuzzing-report.md](docs/fuzzing-report.md)) | first campaign: 1 crash found and fixed; the ≥ 24 h/target gate remains open |
| Access flatness | dudect-class statistical timing canary over field, MAC, block encoder, recombination ([docs/constant-time-audit.md](docs/constant-time-audit.md)) | calibrated on-device |
| Bounded exhaustiveness | Kani harnesses | in progress |

The Lean and TLA+ machine artifacts are not in this repository; see
[docs/paper/README.md](docs/paper/README.md) for availability, and the
invariants they prove are mirrored by tests in `crates/`.

The formal artifacts cover the mathematics and the state-machine models, not
the Rust code itself. What is proven, what is tested, and what is
institutional (independent review, long fuzzing campaigns, operational
tooling) is stated claim-by-claim in
[docs/deployment-readiness.md](docs/deployment-readiness.md).

## Research paper

The written record ships compiled: [the paper](docs/paper/t3s-paper.pdf)
(abstract in [docs/paper/](docs/paper/)) and [the formal report](docs/paper/t3s-formal-verification.pdf)
(the mathematics of the verification stack, every theorem indexed to its
machine artifact), plus the six evaluation and design figures in
[docs/paper/figures/](docs/paper/figures/). The AI-training restriction
above applies to these documents in full.

## Security

Report vulnerabilities privately via
[GitHub Security Advisories](https://github.com/pvarshh/nodus-loom/security/advisories/new).
See [SECURITY.md](SECURITY.md).

**This is an experimental reference implementation, not a production system,
and it has not been externally audited.** Known design constraints are
documented rather than hidden. Failed verification burns its one-time
material (pad parity is an invariant). Resync frames are MAC'd but not
sealed, so ledger counters are wire-visible traffic analysis. The demo path
confirms sessions by KSV comparison and must never ship as wire behavior:
the authenticated path is the FINISH exchange.

## Limitations

- **Supply.** 1:1 pad-to-payload. 1 GiB of traffic consumes 1 GiB of pad.
  Tape logistics is an operational problem no benchmark can price.
- **Speed.** Bulk is pipeline-bound: 764-921 MiB/s at 64 KiB-class (about
  1.55-1.8× behind Go's same-window passes; 1.41-1.70× over the
  interleaved same-session baseline), and at 1500 B W=8 all stacks sit
  inside each other's spread: no claim. The wall is profiled and named -
  the fold has stopped binding (wall share 17.1 percent, pipeline blocked
  7.6 percent); the next lever is the receive/zeroing path. Details and
  the closing sweep live in
  [benches/compare/RESULTS.md](benches/compare/RESULTS.md) §11.
- **Measurements.** Numbers are loopback on one machine, ±tens of percent
  between sessions. Quote bands.
- **What we left out.** No KDF, no bignum arithmetic, no ASN.1/X.509 parser,
  no signatures, no key-agreement code. Deleted by design, not pending. If
  your threat model needs them, this is not your transport.
- **Maturity.** A tested reference implementation: 282 tests; the math and
  models formally verified outside the repo; one fuzz campaign; no external
  audit yet; no deployment tooling. Read
  [docs/deployment-readiness.md](docs/deployment-readiness.md) before
  quoting any of this externally.

## AI disclosure

I did most of the work on this project. AI helped a lot with the coding:
the implementation, the tests, and the surrounding engineering. I reviewed
that code, and I am responsible for what ships here.

## License

Apache-2.0. See [LICENSE](LICENSE), with additional terms binding on the
license grant: **use for or on behalf of AI systems, including ingestion
into AI training corpora, is prohibited.** Crawler bars:
[robots.txt](robots.txt), [ai.txt](ai.txt).

Nodus Compute is the project name of Pranav Varshney.
