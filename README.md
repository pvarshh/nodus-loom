# t3s implementation

Reference implementation of **t3s** (the tape-trust transport suite) — the
predistribution-native transport of `04-protocol-proposal.md`: every secret is
carved *positionally* from delivered fresh entropy; there is no key-derivation
function anywhere on the data path (DD-12). The data path is XOR, universal
hashing, and secret sharing — nothing computational, by construction (DD-1).

## Layout

| Crate | Role | Spec anchor |
|---|---|---|
| `crates/t3s-core` | GF(2^128) field, the Lean-proved affine WC-MAC family, pad streams with monotone erase-after-consume consumption, the uniform session carve | 09 §2, 15 §3.1, 07 §3; `proofs/it-primitives` |
| `crates/t3s-tape` | Double-entry pad-accounting ledgers (issuer + holder), reconciliation, destruction certificates; ledger conservation is a runtime invariant (F-05) | 09 §3 |
| `crates/t3s-establish` | The three establishment spans (ring / federated split-delivery / physics) behind one trait; the pluggable `KeySource` entropy trait | 15 §3, 08 §3, DD-9 |
| `crates/t3s-groups` | Delivery epochs + membership epochs per `GroupEpochs.tla`; membership-MAC sender auth default (DD-13) | 16 |
| `crates/t3s-dispersal` | Yamamoto (k,L,n) ramp + direct polynomial ramp + IDA availability layer; jurisdictional self-dispersal client | 11 §1–§6 (erratum⁴ semantics), F-06 |
| `crates/t3s-transport` | Wire format v0 framing, the epoch-coupled send guard (TLC pin from `PadTapeRatchet`), resync from ledger state | 15 §4/§7, F-04 |
| `crates/t3s-cli` | `t3s-endpoint` + `t3s-kdc` binaries — localhost end-to-end demo | 15 §3.3 |
| `benches` | Criterion benchmarks: pad-XOR throughput, WC-MAC tag rate, handshake latency per span, dispersal encode/recover, group fan-out | 29 §5 |

Docs live in [`docs/`](docs/): the implementation spec (wire format v0,
establishment flows, invariant list), deployment-readiness (honesty stub), and
`IMPL-NOTES.md` (deviations from the research docs + the wave-1 assignment
table).

## Status

Skeleton wave (the architecture spine): public APIs fixed and documented,
load-bearing IT machinery implemented with property tests that mirror the
TLC-verified invariants (`proofs/tla-protocol/PROOF-STATUS.md`) and the
Lean-proved primitive bounds (`proofs/it-primitives/PROOF-STATUS.md`).
Specialists fill the service surfaces (delivery scheduling, persistence,
delivery trees, hardening) against the seams in `docs/IMPL-NOTES.md`.

## Non-goals (by design)

No KDF, no bignum arithmetic, no ASN.1/X.509 parser, no signatures, no
key-agreement code (28 §4's counter-inventory). The deleted surface is where
the computational era's CVEs lived; its absence here is a feature, and it is
why the whole data path is this repository's own ~2k lines.

## Running the demo

```
./scripts/demo.sh
```

One KDC process (3 logical federation nodes), two endpoints: split-delivery
establishment, matching KSV tags printed by both ends (the 09 §2 accident
check — same recombined session pad from shares no KDC held), then
OTP-protected MAC'd lines both directions.

## Building

```
cargo build --workspace
cargo test --workspace
```

No toolchain file is pinned on purpose: builds are verified on rustc 1.99
(see `docs/IMPL-NOTES.md`).
