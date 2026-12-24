# t3s implementation

Reference implementation of **t3s** (the tape-trust transport suite) — the
predistribution-native transport of `04-protocol-proposal.md`: every secret is
carved *positionally* from delivered fresh entropy; there is no key-derivation
function anywhere on the data path (DD-12). The data path is XOR, universal
hashing, and secret sharing — nothing computational, by construction (DD-1).

## Layout

| Crate | Role | Spec anchor |
|---|---|---|
| `crates/t3s-core` | GF(2^128) field, the Lean-proved affine/poly WC-MAC families (key-carried folds — the skeleton's forgeable public-generator fold is fixed and pinned by regression tests), pad streams with monotone erase-after-consume consumption, the uniform session carve, branch-free field multiply, property/fuzz suite, dudect-class access-flatness canary, verified `no_std` build | 09 §2, 15 §3.1, 07 §3; `proofs/it-primitives` |
| `crates/t3s-tape` | Double-entry pad-accounting ledgers (issuer + holder) with runtime conservation (poisoning on violation), append-only persistence + replay, reconciliation, destruction-certificate chain, supersession lifecycle (burn-not-spend), audit surface | 09 §3 |
| `crates/t3s-establish` | The three establishment spans (ring / federated split-delivery / physics) behind one trait; DD-24 SplitStyle seam (t-of-n threshold alongside the XorAll default); wire-level REQ/BRIDGE/DELIVERY/FINISH with positional tape-MAC discipline; bounded prep windows with loud revocation; `KeySource` trait with OS-RNG driver and honest QKD/SKG simulator stubs | 15 §3, 08 §3, DD-9, DD-24 |
| `crates/t3s-groups` | Delivery epochs + membership epochs per `GroupEpochs.tla` (exhaustive model-check mirror is the contract); membership-MAC sender auth default (DD-13) with the claimed-identity opt-in; delivery manifests; OQ-26 delivery trees; 100/1000-member fan-out bench | 16 |
| `crates/t3s-dispersal` | Yamamoto (k,L,n) ramp + direct polynomial ramp (streaming API, pre-solved solver) + IDA availability; proactive re-sharing; all three 11 §4 repair routes; OQ-21 grace-leak harness; DD-9 dispersal client with period-bound share tags and the Manifest seal | 11 §1–§6 (erratum⁴ semantics), F-06 |
| `crates/t3s-transport` | Wire format v0 framing, the epoch-coupled send guard (TLC pin from `PadTapeRatchet`), wire resync protocol over the per-side-split audit pad, connection management with DoS budgets, tier announce, DD-23 trace-replay conformance harness | 15 §4/§7, F-04, DD-23 |
| `crates/t3s-cli` | `t3s-endpoint` + `t3s-kdc` binaries — localhost demos, N-process federation, persistence-backed tapes with idempotent restart replay, demo loss-drill flags, ops RUNBOOK | 15 §3.3 |
| `benches` | Criterion benchmarks: pad-XOR throughput, WC-MAC tag rate, handshake latency per span, dispersal encode/recover (+ env-gated 1 GB run), group fan-out — results in `docs/benchmarks.md` | 29 §5 |

Docs live in [`docs/`](docs/): the implementation spec (wire format v0,
establishment flows, invariant list), `benchmarks.md` (measured numbers vs
29 §5's gate table), `deployment-readiness.md` (the honesty ledger), and
`IMPL-NOTES.md` (deviations from the research docs + the wave-1 assignment
table + the merged §4 findings record).

## Status

Wave 1 merged (integration thread RESE-20): all six specialist branches
(core, establish, tape, groups, transport, dispersal) integrated onto the
spine; **184 tests green**; `cargo build --workspace --all-targets`
zero-warnings; both demos end-to-end green; bench suites run with results
consolidated against 29 §5's gate table. The invariants mirroring the
TLC-verified models (`proofs/tla-protocol/PROOF-STATUS.md`) and the
Lean-proved bounds (`proofs/it-primitives/PROOF-STATUS.md`) are green, and
the honest deployment posture — what is real, what is simulator-backed,
what is institutional — is stated in
[`docs/deployment-readiness.md`](docs/deployment-readiness.md).

## Non-goals (by design)

No KDF, no bignum arithmetic, no ASN.1/X.509 parser, no signatures, no
key-agreement code (28 §4's counter-inventory). The deleted surface is where
the computational era's CVEs lived; its absence here is a feature, and it is
why the whole data path is this repository's own ~4k lines.

## Running the demos

```
./scripts/demo.sh            # full discipline narrative: drop → gate refusals
                             # → resync burn → recovery → BYE
./scripts/demo-federated.sh  # 3 KDC processes, matching KSVs
```

`demo.sh`: one KDC process (3 logical federation nodes), two endpoints:
split-delivery establishment, matching KSV tags printed by both ends (the
09 §2 accident check — same recombined session pad from shares no KDC
held), OTP-protected MAC'd lines both directions, then the drilled loss:
a dropped frame, punctual-gate refusals with visible strikes, a link
break, resync-from-ledger-state burning the gap forward, recovery
traffic, MAC-verified BYEs.

## Building

```
cargo build --workspace
cargo test --workspace
cargo bench --package t3s-benches --bench pad_throughput   # + the other suites
```

No toolchain file is pinned on purpose: builds are verified on rustc 1.99
(see `docs/IMPL-NOTES.md`). The 1 GiB dispersal bench is env-gated
(`T3S_DISPERSAL_1GB=1`) and disk-aware — casual `cargo bench` never
writes gigabytes.
