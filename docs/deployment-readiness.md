# deployment-readiness — the honesty ledger (stub, to be filled by the waves)

**Status:** STUB by design. This file is the deployment-facing honesty
document the repo contract demands (04's "what is lost is stated, not
hidden"; DD-21's claim-classification audit). Each section below is a
committed structure with its fill-in owner; nothing here is claimed as done
until its evidence lands. Every claim in the final document must carry one
of: PROVEN / EMPIRICALLY-TESTED / CONJECTURED-HEURISTIC, with the backing
artifact named (DD-21).

## 1. What is actually running today (fill: now, by the spine)

* A Rust workspace of 8 crates whose data path is entirely
  information-theoretic by construction: XOR over delivered pads, the
  Lean-proved affine WC-MAC family over GF(2^128), positional carving,
  double-entry ledgers with a runtime conservation identity, the
  TLC-mirrored session guards, Yamamoto/direct ramp + IDA, and the
  GroupEpochs state machine with an exhaustive model-check mirror.
* A localhost end-to-end demo (`t3s-kdc` + 2 × `t3s-endpoint`) with split
  delivery, KSV confirmation, and OTP-protected MAC'd traffic.
* Property tests mirroring the machine-checked invariants
  (implementation-spec §6), criterion benches for the 29 §5 gate table.
* NOT running: a real federation (3 logical KDCs in one process), real
  persistence, delivery trees, DC-nets, committee MPC, real QKD/SKG
  drivers, any network larger than localhost.

## 2. Entropy integrity — the load-bearing premise (fill: entropy wave)

* Every unconditional claim in this stack is conditional on entropy
  integrity (F-11's independence premise is UNTESTED; the one silent,
  unbounded damage class — R-13). The deployment gate is the four-stage
  chain of 31: generate (source diversity) → certify (SP 800-90B lineage,
  provenance artifacts) → combine (XOR multi-source) → ledger-from-birth.
* What exists: the `KeySource` seam, the `ConcatSource` combination rule,
  provenance labels. What does NOT exist: any certification battery, any
  real source driver, any independence testing.
* Evidence to attach: per-source battery records, combination proofs of
  record, the ledger-from-birth wiring into `t3s-tape`.

## 3. Erasure is an oracle (fill: platform wave)

* Every unconditional claim resting on erasure (IT-FS, retroactive
  immunity, one-time discipline) inherits a hardware premise the software
  cannot check (04 §6, R-08). This repo implements software zeroization
  only. Evidence to attach: the hardware erasure contract (tamper-evident
  memory, monotone counters), the two-person control procedure, spot-audit
  records (09 §3).

## 4. Side-channel posture (fill: hardening wave)

* DD-22: sequential consumption is access-flat by construction — index =
  position, independent of content. The dudect-class empirical test
  (28 §3 item 5) has NOT been run; DD-22's constant-time claim stays
  CONJECTURED until it passes. The table-free GF(2^128) multiply is
  branch-flat but not formally leakage-audited.

## 5. Performance envelope (fill: bench wave, consumes `benches/`)

* Baseline to beat/confirm: 29 §2's corrected kernels (XOR ≈ 9.6–10.2 GB/s;
  NH ≈ 9.2–11.4 GB/s ≈ AES-256-GCM 9.8 — parity, NOT a speed win). The
  benches/ numbers replace the kernel proxies with real-path numbers.
* Handshake latency is a logistics number (29 §4): the benches measure the
  compute side only; prep-window latencies need the delivery service.
* Grace-window leakage quantification (OQ-21's acceptance test) is NOT
  implemented — it is the dispersal wave's deliverable, against 11 §2's
  equivocation semantics.

## 6. Federation and custody (fill: federation wave)

* Split delivery is implemented with the docs' literal XOR flow (no KDC
  holds K — structural test present). The t-of-n availability reading
  (08 §5.1) needs a threshold/DKG construction: open seam, named in
  IMPL-NOTES. Collusion threshold = published parameter is a GOVERNANCE
  deliverable, not a code deliverable.
* The interim tier: `InterimT2Labeled` exists as a label; the burn-on-signal
  rule (R-03) exists as `WriteOffReason::BurnedOnSignal`. The unmasked-
  delivery fraction metric is not yet produced.

## 7. What is lost, stated (fill: keep verbatim from 15 §8 / 04 §4)

Public verifiability and non-repudiation are gone by design (notary rings
replace them); offline trust shrinks to prep windows; post-compromise
self-healing does not exist — re-enrollment replaces it; metadata to KDCs
is the price of federation; entropy compromise is the silent unbounded
class; recovery after disaster is physical logistics. No claim in this
repository may soften any row of that table.

## 8. Certification posture (fill: certification wave)

Per DD-21: a validated module ships its claim ledger with backing
artifacts. Current classification of every load-bearing implemented claim:
* Affine/Poly WC-MAC bounds — PROVEN (Lean, `proofs/it-primitives`).
* Ratchet/ledger/group/custody invariants — MODEL-CHECKED (TLC) + mirrored
  as property tests here (EMPIRICALLY-TESTED at reduced bounds).
* Ramp semantics — PROVEN (Lean F-06) + property-tested at menu scale.
* Performance claims — pending `benches/` numbers (then EMPIRICALLY-TESTED,
  single-node micro-benchmarks, HEURISTIC for planning per 29 §1).
* Entropy independence — CONJECTURED (F-11 premise untested).
* DD-22 constant-time — CONJECTURED until the dudect-class test passes.
