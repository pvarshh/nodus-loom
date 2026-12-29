# Changelog

## Unreleased (the 12-28 wave, branch tip only until the gates close)

- Wire format v1 (clean break from v0, approved design in
  docs/wire-v1-design.md): 10-byte header (version byte, packed
  type/tier/otp control byte, epoch, seq), 16-byte WC tag, 4-byte link
  prefix, +30 counted B/frame vs v0's +54. The per-frame stream id is
  bound at establishment (FINISH MACs it, unchanged); the payload length
  rides the link prefix and the fold's length block. Documented losses:
  v1 frames are not self-describing without the link prefix, and one link
  carries one session.
- Bulk-path structural levers: batched receive syscalls (a whole pipelined
  window per read), in-place tag verification and OTP open, in-place echo
  sealing, one vectored write per batch, and evaluation-order-only fold
  ILP (8-chain chunking, cross-frame interleaved folds). Tags bit-identical.

## v0.1.0-experimental (2026-12-27)

The first published snapshot of the t3s reference implementation. Code-only
snapshot: the tag pins the workspace at its first public state.

- The full t3s data path: GF(2^128) WC-MAC families (Lean-proved bounds),
  erase-after-consume pad streams, positional session carve, double-entry
  pad ledgers with runtime conservation, the three establishment spans with
  federated split delivery, delivery/membership epochs, Yamamoto and
  polynomial ramps with IDA availability, wire format v0 with punctual
  guards and forward-only resync.
- 214 tests green; six TLC-verified TLA+ machines mirrored by exhaustive
  model-check tests; ProVerif Dolev-Yao models all-true (plus two
  expected-violation diagnostics); a first cargo-fuzz campaign over the five
  parser surfaces; a constant-time audit with optimizer-proof erasure.
- A measured comparison against deployed TLS 1.3 (X25519MLKEM768) and
  OpenMLS: establishment and fan-out wins, an honestly decomposed bulk gap
  (see docs/benchmark-comparison.md).
- Apache-2.0 with additional terms: use for or on behalf of AI systems,
  including ingestion into AI training corpora, is prohibited (LICENSE;
  see also NOTICE, robots.txt, ai.txt).
