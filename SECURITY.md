# Security Policy

## Reporting a vulnerability

Report privately via [GitHub Security Advisories](https://github.com/pvarshh/nodus-loom/security/advisories/new)
("Report a vulnerability"). Do not open a public issue for a security
problem. Include what you ran, what you observed, and the commit you tested
against. You will get an acknowledgment, and fixes land on `main` with a
public advisory once a patch exists.

## Scope

The shipped data path is the security surface this project claims anything
about: `crates/t3s-core` (GF(2^128) WC-MAC families, pad streams, session
carve), `crates/t3s-tape` (double-entry pad-accounting ledgers),
`crates/t3s-establish` (the three establishment spans, split delivery),
`crates/t3s-groups`, `crates/t3s-dispersal` (Yamamoto ramp + IDA), and
`crates/t3s-transport` (wire v0 framing, SendGuard/RecvGuard, resync).
The demo binaries in `crates/t3s-cli` and the comparison harnesses in
`benches/` are evaluation instruments, not hardened services.

## Maturity: this is an experimental reference implementation

**Nodus Loom is a research reference implementation, not a production
system.** No external party has audited it. The verification that exists
(property tests mirroring TLC-verified TLA+ models, Lean proofs of the
WC-MAC bounds, ProVerif Dolev-Yao models of establishment and resync, a
first libFuzzer/ASan campaign) is documented in the repository's own
reports. It is also incomplete. See
[docs/deployment-readiness.md](docs/deployment-readiness.md) for the honest
ledger of what is real, what is simulator-backed, and what remains
institutional (independent review, long-running fuzzing, operational
tooling). Do not protect real traffic with it before reading that document.

## Known design constraints (not bugs, read before reporting)

- **1:1 pad-to-payload supply.** Every payload byte consumes one pad byte.
  The volume cost is stated plainly in
  [docs/benchmark-comparison.md](docs/benchmark-comparison.md) (§3 Row 3).
- **Failed verification burns material.** Parity is an invariant: a failed
  MAC check consumes the one-time material it guarded (documented in
  [docs/symbolic/README.md](docs/symbolic/README.md), DF-5/DF-6; that
  report's findings are numbered DF-1..DF-8, distinct from the formal
  verification items F-01..F-18). An on-path
  attacker can burn pads by replaying frames. Recovery is resync or
  re-commission, bounded by the conservation ledger.
- **Resync frames are MAC'd but not sealed**: ledger counters are
  wire-visible traffic analysis (DF-7).
- The demo path confirms sessions by KSV comparison and is **not** the
  wire protocol (DF-1/DF-4); the authenticated path is the FINISH exchange.
