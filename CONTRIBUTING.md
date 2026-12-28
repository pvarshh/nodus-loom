# Contributing to nodus-loom

Contributions are welcome. This document is short on purpose: the repo's
discipline lives in its docs, and the gate is a script.

## Scope

This repository is the reference implementation of the t3s design: the
information-theoretic record path, the tape economy, the establishment
spans, and the verification harnesses. Good first contributions: test
coverage, fuzz targets, benchmark harnesses, documentation fixes, platform
ports of the demo tooling, and tooling around the verification pipeline.
New cryptography on the data path is out of scope by construction: the
dependency list is the thesis (nothing computational on the record path;
see [docs/IMPL-NOTES.md](docs/IMPL-NOTES.md), §2).

**Distribution is tagged source.** This repository ships as tagged source
checkouts, not as published crates: crates.io publishability is not a goal
for v0.1 (the workspace's internal path dependencies are intentionally
unpublished). The per-crate NOTICE copies exist so that any redistribution
of a crate directory still carries the attribution terms; after editing
the root NOTICE, run `scripts/sync-notice.sh` and commit the copies
together (`--check` verifies the copies against the root file without
writing).

## The acceptance gate

Before a PR moves main, this must pass and print `ACCEPTANCE OK`:

```sh
./scripts/acceptance.sh
```

It runs the zero-warning build, the full debug-profile test suite, and the
release-profile arithmetic-crate run. Both demos should also stay green:

```sh
./scripts/demo.sh
./scripts/demo-federated.sh
```

Run the suite in a private target directory if you keep multiple clones
(`CARGO_TARGET_DIR=$HOME/targets/nodus-loom`): shared target directories
contaminate libtest binary names across clones and produce phantom
failures. Benchmarks: `cargo bench -p t3s-benches --bench <suite>`; the 1 GiB
dispersal bench is env-gated (`T3S_DISPERSAL_1GB=1`).

## The claim ledger

Every load-bearing claim in the docs carries a classification (PROVEN /
EMPIRICALLY TESTED / MODEL-CHECKED / CONJECTURED) with its backing artifact,
per [docs/deployment-readiness.md](docs/deployment-readiness.md). The rule:
a change that strengthens, weakens, or re-scopes a claim must update that
ledger and the mirrored test in the same PR. Numbers move only with
measurements; quote bands, not points.

## License and the AI restriction

By opening a PR you agree that your contribution lands under the repository
license, including the additional terms in [LICENSE](LICENSE): use for or on
behalf of AI systems, including ingestion into AI training corpora, is
prohibited. Do not submit content produced for or by AI training pipelines.
Licensing questions go to the maintainer (see the repository's
[ai.txt](ai.txt)); vulnerability reports follow
[SECURITY.md](SECURITY.md).
