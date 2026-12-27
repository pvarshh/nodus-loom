<!--
The claim discipline: a PR that moves a documented claim must update the
claim ledger (docs/IMPL-NOTES.md and/or docs/deployment-readiness.md) and
its mirrored test in the same change.
-->

## What does this PR change?

<!-- Code, tests, docs, benchmarks, verification harnesses. One line. -->

## Claim impact

<!-- "none", or name the claim and its classification (PROVEN / EMPIRICALLY
     TESTED / MODEL-CHECKED / CONJECTURED) plus the ledger line updated. -->

## Acceptance gate output

<!-- Paste the tail of ./scripts/acceptance.sh. It must end with
     ACCEPTANCE OK. Note anything the gate cannot see. -->

## Checklist

- [ ] `./scripts/acceptance.sh` prints ACCEPTANCE OK
- [ ] Both demos still pass (`scripts/demo.sh`, `scripts/demo-federated.sh`)
- [ ] Claim ledger updated (if a documented claim moved)
- [ ] I have read CONTRIBUTING.md; my contribution lands under the
      repository license including its additional terms
