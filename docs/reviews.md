# reviews: the three independent review waves

Before the first public release, three independent adversarial reviews ran
against the merged implementation, each with its own posture: a
crypto-implementor audit (tests assumed to lie), a systems audit (panics,
overflow, resource exhaustion), and an independent spec-conformance sweep.
Every finding was fixed with a regression test, or triaged and recorded
here. The tables below fold the three waves' findings; the per-review
working documents stay in the (internal) research corpus, and the fixes
live in the code with their tests.

## Review A: the crypto audit (7 findings, all fixed)

| Finding | Severity | What it was | Fix |
|---|---|---|---|
| 1 | HIGH | t3s-groups' membership MAC folded at the fixed public generator: a two-block bit-flip substitution forged with probability 1 (the core fix had never reached the sibling crate) | every block keyed (`fold_at_key`), the Lean polyFamily form; substitution bound ≤ n/q |
| 2 | HIGH | the attribution tag had no key at all (public fold + one-time pad): the pad was recoverable from a single intercepted tag, and the module's 2^-128 claim was false | per-pair keyed fold carved from 32-byte block heads; constant-time verify; 48-byte attribution blocks |
| 3 | HIGH | `mutual_finish` dropped the session MACs that own each direction's remaining tagpad, so the authenticated path failed end to end (the root cause of the demo's demo-only KSV fallback) | `SessionMac::into_tagpad()` + restore after last use; regression test establishes then round-trips |
| 4 | MEDIUM | a replayed establishment delivery burned its pads before the punctuality check, desyncing the tape past repair | punctual pre-check before any consumption; replay moves no state |
| 5 | MEDIUM | burned/secret pad material dropped un-erased on reachable error paths | every reachable path erases through the barriered primitive |
| 6 | LOW | oversized payloads burned slot + OTP + tagpad before the peer's inevitable rejection | pre-consumption payload-cap check |
| 7 | LOW | doc/code contradictions (a stale pre-fix fold description, a false "zeroized on drop" claim) | corrected in place |

One disclosed test rewrite (finding 4): the old test pinned the
burn-on-replay behavior that contradicted the spec; its replacement keeps
the intent (acceptance never depends on attacker-chosen outcomes) and a
companion test pins the burn-on-failed-tag rule.

## Review B: the systems audit (10 findings, 9 fixed, 1 design-owned)

| Finding | Severity | What it was | Disposition |
|---|---|---|---|
| R-1 | MEDIUM | the endpoint binary sliced KDC-sourced frames without validating indexes against the buffer | fixed, bounds tests |
| R-2 | MEDIUM | the KDC bridge parse checked only a shallow length, then trusted deeper fields | fixed, full-frame validation |
| R-3 | MEDIUM | one failed establishment permanently wedged the pair | fixed, state resets on failure |
| R-4 | MEDIUM | dispersal recovery indexed share tags without a bounds check | fixed |
| R-5/R-9/R-10 | LOW | a zero `msgs_per_epoch` divided by zero on resync and sibling paths | fixed |
| R-6 | MEDIUM | the group channel never erased or freed installed epoch material | fixed, erase-on-advance |
| R-7 | MEDIUM | the threshold (t, n) shape check was debug-only: release builds accepted malformed shapes | fixed, real validation |
| R-8 | LOW | a sibling of the earlier replay-overflow class in the groups pad index | fixed |
| R-11 | LOW | resync trusts the peer's claimed counters (forward-only alignment bounds the blast radius) | documented, design-owned; the caveat lives in the readiness ledger |

Also verified honestly: every connection-level DoS-budget claim holds.

## Review C: the spec-conformance sweep (9 divergences, triaged)

The sweep compared the implementation against the protocol spec
claim-for-claim (wire, carve, establishment flows, invariants, trace
harness). Nine divergences:

- **D-8 (MEDIUM, fixed):** the FINISH proof's identity binding was
  incomplete against the hardened form the symbolic models validate; the
  full-tuple binding is implemented and machine-checked.
- **D-9 (trivial, fixed):** a stale doc comment.
- **D-1 (HIGH, doc-only, fixed):** the spec text still described the
  pre-fix, forgeable fold construction; the docs now describe the keyed
  fold (an implementer following the old sentence would have shipped a
  probability-1 forgery).
- **D-2 (MEDIUM, fixed):** wire version constant reconciled (spec draft
  vs code).
- **D-3 (MEDIUM, fixed):** the session-key size statement now matches the
  carve (4 KiB was the prep=0 reading; the implementation's 5 KiB default
  is documented with its reason).
- **D-4 (MEDIUM, decision recorded):** joint both-directions epoch advance
  is the model's abstraction; the byte-level transport advances
  per-direction (recorded in IMPL-NOTES, deviation 15).
- **D-5, D-6, D-7 (LOW):** stale honesty-list entries, an unexercised
  bridge path, and superseded time-staleness notes; corrected or folded
  into the ledger.

## What this page is not

It is not the full working documents: those carried file:line evidence,
patched-code excerpts, and the honest negatives, and they stay with the
research corpus. Every fix above is in this repository with its regression
test; the claim ledger in
[docs/deployment-readiness.md](deployment-readiness.md) tracks what each
review covered and what remains institutional (see that document's §9).
