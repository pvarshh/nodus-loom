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

## Round 2: the independent re-audit (six lanes, consolidated)

A second adversarial round ran six independent lanes against the public
tree after the performance waves: a crypto-construction lane, a
transport/framing lane, an establishment/federation lane, a supply-chain
lane, a public-surface lane, and a measurement-verification lane that
re-derived the benchmark numbers from a fresh clone. Consolidated verdict:
**every t3s cell reproduced; every load-bearing construction held; the
failures the round found were a false baseline-comparator row set, two
proven endpoint recovery attacks, four state-ordering bugs in the
transport session machinery, and supply/wording drift.** All are fixed,
ruled, or routed with an owner.

What the round fixed, by family:

- **Baseline comparator (HIGH, the round's headline defect):** the OpenSSL
  comparator cells failed four-run reproduction; the chain of causes was
  traced to a stale comparator binary (a non-pipelined record-path
  configuration), the comparator was rebuilt inside the measurement
  window, and every verdict sentence that relied on the false cells was
  corrected. The "not faster than TLS" honesty line stands.
- **Endpoint recovery attacks (2 HIGH, PROVEN, fixed):** the endpoint
  share pool accepted a replayed delivery copy that XOR-cancels an honest
  KDC's share (the ProVerif secrecy premise was assumed, not enforced at
  the shipped endpoint), and restart recovery read the replayed delivery's
  tag pad from the wrong envelope region, so the documented recovery never
  worked. Both fixed with attack-math regression tests; the share pool
  now enforces one contribution per active tape with duplicate/stale
  refusal, and the restart re-derives the identical session pad
  (drill-proven).
- **Transport state-ordering (5 MED, fixed):** the send path consumed the
  message slot before the OTP seal (an unmaskable payload burned a slot
  and forced a self-inflicted resync at end-of-pad); resync trusted ledger
  claims with no internal consistency check (the tagpad side failed
  loudly, the OTP side delivered garbage with valid tags); resync
  application is now atomic behind feasibility pre-checks; wrong-stream
  strikes hit the data arm at DoS-budget parity; reconnect survives
  injected garbage resync frames. The family's lesson is recorded: a
  trust boundary has two failure flavors and they are not symmetric (the
  tagpad direction fails loudly, the OTP direction failed silently), so
  every blast-radius claim is stated per direction.
- **Constructions held (crypto lane):** the WC-MAC fold algebra stayed
  exact against the Lean bound for every size, the pad lifecycle binary
  re-audit is clean and extended to the new performance-wave code paths,
  ledger conservation held everywhere attacked, and KDF discipline is
  clean including the additive APIs. One LOW chunk-weight saturation bug
  fixed with a failing-test proof.
- **Supply chain (clean bill + policy):** 275 external crates swept with
  zero yanked and zero version-affecting advisories, the runtime data
  path still carries exactly one external dependency, and all fuzz
  targets replay the committed corpus clean. Rulings landed: tagged-source
  distribution (crates.io not a goal for v0.1), single-source NOTICE
  propagation with a drift check, CI actions pinned by full commit SHA,
  and the release-profile CI job widened to the full workspace.
- **Public surfaces:** the measured numbers reconcile across README,
  the claim ledger, and the bench reports after the comparator
  correction; the stale span rows were re-measured on the merged tree
  and every quoting surface refreshed.

The round's two structural catches were both transfer failures: a
model-level guarantee the shipped code did not enforce, and baseline
numbers quoted across a comparator change. The standing claim-classification
discipline caught both the moment they were re-derived independently.

### The establishment and federation lane: findings E-1 through E-8

Run after the release, scoped to establishment, federation, group epochs and
dispersal, with the model-vs-code seam as the target: the symbolic models
prove what the MODELED endpoint refuses, this round drove the shipped code
through the paths the models do not see (recovery, restart, re-commission,
hostile frames). Findings E-1 through E-8; the full working notes live in
[IMPL-NOTES.md](IMPL-NOTES.md) §3, the round's frame is stated there as the
model-transfer note.

| Finding | Severity | What it was | Disposition |
|---|---|---|---|
| E-1 | HIGH | the endpoint pooled every accepted delivery without a duplicate or source rule; one replayed delivery XOR-cancelled its share out of the session pad, and two corrupted KDCs plus one injected replay per endpoint derived a pad the corrupted pair knows, with matching KSVs and no loud failure | fixed: `SharePool`, one contribution per active tape, duplicates and stale tapes ignored, exact-count completion, regression tests |
| E-2 | HIGH | the restart recovery read the replayed delivery's tag pad from the envelope's key head instead of the delivery region, so every replayed delivery failed its tag and the documented recovery crashed the endpoint | fixed: envelope-offset read; a kill-and-restart drill now re-derives the identical session pad |
| E-3 | MEDIUM | a re-commission re-issued the same stream id, wedging persisted pairs on their second establishment and blinding the recovery path to cross-commission replay | fixed: per-commission stream ids (decision 18) |
| E-4 | MEDIUM | hostile establishment frames panicked the endpoint (unknown tape, unverified replay, failed tag, no state dir) | fixed: refuse, log, continue, pointer stays aligned |
| E-5 | MEDIUM | the group channel's removed-member send-stop was documented as absolute; it is bounded by the boundary epoch against a byzantine holder | doc corrected; the mitigation tier stays committee attestation |
| E-6 | LOW | release-build shape guards: length equality was debug-only, an all-zero pad was silently acceptable | fixed at the assembly layer (pool length rule + all-zero refusal) |
| E-7 | LOW | ConsumeWatermark break attempts: guard-order holds; two caller-owned fail-closed edges recorded | honest negative, recorded |
| E-8 | INFO | verified negatives across split delivery and dispersal (uniformity, constant-flow loops, IDA honesty, measured grace window) | recorded |

## What this page is not

It is not the full working documents: those carried file:line evidence,
patched-code excerpts, and the honest negatives, and they stay with the
research corpus. Every fix above is in this repository with its regression
test; the claim ledger in
[docs/deployment-readiness.md](deployment-readiness.md) tracks what each
review covered and what remains institutional (see that document's §9).
