# benchmarks, the merged implementation's measured numbers vs 29 §5's gate table

**Run:** 2026-12-24, wave-1 merge complete (integration thread RESE-20). All
numbers below are from a single live session on the loop's device (Apple
M-series-class MacBook Pro, arm64, rustc 1.99.0, `cargo bench` release
profile, criterion 0.5 defaults, 100 samples, 3 s warmup). **Labels: every
figure is a single-node micro-benchmark, HEURISTIC for protocol planning
(29 §1's discipline); they measure THIS implementation's primitives and
spans, they do not certify a deployment.**

**Environment caveats (read before quoting any number):**

* Laptop, shared `CARGO_TARGET_DIR` (`<shared-target-dir>`) across the
  whole wave; criterion's cached baselines in that directory carry over from
  the specialists' sessions, so the "change vs prior" lines in raw logs
  compare across sessions and machine states. The numbers in the tables here
  are this session's absolute medians only.
* The device was under normal desktop load; disk hovered at 9-10 GiB free.
  Swing between sessions can be tens of percent (the 1 GB dispersal run
  measured 106/353 MiB/s this session vs 63/274 MiB/s in RESE-19's session:
  same code, same device class).
* Nothing here was tuned for peak performance; the benches measure the code
  as merged, table-free (DD-22), `no_std`-compatible core included.

## 1. The gate table (29 §5's stages, filled with measured numbers)

| 28 §5 stage / gate | Metric | 29's reference | Measured (this session) | Verdict |
|---|---|---|---|---|
| Data-plane throughput (XOR) | pad-XOR payload rate | 29 §2 kernel proxy 9.6-10.2 GB/s | **21-30 GiB/s** across 64 KiB-16 MiB (3× traffic ≈ 63-89 GiB/s) | CONFIRMED with margin, the real path beats the kernel proxy on this hardware; parity claim (not speed win) is conservative |
| MAC tag rate | WC-MAC per-record cost | 29 §2 NH kernel 9.2-11.4 GB/s | affine-folded 1500 B: **9.97 µs** (143 MiB/s); poly 1500 B: 9.85 µs; session MAC 1500 B: 10.39 µs; GF(2^128) mul 105.8 ns; affine-sign-64B 108 ns | Measured, the real path is compute-heavier than the NH *kernel proxy* (~×70 at 1500 B) because the key-carried GF(2^128) fold is ~30+ cycles/mul vs NH's vectorized 64-bit mults; absolute cost stays edge-trivial (10 µs per 1500 B record) |
| Handshake latency (compute side) | epoch-open / establish_pair | 29 §4: "nanoseconds-to-microseconds of compute; all felt latency is prep-delivery" | ring-span **9.10 µs**; physics-span 46.9 µs; federated 3-KDC split 510 µs; 0-RTT prep-open after a batch-8 delivery **3.12 µs** (this row records the flight-1 session; the merged perf waves re-measured the spans, see RESULTS section 1: federated **77-80 µs**, physics **11.4-13.9 µs**) | CONFIRMED, flight-1 open is single-digit µs; the federated split's 510 µs is share generation/masking (delivery-side work), not epoch-open |
| Dispersal encode/recover (1 GiB, file-based, Yamamoto 8,4,10 @2.5×) | encode / byte-verified recover | 29 §5 stage 4 | encode 1 GiB → 2.5 GiB shares: **106 MiB/s** (9.69 s); recover any 8 of 10: **353 MiB/s** (2.90 s) | Measured (`T3S_DISPERSAL_1GB=1`, disk-gated; temp shares removed on exit) |
| Dispersal in-memory | codec rates | 29 §5 stage 4 | Yamamoto encode 214 MiB/s, decode-8-of-10 463 MiB/s (45-subset sweep 459 MiB/s); block API encode 218 MiB/s, solver-decode 465 MiB/s; IDA encode 667 MiB/s, decode 2.02 GiB/s | Measured |
| Group fan-out | epoch cost at n members | 29 §5 stage 5 (OQ-26 topology) | criterion: delivery-open 10→**1.87 µs**, 100→53.5 µs, 1000→217.5 µs; removal+fresh epoch 1000→237 µs. Std-time table (`cargo bench -p t3s-groups -- --test`): open 100→105 µs (1 ns/member), 1000→2.59 ms (3 ns/member); tree plans 1.4 µs (100) → 22.7-24.1 µs (1000) at fanout 4/16/64; membership-MAC tag 0.5 µs (100) / 8.8 µs (1000); attribution grid 15.5 µs (100) / 1.06 ms (1000) | Measured, possession bookkeeping stays ns/member; the n² attribution grid is the priced opt-in row |
| DC-nets + committee MPC | cover-traffic cost; gates/s | 29 §5 stage 6 | NOT IMPLEMENTED, no DC-net slot layer, no committee MPC runtime exists in the repo | Gate stays shut (per 28 §5's order) |
| OQ-22 CDN-PIR | batch occupancy vs query rate | 29 §6 design | NOT IMPLEMENTED | Gate stays shut |

## 2. Per-suite detail (medians, this session)

### pad_throughput (criterion thrpt counts PAYLOAD bytes/sec)

| Case | Median | Throughput |
|---|---|---|
| pad-xor/seal-65536B | 2.90 µs | 21.1 GiB/s |
| pad-xor/seal-1048576B | 36.4 µs | 26.8 GiB/s |
| pad-xor/seal-16777216B | 528 µs | 29.6 GiB/s |

The measured core beats 29 §2's 9.6-10.2 GB/s kernel proxy by 2-3×
(payload-counted). The honest statement is unchanged from 29 §2: parity or
better at primitive level on general silicon, the design's performance
argument is the code surface and structure, not speed. The XOR numbers also
match RESE-14's claim *in direction* (their session recorded 9.9-14.2 GiB/s;
this session measured higher on a less-pressured disk, see the env caveat).

### mac_rate

| Case | Median | Note |
|---|---|---|
| affine-sign-64B | 108.1 ns | key setup + sign, per-session amortized |
| gf2128-mul | 105.8 ns | the field multiply (branch-free, DD-22) |
| message-blocks-encode-1500B | 272.5 ns | the injective length-prefixed encode (deviation-10) |
| affine-folded-64B | 528.6 ns | 115.5 MiB/s |
| poly-sign-64B | 583.0 ns | 104.7 MiB/s |
| affine-folded-1500B | 9.97 µs | 143.4 MiB/s, a full data-frame MAC input |
| poly-sign-1500B | 9.85 µs | 145.2 MiB/s |
| session-mac-1500B | 10.39 µs | the real record path incl. pad consume + erase |
| affine-folded-8192B | 57.7 µs | 135.3 MiB/s |
| poly-sign-8192B | 58.5 µs | 133.5 MiB/s |

Scaling is linear in blocks (1500 B ≈ 94 blocks × ~105 ns + constant). The
fixed public-generator fold of the skeleton is gone: these numbers are the
Lean-proved key-carried forms (`polyFamily` substitution bound ≤ n/q), which
cost one multiply per block, the security fix and the cost are the same
line of code.

Re-measured 2026-12-27 on the Mac mini (branch impl/perf, hardware PMULL
multiply + 4-way chunked fold, bit-identical tags): GF(2^128) mul 5.6 ns,
affine-folded-1500B 1.13 µs (1.25 GiB/s), affine-folded-8192B 5.50 µs
(1.37 GiB/s), session-mac-1500B 1.26 µs (1.04 GiB/s), the authenticator
rate goes 133-149 MiB/s → 1.0-1.4 GiB/s on a different device; the full
before/after matrix and the e2e echo rows are in
`benches/compare/RESULTS.md` sections 7 and 8.

### handshake

| Case | Median | Meaning |
|---|---|---|
| ring-span establish_pair | 9.10 µs | two-sided ring carve + session MACs |
| federated-span-3kdc-split establish_pair | 510 µs | 3 KDCs: split generation + masking + delivery + recombination (delivery-side compute) |
| physics-span establish_pair | 46.9 µs | deterministic source fill + carve (a real QKD/SKG driver replaces the fill) |
| prep-open-after-batch8 | 3.12 µs | 0-RTT open of a pre-delivered epoch, the flight-1 cost 29 §4 modeled |

Bench note: the federated/prep cases commission 64 KiB endpoint tapes:
under the merged tape v1 layout a full-size share costs 16 B tag + |K| mask
per split delivery and batch-8 prep stores 8 × |K|, so the spine's original
8 KiB commission exhausted the tape (routed RESE-15 note; resize recorded in
IMPL-NOTES §4).

### groups

| Case (criterion) | Median | | Case (std-time table) | Median |
|---|---|---|---|---|
| epoch-delivery-open-10 | 1.87 µs | | epoch-delivery-open-100 | 105.1 µs (1 ns/member) |
| epoch-with-removal-10 | 1.78 µs | | epoch-delivery-open-1000 | 2587.7 µs (3 ns/member) |
| epoch-delivery-open-100 | 53.5 µs | | epoch-with-removal-1000 | 5802.6 µs |
| epoch-with-removal-100 | 53.6 µs | | delivery-tree-plan-1000 (fanout 4/16/64) | 22.7-24.1 µs |
| epoch-delivery-open-1000 | 217.5 µs | | membership-mac-tag-1000 | 8.8 µs |
| epoch-with-removal-1000 | 237.0 µs | | attribution-layout-1000 (n² grid) | 1061.0 µs |

The two harnesses disagree by ~2× at n=100 (criterion's batching/warmup vs
the std-time table's cold pass), both are reported; use the criterion
column for CI trends, the std-time column for the per-member table.
Fan-out cost is sub-µs per member either way; the priced opt-in row is the
n² attribution grid (16 §4's material price made visible).

### dispersal

| Case | Median | Throughput |
|---|---|---|
| yamamoto-encode-64k | 292 µs | 213.9 MiB/s |
| yamamoto-decode-8of10-64k | 134.9 µs | 463.5 MiB/s |
| yamamoto-decode-all-45-subsets | 136.2 µs | 458.8 MiB/s |
| yamamoto-encode-block-1m | 4.60 ms | 217.5 MiB/s |
| yamamoto-decode-block-1m-solver | 2.15 ms | 465.0 MiB/s |
| ida-encode-64k | 93.7 µs | 667.1 MiB/s |
| ida-decode-4of8-64k | 30.2 µs | 2.02 GiB/s |
| **1 GiB file-based** (Yamamoto 8,4,10 @2.5×) | encode 9.69 s | **106 MiB/s** → 2.5 GiB of shares |
| | recover 2.90 s | **353 MiB/s**, byte-verified from any 8 of 10 share files |

The 1 GiB run is env-gated (`T3S_DISPERSAL_1GB=1`) and disk-aware
(`T3S_DISPERSAL_1GB_MB` sizes the object); temp shares live under
`$CARGO_TARGET_DIR` and are removed on every exit path (verified: cleanup
line in the log, 10 files removed).

## 3. What this session did NOT measure

* A protocol benchmark (multi-node, networked, with real delivery
  logistics): every number above is in-process on one device. The
  federated-span figure measures the span's compute, not a 3-process
  federation over TCP, the demo (`scripts/demo-federated.sh`) exercises
  that topology for correctness, not for the ledger.
* Real QKD/SKG sources: the physics-span figure uses a deterministic
  demo source behind the `KeySource` trait (see deployment-readiness §2).
* DC-nets, committee MPC, CDN-PIR: stages 6 of 28 §5's order, not built.

## 4. Method

```
cargo bench --package t3s-benches --bench pad_throughput   # + mac_rate, handshake, groups
cargo bench --package t3s-benches --bench dispersal
T3S_DISPERSAL_1GB=1 cargo bench --package t3s-benches --bench dispersal -- --noplot 1gb
cargo bench -p t3s-groups --bench fanout -- --test --nocapture
```

Raw logs of this session: criterion's own history under
`$CARGO_TARGET_DIR/criterion/`; the numbers here are copied verbatim from
the session's run output by the integration thread. Rerun on any machine
with the same commands, expect the same shapes, not the same digits.
