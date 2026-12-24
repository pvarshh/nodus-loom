# t3s-cli ops runbook (demo)

The two binaries and the demo scripts behind them. Everything here is the
DEMO: the entropy behind it is a labeled simulator of the physics supply
(`--seed` deterministic / `--os-rng` CSPRNG), the ceremony is a localhost
TCP write, and key material at rest is written in the clear by the
persistence layer. None of that is a deployment statement — see
`docs/deployment-readiness.md` for what production must swap in.

## Binaries

```
t3s-kdc [--port P] [--seed N | --os-rng] [--state-dir DIR]
        [--node-index N [--kdc-peer HOST:PORT]...]
t3s-endpoint --name A --peer B --kdc HOST:PORT [--kdc HOST:PORT]...
            (--listen PORT | --connect HOST:PORT)
            [--max-lines N] [--state-dir DIR]
            [--demo-drop-frame K --demo-break-after-reads N]
```

* Default KDC (no `--node-index`): 3 logical federation nodes in ONE
  process (documented collapse — IMPL-NOTES deviation 7).
* `--node-index 0 --kdc-peer ...`: the coordinator process of a REAL
  federation — one node per process, one per `--kdc-peer`.
* `--node-index N` (N ≥ 1): a peer process; it listens on `--port`, waits
  for the coordinator's BRIDGE, and never holds anyone's share but its own.
* Endpoints pass one `--kdc` per KDC process; the FIRST is the coordinator.

## Topologies

* `scripts/demo.sh` — single-process KDC, both endpoints, the demo loss
  drill: one inbound frame dropped, the data link broken, frames after the
  loss REFUSED at the punctuality gate, reconnect + resync-from-ledger-state
  (gap burned forward, never rewound), recovery traffic punctual again.
* `scripts/demo-federated.sh` — three KDC processes (ports 7610–7612 by
  default), endpoints connect to all three; every node commissions its own
  tape from its own source and ships its masked share directly. No KDC
  state contains K (I12), visible in the transcript: one masked share per
  node per endpoint, recombined only at the endpoints.

## What the transcript proves

* Matching `KSV` lines on both endpoints = both loaded the SAME delivered
  pad stream (09 §2 item 7 accident check).
* `masked share received and unmasked (tape N, now X B consumed)` — the
  holder ledger consuming positionally (I5 visible per tape).
* `rejected: bad frame (strike k/8)` — the punctuality gate refusing
  non-punctual frames after the loss (I2/I4); each refusal burns nothing on
  the receive side and spends one budget strike.
* `resync from ledger state: … burned N tagpad B, M OTP B — aligned` — the
  resync exchange aligning FORWARD from the peer's ledger pointers (I7);
  the burned bytes are the write-off record for the tape ledger.
* `TIER CHANGE (loud)` — a tier announce moved the label down the ladder
  (15 §6); announces toward a quieter tier are refused by construction.

## Persistence (`--state-dir DIR`)

* KDC: `audit.key` (written once, refused on conflict), `session.seq`
  (monotone session counter), `est-<req_id>.record` (this process's masked
  deliveries per establishment). On restart, a re-ESTABLISH for a recorded
  pair replays the record — no fresh entropy spent, no tape re-commissioned.
  Each federation node persists ITS OWN deliveries; a restarted topology
  replays piecewise from every process that holds a record.
* Endpoint: `tape-<hex>.bytes` (the delivered tape, immutable — a
  conflicting rewrite is refused as a ceremony fault) and `endpoint.state`
  (consumed pointers + delivery ranges). On restart the tape reloads, the
  live stream burns forward to the recorded pointer, and the holder ledger
  replays the recorded ranges in order (`HolderLedger::receive/consume`),
  with conservation re-checked (`check_conservation`) — I5/I8 visible
  across restarts.
* Scope note: the deep event-log store + replay inside `t3s-tape` itself is
  the tape wave's crate work (IMPL-NOTES row 2); this is the CLI-level
  persistence the demo needs.

## Failure modes and what they mean

| Symptom | Meaning | Action |
|---|---|---|
| `delivery at range start X is neither punctual (Y) nor a replay` | The KDC (or a replaying record) shipped a delivery that skips the tape pointer | Halt; the tape is desynced at the ledger level — re-establish |
| `tape … re-delivered with different bytes` | Two ceremonies produced material for the same stream id | Treat as a ceremony fault; stop, investigate the KDC state dir |
| `rejected: bad frame (strike k/8)` then `link budget exhausted` | A peer (or a wire) produced invalid frames; the DoS budget tore the link down | Honest peers reconnect + resync; a repeat offender is hostile or broken |
| `OTP allowance exhausted` / `tagpad exhausted` | The session pad budget is consumed (traffic + any failed-write retries) | Halt-and-resync is the design; for longer demos raise traffic caps or re-establish |
| `peers did not confirm establishment` | A federation peer died or was never reachable | Check each KDC process is up; re-run (records make the retry idempotent) |
| `resync failed: …` | The audit-pad MAC failed or the payload was malformed | The audit channel itself is desynced — recovery is re-establishment (the audit pad has no resync of its own, by design) |

## Ops notes

* Ports: KDC default 7600 (single-process), 7610–7612 (federated demo);
  endpoints pick data-plane ports via `--listen` / `--connect`.
* Connection caps: 64 concurrent connections and 10k messages per
  connection per KDC process; 64 KiB frames on the data plane; 16 KiB
  control messages. All deliberately demo-scale.
* A resync frame consumes ONE audit-pad slice per side per exchange; the
  default carve's audit pad allows 64 exchanges per session (32 per side)
  before the audit half is exhausted — the resync budget in the transport
  (`LinkGuard::max_resyncs`, default 16) trips first on purpose.
* Send failures consume their pad slot (burn-on-attempt — the pad was
  sealed before the write); a flaky link spends pad. That is the design
  (pad parity is an invariant); budget for it in long demos.
* Everything runs locally, deterministic under `--seed`; `--os-rng` swaps
  the source, not the discipline.
