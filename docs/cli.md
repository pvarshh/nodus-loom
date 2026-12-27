# Running the pieces by hand

Both binaries in `crates/t3s-cli` drive the localhost demos. Unknown flags
are refused loudly (exit 2); `--help` prints usage and exits 0.

## t3s-kdc

A Key Distribution Center node. Without `--node-index` it runs three logical
federation nodes in one process (the demo topology).

| Flag | Meaning |
|---|---|
| `--port N` | control-plane port (default 7600; the data plane binds the next port) |
| `--node-index N` | run as federation node N (0 = coordinator) instead of the single-process demo |
| `--kdc-peer HOST:PORT` | peer KDC control address; repeat for each peer (coordinator mode) |
| `--seed N` | deterministic demo entropy base (node i runs `seed + i·0x1000`) |
| `--os-rng` | use the OS CSPRNG instead of the deterministic demo source |
| `--state-dir DIR` | persist issued tapes and restart with idempotent replay |

## t3s-endpoint

An endpoint that establishes a session through the KDC federation and then
exchanges OTP-protected, MAC-verified records.

| Flag | Meaning |
|---|---|
| `--name A` | this endpoint's demo name (required) |
| `--peer B` | the peer endpoint's demo name (required) |
| `--kdc HOST:PORT` | a KDC control address; repeat for each KDC in the federation (required) |
| `--listen PORT` | accept the data-plane connection on this port |
| `--connect HOST:PORT` | dial the peer's data-plane address |
| `--max-lines N` | exchange N records before the MAC-verified BYE (default 16) |
| `--state-dir DIR` | persist tapes across restarts |
| `--demo-drop-frame K` | demo-only: silently drop inbound frame K (the loss drill) |
| `--demo-break-after-reads N` | demo-only: break the data link after N reads (the reconnect drill) |

The demo loss-drill flags are labeled demo-only by design: lost content
stays lost (nothing is re-delivered on the same pad; app-level retransmit
uses fresh slots). See `docs/IMPL-NOTES.md` §3, transport decisions.
