#!/bin/bash
# The FEDERATED demo: one KDC node per PROCESS (a real 3-member federation
# across localhost ports), two endpoints, split-delivery establishment -
# the seam IMPL-NOTES deviation 7 named: the single-process collapse is a
# demo topology statement; this is the statement's counterpart.
#
#   - coordinator (node 0) on PORT0, peers on PORT1/PORT2
#   - endpoints connect to ALL THREE processes; each node commissions its
#     own tape from its own entropy source and ships its masked share
#     directly to each endpoint; no node ever holds K (I12)
#   - the coordinator bridges ESTABLISH to the peers (BRIDGE) and confirms
#     only after every peer's SHAREDONE
#
# Deterministic under the demo seed. Same honest label as demo.sh: the
# ceremony is the localhost link.
set -e
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --workspace
BIN="$CARGO_TARGET_DIR/debug"
P0=${P0:-7610}
P1=${P1:-7611}
P2=${P2:-7612}
pkill -f "t3s-kdc --port $P0" 2>/dev/null || true
pkill -f "t3s-kdc --port $P1" 2>/dev/null || true
pkill -f "t3s-kdc --port $P2" 2>/dev/null || true
sleep 0.3
"$BIN"/t3s-kdc --port "$P0" --node-index 0 --kdc-peer "127.0.0.1:$P1" --kdc-peer "127.0.0.1:$P2" --seed 7 2>&1 | sed 's/^/[kdc0] /' &
K0=$!
"$BIN"/t3s-kdc --port "$P1" --node-index 1 --seed 7 2>&1 | sed 's/^/[kdc1] /' &
K1=$!
"$BIN"/t3s-kdc --port "$P2" --node-index 2 --seed 7 2>&1 | sed 's/^/[kdc2] /' &
K2=$!
sleep 1
K0=$(pgrep -f "t3s-kdc --port $P0" | head -1)
K1=$(pgrep -f "t3s-kdc --port $P1" | head -1)
K2=$(pgrep -f "t3s-kdc --port $P2" | head -1)
ALL="--kdc 127.0.0.1:$P0 --kdc 127.0.0.1:$P1 --kdc 127.0.0.1:$P2"
(printf 'A1: three independent entropy sources, one recombined pad\nA2: no KDC state contains K (I12)\nBYE\n' \
  | "$BIN"/t3s-endpoint --name A --peer B $ALL --listen 7711 2>&1 | sed 's/^/[A] /') &
sleep 2
(printf 'B1: split delivery recombines at the endpoints\nB2: three masked shares, none readable alone\nBYE\n' \
  | "$BIN"/t3s-endpoint --name B --peer A $ALL --connect 127.0.0.1:7711 2>&1 | sed 's/^/[B] /') &
sleep 10
kill $K0 $K1 $K2 2>/dev/null || true
pkill -f "t3s-endpoint" 2>/dev/null || true
wait 2>/dev/null || true
echo "federated demo done. expect: one tape + one masked share per node per"
echo "endpoint, three shares recombined at each endpoint, matching KSVs"
echo "(DEMO-ONLY accident check: forgeable by reflection, symbolic-audit F-1; the"
echo "authenticated establishment is the FINISH exchange), and"
echo "MAC-verified OTP traffic both directions."
