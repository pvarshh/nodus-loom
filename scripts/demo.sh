#!/bin/bash
# The localhost end-to-end demo: one KDC process (3 logical federation
# nodes), two endpoints, split-delivery establishment, OTP-protected MAC'd
# chat - grown by the transport wave into the full discipline demo:
#
#   1. establishment (split delivery, matching KSVs printed)
#   2. a full epoch of traffic both directions (MAC-verified, OTP-protected)
#   3. the demo loss drill: endpoint A drops one inbound frame (simulated
#      wire loss), then breaks the data link - every post-loss frame is
#      REFUSED at the punctuality gate (nothing accepted from undelivered
#      epochs; lost pad is never rewound), and the reconnection runs the
#      resync-from-ledger-state exchange: A aligns FORWARD, burning the gap
#   4. recovery traffic flows punctually on the new link; both sides sign
#      off with a MAC-verified BYE
#
# Reproducible under the deterministic demo seed (a test/demo entropy
# source - see docs/deployment-readiness.md §2 for what production swaps
# in). Lost lines stay lost BY DESIGN: resync burns the gap and moves
# forward; it never re-delivers (IMPL-NOTES deviation 5). The transcript
# therefore shows B2 dropped, B3/B4 refused at the gate, and B5-B8 riding
# the resynced link.
set -e
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --workspace
BIN="$CARGO_TARGET_DIR/debug"
PORT=${PORT:-7699}
pkill -f "t3s-kdc --port $PORT" 2>/dev/null || true
sleep 0.3
"$BIN"/t3s-kdc --port "$PORT" --seed 7 2>&1 | sed 's/^/[kdc] /' &
sleep 0.7
KDC_PID=$(pgrep -f "t3s-kdc --port $PORT" | head -1)
(printf 'A1: one pad, no derivation\nA2: OTP both ways\nA3: epochs at the boundary\nA4: flight done\nBYE\n' \
  | "$BIN"/t3s-endpoint --name A --peer B --kdc "127.0.0.1:$PORT" --listen 7701 \
      --demo-drop-frame 2 --demo-break-after-reads 4 2>&1 | sed 's/^/[A] /') &
sleep 1.5
(
  for i in 1 2 3 4; do
    case $i in
      2) echo "B2: drilled loss slot";;
      3) echo "B3: gate refuses me";;
      4) echo "B4: refused, no skip";;
      *) echo "B$i: other direction";;
    esac
    sleep 0.4
  done
  sleep 2.5   # the break + reconnect + resync-from-ledger-state happen here
  for i in 5 6 7 8; do
    echo "B$i: recovery via resync"
    sleep 0.4
  done
  echo BYE
) | "$BIN"/t3s-endpoint --name B --peer A --kdc "127.0.0.1:$PORT" --connect 127.0.0.1:7701 2>&1 | sed 's/^/[B] /' &
sleep 14
kill $KDC_PID 2>/dev/null || true
pkill -f "t3s-endpoint" 2>/dev/null || true
wait 2>/dev/null || true
echo "demo done. expect: matching KSVs (DEMO-ONLY accident check: forgeable by"
echo "reflection (symbolic-audit F-1), never a production confirmation; the authenticated"
echo "establishment is the FINISH exchange), B2 dropped by the drill, B3/B4 refused"
echo "at the punctuality gate, resync reports burning the gap on both sides,"
echo "and B5-B8 delivered on the new link."
