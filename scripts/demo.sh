#!/bin/bash
# The localhost end-to-end demo: one KDC process (3 logical federation
# nodes), two endpoints, split-delivery establishment, OTP-protected MAC'd
# chat. Reproducible under the deterministic demo seed (a test/demo entropy
# source — see docs/deployment-readiness.md §2 for what production swaps in).
set -e
cd "$(dirname "$0")/.."
cargo build --workspace
PORT=${PORT:-7699}
pkill -f "t3s-kdc --port $PORT" 2>/dev/null || true
sleep 0.3
./target/debug/t3s-kdc --port "$PORT" --seed 7 2>&1 | sed 's/^/[kdc] /' &
KDC_PID=$!
sleep 0.7
(printf 'hello from A — this rode a one-time pad\nsecond A line, OTP-protected\n' \
  | ./target/debug/t3s-endpoint --name A --peer B --kdc "127.0.0.1:$PORT" --listen 7701 2>&1 | sed 's/^/[A] /') &
sleep 0.7
(printf 'hi A, B here — MAC verified end to end\nsecond B line over the same pad discipline\n' \
  | ./target/debug/t3s-endpoint --name B --peer A --kdc "127.0.0.1:$PORT" --connect 127.0.0.1:7701 2>&1 | sed 's/^/[B] /') &
sleep 6
kill $KDC_PID 2>/dev/null || true
pkill -f "t3s-endpoint" 2>/dev/null || true
wait 2>/dev/null || true
echo "demo done — expect matching KSVs and four delivered lines above"
