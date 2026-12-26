#!/bin/zsh
# run-openssl-bench.sh — build + run the OpenSSL 4.1.1 baseline harness.
# Pins /opt/homebrew/opt/openssl@4/bin/openssl (OpenSSL 4.1.1, darwin64-arm64).
# Everything local: no network fetches, $0 route. df-gated like every other
# script in benches/compare (abort if the data volume has < 2 GiB free).
set -euo pipefail

OPENSSL=/opt/homebrew/opt/openssl@4/bin/openssl
HERE="$(cd "$(dirname "$0")" && pwd)"
LOGDIR="${BENCH_LOGDIR:-compare-logs}"
CERTDIR="$LOGDIR/certs"
mkdir -p "$LOGDIR" "$CERTDIR"

FREE_KB=$(df -k /System/Volumes/Data | tail -1 | awk '{print $4}')
if [ "$FREE_KB" -lt 2097152 ]; then
  echo "ABORT: only $((FREE_KB/1024)) MiB free on /System/Volumes/Data (< 2 GiB gate)" >&2
  exit 1
fi
echo "df gate: $((FREE_KB/1024)) MiB free"

# self-signed EC P-256 cert (same key class as the Go harness's ECDSA P-256)
if [ ! -f "$CERTDIR/cert.pem" ]; then
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$CERTDIR/key.pem" -out "$CERTDIR/cert.pem" -days 2 \
    -subj "/CN=t3s-bench" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
fi

BIN="$LOGDIR/openssl_bench"
cc -O2 -Wno-deprecated-declarations \
   -I"$(brew --prefix openssl@4)/include" \
   "$HERE/openssl_bench.c" \
   -L"$(brew --prefix openssl@4)/lib" -lssl -lcrypto -o "$BIN"

GROUP="${1:-X25519MLKEM768}"
echo "== openssl_bench group=$GROUP (openssl $($OPENSSL version)) =="
"$BIN" -mode full   -group "$GROUP" -n 500  -warmup 50  -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem"
"$BIN" -mode resume -group "$GROUP" -n 500  -warmup 50  -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem"
"$BIN" -mode early  -group "$GROUP" -n 500  -warmup 50  -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem"
"$BIN" -mode bulk   -group "$GROUP" -n 5    -warmup 2   -size 65536 -total 256 -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem"
"$BIN" -mode bulk   -group "$GROUP" -n 5    -warmup 2   -size 1500  -total 64  -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem"
