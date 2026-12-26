#!/bin/zsh
# run-all.sh — the full side-by-side matrix from docs/benchmark-comparison.md
# on one machine. Everything local, $0 route: no installs, no network fetches
# beyond what the toolchains already have. df-gated like every other script
# in benches/compare (aborts under 2 GiB free on the data volume).
#
# Produces the same sections as compare-logs/final-runs.log
# (the session this doc's numbers came from). Expect the same shapes, not the
# same digits — session-to-session swings of ±tens of percent (up to ~2×) are
# documented on this device.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)/../.."   # repo root
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
L="${BENCH_LOGDIR:-compare-logs}"
OSSL=/opt/homebrew/opt/openssl@4/bin/openssl
mkdir -p "$L"

FREE_KB=$(df -k /System/Volumes/Data | tail -1 | awk '{print $4}')
if [ "$FREE_KB" -lt 2097152 ]; then
  echo "ABORT: only $((FREE_KB/1024)) MiB free on /System/Volumes/Data (< 2 GiB gate)" >&2
  exit 1
fi
echo "df gate: $((FREE_KB/1024)) MiB free"

go version; $OSSL version; cargo --version; rustc --version

# ---- 1. Go TLS handshakes (full + resumption, PQ and classical, n=1500) ----
for g in X25519MLKEM768 X25519 DEFAULT; do
  go run benches/compare/tls_bench.go -mode handshake -group "$g" -n 1500 -warmup 100
  go run benches/compare/tls_bench.go -mode resume    -group "$g" -n 1500 -warmup 100
done

# ---- 2. Go TLS bulk (three suites, both payload classes) ----
for s in aes128gcm chacha20 aes256gcm; do
  go run benches/compare/tls_bench.go -mode bulk -suite "$s" -size 1500  -total 64
  go run benches/compare/tls_bench.go -mode bulk -suite "$s" -size 65536 -total 256
done

# ---- 3. Go TLS wire framing + ClientHello sizes ----
for sz in 1500 16384 65536; do
  go run benches/compare/tls_bench.go -mode wire -group X25519MLKEM768 -size "$sz"
done
for g in X25519MLKEM768 X25519; do
  echo "-- first client flights ($g) --"
  T3S_BENCH_DEBUG=1 go run benches/compare/tls_bench.go -mode wire -group "$g" -size 1500 2>&1 | grep handshakeW | head -2
done

# ---- 4. openssl speed (raw AEAD, single core) ----
$OSSL speed -evp aes-128-gcm -seconds 2 | tail -8
$OSSL speed -evp chacha20-poly1305 -seconds 2 | tail -8
$OSSL speed -evp aes-256-gcm -seconds 2 | tail -8

# ---- 5. OpenSSL C harness (full/resume/0-RTT/bulk, PQ + classical, n=500) ----
if [ ! -f "$L/openssl_bench" ]; then
  cc -O2 -Wno-deprecated-declarations -I"$(brew --prefix openssl@4)/include" \
     benches/compare/openssl_bench.c \
     -L"$(brew --prefix openssl@4)/lib" -lssl -lcrypto -o "$L/openssl_bench"
fi
if [ ! -f "$L/certs/cert.pem" ]; then
  $OSSL req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$L/certs/key.pem" -out "$L/certs/cert.pem" -days 2 \
    -subj "/CN=t3s-bench" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
fi
for m in full resume early; do
  for g in X25519MLKEM768 X25519; do
    "$L/openssl_bench" -mode "$m" -group "$g" -n 500 -warmup 50 \
      -cert "$L/certs/cert.pem" -key "$L/certs/key.pem" 2>/dev/null
  done
done
"$L/openssl_bench" -mode bulk -group X25519MLKEM768 -size 65536 -total 256 \
  -cert "$L/certs/cert.pem" -key "$L/certs/key.pem" 2>/dev/null | grep -E "bulk"
"$L/openssl_bench" -mode bulk -group X25519MLKEM768 -size 1500 -total 64 \
  -cert "$L/certs/cert.pem" -key "$L/certs/key.pem" 2>/dev/null | grep -E "bulk"

# ---- 6. t3s e2e record path (3 passes + wire framing) ----
for i in 1 2 3; do
  cargo bench -p t3s-benches --bench compare_e2e -- --bulk --size 1500 --total 64  | grep "T3S bulk"
  cargo bench -p t3s-benches --bench compare_e2e -- --bulk --size 65486 --total 256 | grep "T3S bulk"
done
cargo bench -p t3s-benches --bench compare_e2e -- --wire --size 1500  | grep "T3S wire"
cargo bench -p t3s-benches --bench compare_e2e -- --wire --size 65486 | grep "T3S wire"

# ---- 7. t3s criterion primitives + spans (second pass for variance) ----
for b in pad_throughput mac_rate handshake; do
  cargo bench -p t3s-benches --bench "$b" -- --noplot
done

# ---- 8. t3s-groups std-time table ----
cargo bench -p t3s-groups --bench fanout -- --test --nocapture 2>&1 | grep -E "epoch-|membership-mac|attribution|delivery-tree"

# ---- 9. MLS comparator (OpenMLS 0.10, classical + PQ-hybrid suites) ----
cargo bench -p t3s-benches --bench mls_fanout

# NOT RUN HERE (disk-gated): the 1 GiB file-based dispersal bench needs 2.5 GiB
# of temp shares on the data volume. When the volume has > 6 GiB free:
#   T3S_DISPERSAL_1GB=1 cargo bench -p t3s-benches --bench dispersal -- --noplot 1gb
