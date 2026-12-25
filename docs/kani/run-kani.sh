#!/usr/bin/env bash
# Run every Kani proof harness in this repository (RESE-30).
#
# Usage:
#   export CARGO_TARGET_DIR=$HOME/.capy/work/t3s/target   # shared target dir (RESE-7 rule)
#   ./docs/kani/run-kani.sh                # all harnesses
#   ./docs/kani/run-kani.sh -p t3s-core    # one crate's harnesses
#
# Kani 0.69.0. Each harness's unwind bound is stated next to the harness in
# the source files in this directory; `cargo kani` prints per-check results
# (SUCCESS/FAILURE) per proof. Full methodology and results: docs/kani-report.md.
set -euo pipefail
cd "$(dirname "$0")/../.." # repo root

for pkg in t3s-core t3s-tape t3s-establish; do
  echo "=== cargo kani --package $pkg ==="
  cargo kani --package "$pkg" "$@"
done
