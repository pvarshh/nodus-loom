#!/bin/bash
# The standing acceptance run (created by the integration wave after the systems review's
# disposition 3): everything a release gate must pass before main moves.
#
#   1. zero-warning build of every workspace target
#   2. the full debug-profile test suite (union of all branch tests)
#   3. RELEASE-profile test run of the arithmetic-bearing crates - the
#      profile-split bug class the systems review found (a release-only derivation
#      difference passed every debug CI run) is only caught here
#   4. both end-to-end demos
#
# Usage: ./scripts/acceptance.sh        (set PORT=… to move the demo ports)
set -e
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"

echo "== build (zero warnings) =="
cargo build --workspace --all-targets 2>&1 | tee /tmp/acceptance-build.log | grep -E "^warning|^error" && {
  echo "FAIL: warnings/errors above"; exit 1; } || true

echo "== test --workspace (debug) =="
cargo test --workspace --no-fail-fast 2>&1 | tee /tmp/acceptance-test.log | grep -E "test result" | \
  awk -F'[.;]' '{gsub(/ /,"",$2); s+=$2; if ($3!=0) f+=$3} END {print "passed:", s, "failed:", f+0}'
if grep -q "test result: FAILED" /tmp/acceptance-test.log; then
  echo "FAIL: debug suite has failures (see /tmp/acceptance-test.log)"; exit 1
fi

echo "== test --release (arithmetic-bearing crates) =="
cargo test --release --no-fail-fast -p t3s-core -p t3s-tape -p t3s-dispersal 2>&1 | tee /tmp/acceptance-release.log | grep -E "test result" | \
  awk -F'[.;]' '{gsub(/ /,"",$2); s+=$2; if ($3!=0) f+=$3} END {print "release passed:", s, "failed:", f+0}'
if grep -q "test result: FAILED" /tmp/acceptance-release.log; then
  echo "FAIL: release suite has failures (see /tmp/acceptance-release.log)"; exit 1
fi

echo "== demos =="
./scripts/demo.sh > /tmp/acceptance-demo.log 2>&1
grep -q "demo done" /tmp/acceptance-demo.log
./scripts/demo-federated.sh > /tmp/acceptance-demo-fed.log 2>&1
grep -q "federated demo done" /tmp/acceptance-demo-fed.log

echo "ACCEPTANCE OK"
