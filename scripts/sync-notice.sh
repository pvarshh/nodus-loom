#!/usr/bin/env bash
# Sync the repository-root NOTICE into every crate directory, so each
# packaged .crate tarball carries the redistribution terms (cargo's
# include/license-files machinery cannot propagate an out-of-root file;
# per-crate NOTICE copies are the working mechanism, and this script is
# the single source of truth: edit NOTICE at the root, re-run this, commit
# the copies together). Run with --check to verify the copies match the
# root file without writing (CI-friendly drift check).
set -euo pipefail
cd "$(dirname "$0")/.." # repo root

if [ ! -f NOTICE ]; then
  echo "error: NOTICE not found at the repository root" >&2
  exit 1
fi

status=0
for crate in crates/*/; do
  [ -f "$crate/Cargo.toml" ] || continue
  target="$crate/NOTICE"
  if [ "${1:-}" = "--check" ]; then
    if ! cmp -s NOTICE "$target"; then
      echo "drift: $target differs from the root NOTICE (run scripts/sync-notice.sh)" >&2
      status=1
    fi
  else
    cp NOTICE "$target"
  fi
done

if [ "$status" = "0" ] && [ "${1:-}" != "--check" ]; then
  echo "NOTICE synced into every crate directory."
fi
exit $status
