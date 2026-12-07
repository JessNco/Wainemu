#!/bin/sh
# Run one emulator command under the Phase 0 containment rules:
#   - empty environment (no tokens or proxy settings reach the engine),
#   - its own network namespace with no interfaces up (unshare -n -r),
#   - 10 minute wall clock, 8 GiB address space, 1 GiB largest file written,
#   - console output capped at 2 MB.
# usage: contain.sh <console-log> <command> [args...]
set -u
log=$1; shift
env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C.UTF-8 PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 \
  timeout -k 10 600 \
  unshare -n -r \
  prlimit --as=8589934592 --fsize=1073741824 -- \
  "$@" 2>&1 | head -c 2000000 > "$log"
rc=$?
echo "exit=$rc (pipeline; see $log)" >&2
