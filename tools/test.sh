#!/bin/sh
# Run the whole test suite with one command:  tools/test.sh [pytest args]
# Creates .venv on first use (Speakeasy pinned in pyproject.toml). Needs mingw-w64 for the fixtures
# (apt-get install mingw-w64) and util-linux (unshare, prlimit, mount) for containment.
# Tests that need a real sample are skipped unless the sample is already in quarantine
# (WAINEMU_QUARANTINE, default ~/.local/share/wainemu/quarantine/samples) or WAINEMU_SAMPLE_STORE is set.
set -eu
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
    .venv/bin/pip install -q -e '.[test,samples]'
fi
exec .venv/bin/python -m pytest -rs "$@"
