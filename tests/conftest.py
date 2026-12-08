"""Shared test machinery.

Fixtures are built from tests/fixtures with mingw-w64 into a temporary directory. Every emulator
run goes through the real `emulate-pe` command, so it runs inside the containment namespace.
Real samples are fetched by SHA-256 from the store named in WAINEMU_SAMPLE_STORE into a quarantine
directory outside the repository (WAINEMU_QUARANTINE, default ~/.local/share/wainemu/quarantine);
tests that need one are skipped when it is not available.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
QUARANTINE = Path(os.environ.get("WAINEMU_QUARANTINE", Path.home() / ".local/share/wainemu/quarantine"))

TEST_CASE = "f0d89955a2243602a0a4bf309e09f447444d940d1e58f51f0b415b8f3db47e42"
# A Go program (Go 1.27, x64, stripped): a remote-control tool and stealer with a plain ws:// C2.
GO_SAMPLE = "8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82"
STUBS = {
    "640aa4317f5df4cbb072414c88abffb6ba53bc02c9291b461cb24be05b70b910":
        "61c48684405959f30b3342645117e61590e3c8ae028202e54e983baf1bd7d016",
    "147fd3dd7a77d992e97c47939f9c6c8b2be5da37b2a5f153c9d28ac01325f5d3":
        "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511",
}


@pytest.fixture(scope="session")
def fx(tmp_path_factory) -> Path:
    if shutil.which("x86_64-w64-mingw32-gcc") is None:
        pytest.skip("mingw-w64 is not installed: fixtures cannot be built")
    out = tmp_path_factory.mktemp("fixtures")
    subprocess.run([sys.executable, str(REPO / "tests/fixtures/build.py"), str(out)], check=True)
    return out


@pytest.fixture(scope="session")
def qdir(tmp_path_factory) -> Path:
    return tmp_path_factory.mktemp("quarantine")


class Run:
    def __init__(self, rc, out: Path, stdout: str):
        self.rc, self.out, self.stdout = rc, out, stdout
        p = out / "result.json"
        self.raw = p.read_bytes() if p.exists() else b""
        self.doc = json.loads(self.raw) if self.raw else {}

    @property
    def u(self):
        return self.doc.get("untrusted", {})

    def file_text(self, name: str) -> str:
        for f in self.u.get("files", []):
            if f["untrusted_path"].lower().endswith(name.lower()) and "written_content" in f:
                return f["written_content"]["preview"]
        return ""


def emulate(sample: Path, out: Path, quarantine: Path, *args, timeout=900) -> Run:
    cmd = [sys.executable, "-m", "wainemu.cli", str(sample), "--out", str(out), "--quarantine", str(quarantine), *args]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return Run(p.returncode, out, p.stdout + p.stderr)


@pytest.fixture
def run(fx, qdir, tmp_path):
    counter = {"n": 0}

    def _run(name: str, *args, quarantine=None) -> Run:
        counter["n"] += 1
        exe = fx / f"{name}.exe" if not str(name).endswith(".exe") else Path(name)
        return emulate(exe, tmp_path / f"run{counter['n']}", quarantine or qdir, *args)
    return _run


def fetch_sample(sha: str) -> Path:
    """Return the path of a verified sample in quarantine, fetching it if needed; skip if unavailable."""
    sdir = QUARANTINE / "samples"
    p = sdir / sha
    if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == sha:
        return p
    if not os.environ.get("WAINEMU_SAMPLE_STORE"):
        pytest.skip(f"sample {sha[:12]}... not in quarantine and WAINEMU_SAMPLE_STORE is not set")
    r = subprocess.run([sys.executable, "-I", str(REPO / "tools/fetch_sample.py"), sha, str(sdir)],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not p.exists():
        pytest.skip(f"sample {sha[:12]}... could not be fetched: {r.stdout.strip()[-200:]}")
    return p


_sample_runs: dict = {}


def sample_run(sha: str, *args, timeout=900) -> Run:
    """Emulate a real sample once per test session (cached), with the default 540 s budget."""
    key = (sha, args)
    if key not in _sample_runs:
        sample = fetch_sample(sha)
        out = QUARANTINE / "test-runs" / f"{sha}-{hashlib.sha256(repr(args).encode()).hexdigest()[:8]}"
        _sample_runs[key] = emulate(sample, out, QUARANTINE, *args, timeout=timeout)
    return _sample_runs[key]
