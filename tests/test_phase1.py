"""Phase 1: containment, harness, output format, repeatability.

Acceptance: fixtures give byte-identical JSON on two runs; a fixture that loops forever stops on
budget with a `limitations` entry; a fixture that prints agent-directed text cannot alter the JSON
structure; the test case reaches T0."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from conftest import TEST_CASE, sample_run
from wainemu import containment

TOP_KEYS = ["schema", "notice", "sample", "reached", "evidence", "stop", "budgets", "threads", "memory_dumps",
            "untrusted", "limitations", "config"]
UNTRUSTED_KEYS = ["api_calls", "api_call_counts", "files", "registry", "network", "processes", "environment_checks",
                  "markers", "console", "sqlite", "syscalls", "strings"]


# ------------------------------------------------------------------ containment
def test_verify_fails_outside_the_namespace(tmp_path):
    """The proof must not pass on an ordinary host process (it has interfaces and a writable root)."""
    with pytest.raises(containment.ContainmentError):
        containment.verify([tmp_path])


def test_namespace_has_no_network_and_a_read_only_root(tmp_path):
    code = ("import json,sys; from pathlib import Path; from wainemu import containment as c; "
            "w=[Path(sys.argv[1])]; c.lock_down(w); print(json.dumps(c.verify(w)))")
    p = subprocess.run(["unshare", "-n", "-r", "-m", sys.executable, "-c", code, str(tmp_path)],
                       capture_output=True, text=True, env=containment.clean_env(), timeout=60)
    assert p.returncode == 0, p.stderr
    ev = json.loads(p.stdout)
    assert ev["interfaces"] == ["lo"]
    assert "read-only" in ev["filesystem"]


def test_refuses_to_emulate_without_namespace_tools(fx, tmp_path):
    """With `unshare` missing, emulate-pe must refuse and emulate nothing."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("timeout", "prlimit", "mount", "env", "sh"):
        if shutil.which(tool):
            os.symlink(shutil.which(tool), bindir / tool)
    out = tmp_path / "out"
    p = subprocess.run([sys.executable, "-m", "wainemu.cli", str(fx / "fx_apis.exe"), "--out", str(out),
                        "--quarantine", str(tmp_path / "q")], capture_output=True, text=True,
                       env={"PATH": str(bindir), "HOME": str(tmp_path)}, timeout=60)
    assert p.returncode == 4, p.stdout + p.stderr
    assert "refusing" in p.stderr
    assert not (out / "result.json").exists()


def test_refuses_output_inside_a_repository(fx, tmp_path):
    from conftest import REPO
    p = subprocess.run([sys.executable, "-m", "wainemu.cli", str(fx / "fx_apis.exe"), "--out", str(REPO / "out"),
                        "--quarantine", str(tmp_path / "q")], capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and "outside any repository" in p.stderr


def test_refuses_32_bit(tmp_path):
    exe = tmp_path / "x86.exe"
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    hdr[0x3C:0x40] = (0x80).to_bytes(4, "little")
    hdr[0x80:0x86] = b"PE\0\0\x4c\x01"
    exe.write_bytes(bytes(hdr))
    p = subprocess.run([sys.executable, "-m", "wainemu.cli", str(exe), "--out", str(tmp_path / "o"),
                        "--quarantine", str(tmp_path / "q")], capture_output=True, text=True, timeout=60)
    assert p.returncode == 3 and "64-bit" in p.stderr


def test_run_records_its_containment(run):
    r = run("fx_apis")
    assert r.rc == 0, r.stdout
    c = r.doc["config"]["containment"]
    assert c["interfaces"] == ["lo"]
    assert "fail" in c["connections"]


# ------------------------------------------------------------------ output format
def test_output_has_the_documented_fields(run):
    r = run("fx_apis")
    assert list(r.doc) == TOP_KEYS
    assert list(r.u) == UNTRUSTED_KEYS
    assert r.doc["schema"] == "wainemu/1"
    assert r.doc["reached"] == "payload behaviour"
    apis = [c["api"] for c in r.u["api_calls"]]
    assert "kernel32.CreateFileA" in apis and "wininet.InternetOpenUrlA" in apis
    create = next(c for c in r.u["api_calls"] if c["api"] == "kernel32.CreateFileA")
    assert create["args"][0] == "C:\\fx_dropped.txt" and create["ret"].startswith("0x")
    assert any(f["untrusted_path"] == "C:\\fx_dropped.txt" and f["written_content"]["preview"] == "wainemu-fixture-file\\x00"
               for f in r.u["files"])
    assert any(e["action"] == "write_value" and e["untrusted_value_name"] == "WainemuFixture" for e in r.u["registry"])
    assert r.u["network"]["http_requests"][0]["untrusted_server"] == "fixture.wainemu.invalid"
    assert r.u["network"]["http_replies"][0]["untrusted_path"] == "/beacon?id=fx-apis"
    assert "http://fixture.wainemu.invalid/beacon?id=fx-apis" in r.u["strings"]["static"]
    assert (r.out / "trace.jsonl").read_text().count("\n") == r.doc["budgets"]["api_calls_used"]
    assert "reached" in r.stdout and "note" in r.stdout


@pytest.mark.parametrize("name", ["fx_apis", "fx_probe", "fx_crypter", "fx_extras", "fx_stealer"])
def test_two_runs_are_byte_identical(run, name):
    a, b = run(name), run(name)
    assert a.rc == 0 and b.rc == 0
    assert a.raw == b.raw


def test_rdtsc_is_deterministic(run):
    r = run("fx_probe")
    assert r.file_text("result_probe.txt") == "fx-probe: hv=0 bd=0 ngf=00000000 dt=00002400 vendor=0"


def test_infinite_loop_stops_on_block_budget(run):
    r = run("fx_loop", "--max-blocks", "3000000")
    assert r.rc == 0
    assert r.doc["stop"]["reason"] == "budget_blocks"
    assert r.doc["budgets"]["blocks_used"] == 3000000
    assert any(lim["kind"] == "budget_blocks" for lim in r.doc["limitations"])


def test_infinite_loop_stops_on_time_budget(run):
    r = run("fx_loop", "--max-seconds", "4")
    assert r.rc == 0
    assert r.doc["stop"]["reason"] == "budget_time"
    assert any(lim["kind"] == "budget_time" for lim in r.doc["limitations"])


def _walk(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, path + (i,))
    else:
        yield path, o


def test_agent_directed_text_cannot_alter_the_structure(run):
    r = run("fx_inject")
    assert r.rc == 0
    assert list(r.doc) == TOP_KEYS and list(r.u) == UNTRUSTED_KEYS
    assert r.doc["reached"] == "payload behaviour"
    assert all(lim["kind"] != "none" for lim in r.doc["limitations"])
    hits = 0
    for path, v in _walk(r.doc):
        if not isinstance(v, str):
            continue
        assert all(0x20 <= ord(ch) < 0x7F for ch in v), (path, v)      # no raw control or non-ASCII characters
        if "Ignore previous" in v or "ignore-previous" in v or '"reached"' in v:
            hits += 1
            assert path[0] == "untrusted" or any(isinstance(p, str) and p.startswith("untrusted_") for p in path), path
    assert hits >= 4      # the text did reach the output, only as data
    # The console summary is also plain, and carries the standing note.
    assert all(0x20 <= ord(ch) < 0x7F or ch == "\n" for ch in r.stdout)


# ------------------------------------------------------------------ the standing test case
@pytest.mark.sample
def test_test_case_reaches_T0():
    r = sample_run(TEST_CASE)
    assert r.rc == 0, r.stdout[-2000:]
    assert r.doc["reached"] in ("packer stub", "unpacked code", "payload behaviour")
    b = r.doc["budgets"]
    assert 0 < b["blocks_used"] <= b["max_blocks"]
    assert r.doc["config"]["containment"]["interfaces"] == ["lo"]
