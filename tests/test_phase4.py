"""Phase 4: unpacking and dumps.

Acceptance: both crypter stubs yield the two known inner hashes; the self-unpacking fixture's dump
equals its known payload; the test case reaches T2, or the limitations say why not."""
import hashlib
import json

import pytest

from conftest import STUBS, TEST_CASE, sample_run
from wainemu import dumps

UNPACK_PAYLOAD = bytes.fromhex("4883EC28 4889C8 B9D2040000 FFD0 B837130000 4883C428 C3 CC".replace(" ", ""))


def _sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_self_unpacking_fixture_dump_equals_its_payload(run, qdir):
    r = run("fx_unpack")
    regions = [d for d in r.doc["memory_dumps"] if d["trigger"] == "first execution outside the original image"]
    assert regions, r.doc["memory_dumps"]
    data = (qdir / "dumps" / regions[0]["sha256"]).read_bytes()
    assert data.rstrip(b"\0") == UNPACK_PAYLOAD + b"\xcc"
    sleep = next(c for c in r.u["api_calls"] if c["api"] == "kernel32.Sleep")
    assert sleep["caller"].startswith("region@")
    assert r.doc["reached"] == "unpacked code"


def test_crypter_fixture_yields_its_inner_program(run, fx, qdir):
    r = run("fx_crypter")
    want = _sha(fx / "fx_inner.exe")
    shas = {d["sha256"] for d in r.doc["memory_dumps"]}
    assert want in shas
    rec = json.loads((qdir / "dumps" / f"{want}.json").read_text())
    assert rec["sample_sha256"] == r.doc["sample"]["sha256"] and rec["pe"]["machine"] == "0x8664"
    assert "Never execute" in rec["note"]
    # The mapped copy is also saved, rebuilt so that raw offsets equal virtual addresses.
    assert any(d["kind"] == "pe-unmapped" for d in r.doc["memory_dumps"])
    # The inner program ran under the emulator.
    assert r.file_text("result_inner.txt") == "fx-inner: running"


def test_dump_triggers_named_api_and_block_count(run):
    r = run("fx_unpack", "--dump-on-api", "kernel32.Sleep", "--dump-at-block", "20")
    triggers = {d["trigger"] for d in r.doc["memory_dumps"]}
    assert "first call to kernel32.Sleep" in triggers
    assert "blocks:20" in triggers


def test_files_written_are_saved_to_quarantine(run, qdir):
    r = run("fx_apis")
    files = [d for d in r.doc["memory_dumps"] if d["kind"] == "dropped-file"]
    data = {(qdir / "dumps" / d["sha256"]).read_bytes() for d in files}
    assert b"wainemu-fixture-file\0" in data


def test_rebuild_from_memory_layout(fx):
    raw = (fx / "fx_inner.exe").read_bytes()
    info = dumps.describe_pe(raw)
    img = bytearray(info["size_of_image"])
    img[:info["size_of_headers"]] = raw[:info["size_of_headers"]]
    for s in info["sections"]:
        img[s["va"]:s["va"] + s["raw_size"]] = raw[s["raw_ptr"]:s["raw_ptr"] + s["raw_size"]]
    kinds = dict(dumps.carve_file(bytes(img)))
    rebuilt = kinds["pe-unmapped"]
    r2 = dumps.describe_pe(rebuilt)
    assert all(s["raw_ptr"] == s["va"] for s in r2["sections"])
    text = next(s for s in info["sections"] if s["name"] == ".text")
    assert rebuilt[text["va"]:text["va"] + 64] == raw[text["raw_ptr"]:text["raw_ptr"] + 64]


@pytest.mark.sample
@pytest.mark.parametrize("stub,inner", sorted(STUBS.items()))
def test_crypter_stubs_yield_known_inner_programs(stub, inner):
    r = sample_run(stub)
    assert r.rc == 0, r.stdout[-2000:]
    shas = {d["sha256"] for d in r.doc["memory_dumps"]}
    assert inner in shas, json.dumps(r.doc["memory_dumps"], indent=0)[:3000]


@pytest.mark.sample
def test_test_case_reaches_T2():
    r = sample_run(TEST_CASE)
    text = [s for s in r.doc["sample"]["sections"] if s["name"] == ".text"][0]
    assert text["first_executed_at_block"] is not None, \
        "T2 not shown: .text never executed; limitations: " + json.dumps(r.doc["limitations"])[:2000]
    dumped = [d for d in r.doc["memory_dumps"] if d.get("section") == ".text"]
    assert dumped, "no dump of .text"
    assert min(d["entropy"] for d in dumped) < 7.0
    assert max(d["ascii_strings"] + d["utf16_strings"] for d in dumped) > 0


@pytest.mark.sample
def test_test_case_reaches_T3():
    """Not a Phase 4 acceptance line; guards the level the Phase 0 spike reached."""
    r = sample_run(TEST_CASE)
    assert r.doc["reached"] == "payload behaviour", r.doc["evidence"]
    assert r.doc["evidence"]["behaviour_from_run_time_code"]
