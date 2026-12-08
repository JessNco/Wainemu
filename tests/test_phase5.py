"""Phase 5: hardening, driven by the standing test case.

Each gap the test case exposed has a fixture that reproduces it. Acceptance: the test case reaches
T3 through the product, repeatably, with the payload getting past its C2 lookup against invented
scripted replies (tests/cases/testcase-network.json)."""
import json
from pathlib import Path

import pytest

from conftest import REPO, TEST_CASE, emulate, fetch_sample, QUARANTINE, sample_run

# The test case's own script reveals the sample's request paths, so it is kept in quarantine, not here.
NET = QUARANTINE / "scripts" / f"{TEST_CASE}-network.json"
EXAMPLE = REPO / "tests/cases/example-network.json"
INVENTED_C2 = "203.0.113.10"


def test_http_status_code_follows_the_script(run, tmp_path):
    """Engine answered HTTP_QUERY_STATUS_CODE with 200 whatever the reply."""
    assert run("fx_c2check").file_text("result_c2check.txt") == "fx-c2check: status=404 body=other"
    script = tmp_path / "net.json"
    script.write_text(json.dumps({"http": [{"host": "*", "path": "/health", "status": 200, "body_text": "alive"}]}))
    r = run("fx_c2check", "--net-script", str(script))
    assert r.file_text("result_c2check.txt") == "fx-c2check: status=200 body=match"
    reads = r.u["network"]["reply_reads"]
    assert [x["offset"] for x in reads[:5]] == [0, 1, 2, 3, 4] and reads[0]["section"] == ".text"


def test_waited_on_threads_run_at_the_wait(run):
    r = run("fx_threads")
    assert r.file_text("result_threads.txt") == "fx-threads: flag=1 code=7 exit=9 multi=2"
    assert not any(lim["kind"] == "threads_deferred" for lim in r.doc["limitations"])


def test_apis_the_engine_lacked(run):
    r = run("fx_apis2")
    assert r.file_text("result_apis2.txt") == "fx-apis2: DSTPCBU"
    assert not any(lim["kind"] in ("api_from_declaration", "api_stubbed") for lim in r.doc["limitations"])
    assert any(f["untrusted_path"].endswith("fx_selfdelete.tmp") and "delete" in f["actions"] for f in r.u["files"])


def test_direct_syscall_reaches_wainemu_handlers(run):
    r = run("fx_sysdelay")
    assert r.file_text("result_sysdelay.txt") == "fx-sysdelay: st=00000000 moved=1"
    assert not any(lim["kind"] == "syscall_not_implemented" for lim in r.doc["limitations"])


def test_cxx_exceptions_unwind(run):
    r = run("fx_cxx", "--max-seconds", "120")
    assert r.file_text("result_cxx.txt") == "fx-cxx: caught 42"
    assert r.doc["stop"]["reason"] == "exited"


def test_strings_decrypted_at_run_time_are_in_the_end_of_run_dump(run, qdir):
    r = run("fx_strdec")
    end = [d for d in r.doc["memory_dumps"] if d["kind"] == "image" and d["trigger"] == "end of run"]
    assert end
    assert b"wainemu-decoded-secret" in (qdir / "dumps" / end[0]["sha256"]).read_bytes()


def test_example_network_script_is_invented_and_loads():
    from wainemu.netscript import NetScript
    s = NetScript.load(str(EXAMPLE))
    assert s.resolve("c2.example.invalid") == INVENTED_C2
    assert s.http_reply("POST", "c2.example.invalid", 443, "/api/beacon")[1:4:2] == (200, b"\x00\x01\x02\x03")
    hosts = {r["host"] for r in s.data["http"]}
    assert all(h == "*" or h.endswith(".invalid") for h in hosts)


@pytest.mark.sample
def test_test_case_gets_past_its_c2_lookup_repeatably():
    if not NET.exists():
        pytest.skip(f"the test case's network script is not in quarantine ({NET})")
    s = json.loads(NET.read_text())
    assert {r["host"] for r in s["http"]} <= {"*", INVENTED_C2}, "the script must hold invented hosts only"
    a = sample_run(TEST_CASE, "--net-script", str(NET))
    assert a.rc == 0, a.stdout[-2000:]
    replies = a.u["network"]["http_replies"]
    to_c2 = [h for h in replies if h["untrusted_host"] == INVENTED_C2]
    assert any(h["untrusted_path"] == "/health" and h["status"] == 200 for h in to_c2), "never reached the invented C2"
    assert any(h["method"] == "POST" for h in to_c2), "no traffic to the invented C2 after the lookup"
    assert a.doc["reached"] == "payload behaviour" and a.doc["evidence"]["behaviour_from_run_time_code"]
    assert sum(m["read"] for m in a.u["markers"]) >= 5, "what it does next: planted profile files read"
    # Repeatable: a second run gives the same document, byte for byte.
    b = emulate(fetch_sample(TEST_CASE), QUARANTINE / "test-runs" / "phase5-repeat", QUARANTINE,
                "--net-script", str(NET), timeout=900)
    assert b.raw == a.raw


def test_hundreds_of_short_lived_threads(run):
    """The standing test case's family starts about 100 threads, then a 15-second watchdog thread per
    request. Each thread has its own TEB below 4 GB; without reuse the TEB area ran out at the 112th
    thread and CreateThread ended the run with an internal error (found 2026-12-08)."""
    r = run("fx_manythreads", "--max-seconds", "200")
    assert r.file_text("result_manythreads.txt") == "fx-manythreads: started=220 ended=220 watchdogs-fired=20"
    assert r.doc["stop"]["reason"] == "exited"
    t = r.doc["threads"]
    assert t["threads"] == 221 and t["tebs_and_stacks_reused"] > 100
    assert not any(lim["kind"] in ("engine_internal_error", "wrapper_error") for lim in r.doc["limitations"])


@pytest.mark.sample
def test_test_case_unscripted_stops_where_it_did_before_the_go_work():
    """No network script: the payload's C2 retry loop runs until the engine's API-loop limit, as in
    Phases 4 and 5; 135 requests, in rounds. The requests are compared by shape (each distinct request
    labelled by first appearance), so this file names no host or path of the sample."""
    r = sample_run(TEST_CASE)
    assert r.rc == 0, r.stdout[-2000:]
    assert r.doc["reached"] == "payload behaviour"
    assert r.doc["stop"]["reason"] == "engine_api_loop_limit", r.doc["stop"]
    assert not any(lim["kind"] in ("engine_internal_error", "wrapper_error") for lim in r.doc["limitations"])
    reqs = [(h["method"], h["untrusted_host"], h["untrusted_path"]) for h in r.u["network"]["http_replies"]]
    ids = {}
    shape = "".join(chr(65 + ids.setdefault(x, len(ids))) for x in reqs)
    assert len(reqs) == 135 and len(ids) == 5
    assert shape == ("AA" + "BBCCDDEE" * 20)[:135]
    assert [x[0] for x in reqs[:5]] == ["GET", "GET", "GET", "GET", "POST"]
