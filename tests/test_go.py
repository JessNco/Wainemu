"""After Phase 5: Go programs.

A Go program needs from Windows what the engine did not give: TLS slots in a full-size TEB, the
last error in the TEB, threads that really run (the runtime's scheduler threads, sysmon), waits
that block and time out, waitable timers, an I/O completion port with wait completion packets
(netpoll), and overlapped Winsock (ConnectEx, WSASend, WSARecv). Each fixture below is a small Go
program (tests/fixtures/go) that needs one more of these; each must give its expected line, and
the same document on a second run (the thread interleaving is deterministic).
"""
import json
import shutil

import pytest

from conftest import REPO, emulate

pytestmark = pytest.mark.skipif(shutil.which("go") is None, reason="no go command: Go fixtures are not built")

NET = {"dns": {"c2.example.invalid": "203.0.113.10", "ws.example.invalid": "203.0.113.20",
               "exfil.wainemu.invalid": "203.0.113.30"},
       "http": [{"host": "c2.example.invalid", "path": "/status", "status": 200, "body_text": "up"},
                {"host": "exfil.wainemu.invalid", "path": "/upload", "method": "POST", "status": 200, "body_text": "ok"}],
       "tcp": [{"host": "ws.example.invalid", "port": 8080, "websocket": {"messages_text": ["ready"]}}]}


def line(r) -> str:
    """The fixture's result line, as printed to the console (the file preview is capped at 64 bytes)."""
    out = [c["args"][1] for c in r.u["api_calls"] if c["api"] == "kernel32.WriteConsoleW"]
    return out[-1].strip("'").replace("\\n", "") if out else ""


def test_go_hello_reaches_main_and_writes_a_file(run):
    r = run("gx_hello")
    assert r.rc == 0, r.stdout[-2000:]
    assert r.file_text("result_gohello.txt") == "gx-hello: ok args=1"
    assert r.doc["stop"]["reason"] == "exited"
    assert r.doc["threads"]["threads"] >= 2, "the runtime starts its own threads (sysmon, Ms)"
    assert not any(lim["kind"] in ("api_from_declaration", "api_stubbed") for lim in r.doc["limitations"])


def test_go_goroutines_channels_timers(run):
    r = run("gx_sched")
    assert line(r) == "gx-sched: sum=385 count=8 timer=yes slept=true ticks=3"
    t = r.doc["threads"]
    assert t["clock_jumps"] > 0, "timers fire by moving the simulated clock while every thread waits"


def test_go_http_and_websocket_over_overlapped_sockets(run, tmp_path):
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    r = run("gx_net", "--net-script", str(script))
    assert line(r) == ("gx-net: http=200 body=up ws=HTTP/1.1 101 Switching Protocols "
                                               "accept=ok frame=ready")
    net = r.u["network"]
    assert any(h["untrusted_path"] == "/status" and h["status"] == 200 for h in net["http_replies"])
    assert [m["payload"]["preview"] for m in net["websocket_messages"]] == ["hello"], "client frames are unmasked"
    assert r.doc["reached"] == "payload behaviour"


def test_go_unscripted_network_fails_cleanly(run):
    r = run("gx_net")
    text = line(r)
    assert text.startswith("gx-net: http=404 body= ws="), text
    assert any(lim["kind"] == "network_unscripted" for lim in r.doc["limitations"])


def test_go_stealer_marker_read_and_sent(run, tmp_path):
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    r = run("gx_stealer", "--net-script", str(script))
    assert r.file_text("result_gostealer.txt") == "gx-stealer: sent status=200"
    m = {x["role"]: x for x in r.u["markers"]}["discord-token"]
    assert m["read"] and m["sent"]
    assert r.doc["reached"] == "payload behaviour"


@pytest.mark.parametrize("name", ["gx_sched", "gx_net"])
def test_go_runs_are_repeatable(run, tmp_path, name):
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    a = run(name, "--net-script", str(script))
    b = run(name, "--net-script", str(script))
    assert a.raw and a.raw == b.raw
