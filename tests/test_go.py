"""After Phase 5: Go programs.

A Go program needs from Windows what the engine did not give: TLS slots in a full-size TEB, the
last error in the TEB, threads that really run (the runtime's scheduler threads, sysmon), waits
that block and time out, waitable timers, an I/O completion port with wait completion packets
(netpoll), and overlapped Winsock (ConnectEx, WSASend, WSARecv). Each fixture below is a small Go
program (tests/fixtures/go) that needs one more of these; each must give its expected line, and
the same document on a second run (the thread interleaving is deterministic).
"""
import json

import pytest

from conftest import GO_SAMPLE, QUARANTINE, emulate, fetch_sample, sample_run


@pytest.fixture(autouse=True)
def _go_fixtures_built(request):
    if "run" in request.fixturenames and not (request.getfixturevalue("fx") / "gx_hello.exe").exists():
        pytest.skip("the Go fixtures are not built: no go command, or its toolchain could not be fetched")

NET = {"dns": {"c2.example.invalid": "203.0.113.10", "ws.example.invalid": "203.0.113.20",
               "exfil.wainemu.invalid": "203.0.113.30"},
       "http": [{"host": "c2.example.invalid", "path": "/status", "status": 200, "body_text": "up"},
                {"host": "exfil.wainemu.invalid", "path": "*", "method": "POST", "status": 200, "body_text": "ok"}],
       "tcp": [{"host": "ws.example.invalid", "port": 8080, "websocket": {"messages_text": ["ready"]}}]}


def line(r) -> str:
    """The fixture's result line, as printed to the console (the file preview is capped at 64 bytes)."""
    return r.u["console"].replace("\\x0a", "\n").strip().splitlines()[-1] if r.u["console"] else ""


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


# ---------------------------------------------------------------------------- the Go sample
# Its script (invented replies to its C2: a WebSocket upgrade and one command) reveals the sample's
# C2 address, so it is kept in quarantine, never here.
GO_NET = QUARANTINE / "scripts" / f"{GO_SAMPLE}-network.json"


@pytest.mark.sample
def test_go_sample_gets_past_the_runtime_into_its_c2_loop():
    """No script: the runtime starts, main runs, the program installs itself and tries its C2."""
    r = sample_run(GO_SAMPLE)
    assert r.rc == 0, r.stdout[-2000:]
    assert r.doc["reached"] == "payload behaviour"
    socks = r.u["network"]["sockets"]
    assert any(s["type"] == "connect" for s in socks), "no C2 connection attempt"
    assert any(s["type"] == "data_out" and "Sec-WebSocket-Key" in (s["untrusted_data"] or {}).get("preview", "")
               for s in socks), "no WebSocket upgrade request on the wire"
    assert r.doc["threads"]["threads"] >= 3


@pytest.mark.sample
def test_go_sample_with_invented_c2_replies_steals_repeatably():
    if not GO_NET.exists():
        pytest.skip(f"the Go sample's network script is not in quarantine ({GO_NET})")
    s = json.loads(GO_NET.read_text())
    assert all("websocket" in r for r in s.get("tcp", [])) and not s.get("http"), "invented WebSocket replies only"
    a = sample_run(GO_SAMPLE, "--net-script", str(GO_NET))
    assert a.rc == 0, a.stdout[-2000:]
    assert a.doc["reached"] == "payload behaviour"
    msgs = a.u["network"]["websocket_messages"]
    assert len(msgs) >= 2, "the hello and the reply to the scripted command"
    assert sum(m["read"] for m in a.u["markers"]) >= 3, "what it steals: planted profile files read"
    m = {x["role"]: x for x in a.u["markers"]}
    for role in ("chrome-login-data", "discord-token"):
        assert m[role]["read"] and m[role]["sent"], f"{role}: decrypted and sent to the (invented) C2"
    b = emulate(fetch_sample(GO_SAMPLE), QUARANTINE / "test-runs" / "go-repeat", QUARANTINE,
                "--net-script", str(GO_NET), timeout=900)
    assert b.raw == a.raw


# ---------------------------------------------------------------------------- data protection and SQLite
def test_c_stealer_unprotects_the_chrome_key_and_sends_a_password(run, tmp_path):
    """CryptProtectData/CryptUnprotectData round trip; the planted Chrome key unprotects; one saved
    password comes out of Login Data (winsqlite3) and BCrypt AES-GCM; it is posted."""
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    r = run("fx_dpapi", "--net-script", str(script))
    m = {x["role"]: x for x in r.u["markers"]}
    assert r.file_text("result_dpapi.txt") == "fx-dpapi: rt=1 key=32 pw=20 sent"
    assert m["chrome-login-data"]["read"] and m["chrome-login-data"]["sent"]
    assert m["chrome-local-state"]["read"] and not m["chrome-local-state"]["sent"]
    sql = r.u["sqlite"]
    assert sql and sql[0]["statements"][0]["rows"] == 1


def test_go_stealer_decrypts_and_exfiltrates_a_zip(run, tmp_path):
    """A typical Go stealer: Chrome key, Login Data (from a copy) and Cookies through winsqlite3, the
    Discord token under Discord's own key; the loot goes out as a zip, and the markers are seen in it."""
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    r = run("gx_browser", "--net-script", str(script))
    assert line(r) == "gx-browser: passwords=1 cookies=1 tokens=1 sent=200"
    m = {x["role"]: x for x in r.u["markers"]}
    for role in ("chrome-login-data", "chrome-cookies", "discord-token"):
        assert m[role]["read"] and m[role]["sent"], role
    assert any(x["copy_of_planted"] for x in r.u["sqlite"]), "the copy of Login Data is traced to the planted file"
    assert not any(lim["kind"] in ("sqlite_unsupported", "api_stubbed") for lim in r.doc["limitations"])


def test_go_stealer_is_repeatable(run, tmp_path):
    script = tmp_path / "net.json"
    script.write_text(json.dumps(NET))
    a = run("gx_browser", "--net-script", str(script))
    b = run("gx_browser", "--net-script", str(script))
    assert a.raw and a.raw == b.raw
