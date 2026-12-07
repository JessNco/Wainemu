"""Phase 3: simulated network.

Acceptance: a downloader fixture fetches a scripted reply, writes it and tries to start it, and all
three steps appear in the output."""
import hashlib
import json

from wainemu.netscript import NetScript

REPLY = "MZ-invented-reply-for-the-downloader-fixture"


def test_downloader_fetch_write_and_start_are_reported(run, tmp_path):
    script = tmp_path / "net.json"
    script.write_text(json.dumps({"http": [{"host": "dl.wainemu.invalid", "path": "/files/update.bin",
                                            "status": 200, "body_text": REPLY}]}))
    r = run("fx_downloader", "--net-script", str(script))
    assert r.file_text("result_downloader.txt") == "fx-downloader: started"
    sha = hashlib.sha256(REPLY.encode()).hexdigest()
    net = r.u["network"]
    # 1. fetched: the request in full, and the scripted reply that answered it
    reply = net["http_replies"][0]
    assert (reply["untrusted_host"], reply["untrusted_path"], reply["script_rule"], reply["status"]) == \
        ("dl.wainemu.invalid", "/files/update.bin", 0, 200)
    assert reply["reply"]["sha256"] == sha
    assert net["http_requests"][0]["untrusted_server"] == "dl.wainemu.invalid"
    # 2. written: the file holds exactly the reply
    written = [f for f in r.u["files"] if f["untrusted_path"].lower().endswith("\\temp\\update.exe")]
    assert written and written[0]["written_content"]["sha256"] == sha
    assert written[0]["untrusted_path"].startswith("C:\\Users\\dmitchell\\AppData\\Local\\Temp")
    # 3. started
    starts = [p for p in r.u["processes"]["api_calls"] if p["api"] == "kernel32.CreateProcessA"]
    assert starts and starts[0]["args"][0].lower().endswith("\\temp\\update.exe")
    assert any(e["action"] == "create" for e in r.u["processes"]["events"])
    assert r.doc["reached"] == "payload behaviour"


def test_unscripted_request_gets_404_and_a_limitation(run):
    r = run("fx_downloader")
    assert r.u["network"]["http_replies"][0]["status"] == 404
    assert r.u["network"]["http_replies"][0]["script_rule"] is None
    assert any(lim["kind"] == "network_unscripted" for lim in r.doc["limitations"])


def test_post_body_and_headers_are_recorded(run):
    r = run("fx_stealer")
    req = r.u["network"]["http_requests"][0]
    assert req["untrusted_server"] == "exfil.wainemu.invalid" and req["port"] == 80
    assert req["untrusted_request"].startswith("POST /upload HTTP/1.1")
    assert "Content-Type: application/x-www-form-urlencoded" in req["untrusted_request"]
    assert req["untrusted_body"]["preview"].startswith("token=")


def test_script_rules():
    s = NetScript({"dns": {"c2.example.test": "203.0.113.10", "*.cdn.test": "203.0.113.11"},
                   "http": [{"host": "c2.example.test", "path": "/gate", "method": "POST", "body_text": "ok"},
                            {"host": "*", "path": "/q?id=*", "body_text": "query"},
                            {"host": "*", "path": "*.bin", "status": 200, "body_b64": "TVo="},
                            {"host": "*", "path": "*", "status": 503}],
                   "tcp": [{"host": "203.0.113.10", "port": 4444, "replies_text": ["hello", "bye"]}]})
    assert s.resolve("C2.example.test") == "203.0.113.10" and s.resolve("a.cdn.test") == "203.0.113.11"
    assert s.resolve("other.test") is None
    assert s.http_reply("POST", "c2.example.test", 80, "/gate")[0] == 0
    assert s.http_reply("GET", "c2.example.test", 80, "/gate")[1] == 503
    assert s.http_reply("GET", "x", 80, "/q?id=7")[3] == b"query"
    assert s.http_reply("GET", "x", 80, "/a/b.bin?x=1")[3] == b"MZ"
    assert s.tcp_replies("203.0.113.10", 4444) == (0, [b"hello", b"bye"])
    assert s.tcp_replies("203.0.113.10", 80) == (None, [])
    assert NetScript().http_reply("GET", "h", 80, "/")[:2] == (None, 404)


def test_default_dns_answers_are_documentation_addresses():
    from wainemu.profile import DEFAULT_DNS_ADDRESS
    assert DEFAULT_DNS_ADDRESS.startswith("203.0.113.")
