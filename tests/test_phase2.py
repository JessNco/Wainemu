"""Phase 2: a machine to lie with.

Acceptance: an anti-VM fixture takes its "real machine" branch; a fixture that reads a planted
token reports the marker; the test case reaches T1, or its limitations name the exact check it failed."""
import base64
import hashlib
import json
import re
import struct

import pytest

from conftest import TEST_CASE, sample_run
from Crypto.Cipher import AES
from wainemu import fakesecrets
from wainemu import profile as profmod


def test_anti_vm_fixture_takes_the_real_machine_branch(run):
    r = run("fx_antivm")
    assert r.file_text("result_antivm.txt") == "fx-antivm: real machine"
    checks = r.u["environment_checks"]
    assert any(c["check"] == "cpuid" and c["detail"] == "leaf 0x1" for c in checks)
    user = next(c for c in checks if c.get("api") == "advapi32.GetUserNameA")
    assert user["untrusted_args"][0] == "dmitchell"
    ui = next(c for c in checks if c.get("api") == "kernel32.GetUserDefaultUILanguage")
    assert ui["answer"] == "0x409"


def test_planted_token_read_and_sent_is_reported(run):
    r = run("fx_stealer")
    m = {x["role"]: x for x in r.u["markers"]}
    assert m["discord-token"]["read"] and m["discord-token"]["sent"]
    assert m["chrome-local-state"]["read"] and not m["chrome-local-state"]["sent"]
    assert not m["exodus-wallet"]["opened"]
    # The token store holds the token encrypted, as Discord desktop does; this stealer sends it as
    # stored (no decryption), and that encrypted form counts as the marker leaving.
    stored = fakesecrets.discord_token(profmod.load_profile(), m["discord-token"]["marker"]).split(":", 1)[1]
    assert stored in r.u["network"]["http_requests"][0]["untrusted_body"]["preview"]
    assert r.doc["reached"] == "payload behaviour"


def test_sleep_advances_the_simulated_clock_not_the_budget(run):
    r = run("fx_sleep")
    assert r.file_text("result_sleep.txt") == "fx-sleep: slept"
    assert json.loads((r.out / "run.json").read_text())["wall_seconds"] < 60
    assert r.doc["budgets"]["blocks_used"] < 1000


def test_profile_names_are_believable(run):
    r = run("fx_antivm")
    answers = json.dumps([r.u["api_calls"], r.u["environment_checks"], r.u["strings"]["in_memory"]])
    assert "speakeasy" not in answers.lower()
    assert "0xffff" not in json.dumps([c for c in r.u["environment_checks"] if c.get("category") == "locale"])


def test_second_pass_override_changes_one_thing_without_code(run, tmp_path):
    base = run("fx_stub")
    assert base.file_text("result_stub.txt") == "fx-stub: r=00000001 cmd=1 year=2026"
    assert any(lim["kind"] == "api_stubbed" and lim["untrusted_detail"] == "kernel32.WainemuFictionalApi"
               for lim in base.doc["limitations"])
    for override, expect in [
        ({"api_returns": [{"api": "kernel32.WainemuFictionalApi", "return": 42, "argc": 2}]}, "r=0000002a cmd=1 year=2026"),
        ({"profile": {"remove_files": ["C:\\Windows\\System32\\cmd.exe"]}}, "r=00000001 cmd=0 year=2026"),
        ({"profile": {"clock": {"start_time": "2031-05-02T08:00:00Z"}}}, "r=00000001 cmd=1 year=2031"),
    ]:
        p = tmp_path / f"ov{len(expect)}{hash(expect) & 0xffff}.json"
        p.write_text(json.dumps(override))
        r = run("fx_stub", "--override", str(p))
        assert r.file_text("result_stub.txt") == "fx-stub: " + expect
        assert r.doc["config"]["override"] == override


def test_override_can_turn_the_answer_to_a_check(run, tmp_path):
    p = tmp_path / "dbg.json"
    p.write_text(json.dumps({"api_returns": [{"api": "kernel32.IsDebuggerPresent", "return": 1}]}))
    r = run("fx_antivm", "--override", str(p))
    assert r.file_text("result_antivm.txt") == "fx-antivm: emulator detected: debugger"


def test_planted_files_hold_distinct_markers():
    prof = profmod.load_profile()
    files = profmod.planted_files(prof)
    marks = [f["marker"] for f in files]
    assert len(set(marks)) == len(marks) >= 10
    for f in files:
        assert re.fullmatch(r"WNMK[0-9A-F]{16}", f["marker"])
        if not f["forms"]:
            assert f["marker"].encode() in f["content"]
            continue
        # Encrypted values (Chromium "v10", Discord's token): stored in the file, and the profile's
        # own keys decrypt them to the marker.
        for form in f["forms"]:
            assert form in f["content"]
            v = form if form.startswith(b"v10") else base64.b64decode(form)
            app = "discord" if f["role"].startswith("discord") else "chrome"
            plain = AES.new(fakesecrets.app_key(prof, app), AES.MODE_GCM, nonce=v[3:15]).decrypt_and_verify(v[15:-16], v[-16:])
            assert plain == f["marker"].encode()


def test_planted_profile_is_consistent_like_a_real_one(tmp_path):
    """Local State keys unprotect (with the profile's invented data protection) to the keys that
    encrypt the planted values; the browser databases are real SQLite databases."""
    import sqlite3
    from speakeasy.winenv.api.usermode import crypt32
    prof = profmod.load_profile()
    files = {f["role"]: f for f in profmod.planted_files(prof)}
    for app, role in (("chrome", "chrome-local-state"), ("discord", "discord-local-state")):
        blob = base64.b64decode(json.loads(files[role]["content"])["os_crypt"]["encrypted_key"])
        assert blob.startswith(b"DPAPI")
        version, provider = struct.unpack_from("<I16s", blob, 5)
        assert (version, provider) == (crypt32.DPAPI_VERSION, crypt32.DPAPI_PROVIDER)
        assert "wainemu invented".encode("utf-16le") in blob, "the blob says it is invented"
    assert fakesecrets.dpapi_master(prof) != hashlib.sha256(b"speakeasy dpapi master key").digest()
    for role, table in (("chrome-login-data", "logins"), ("chrome-cookies", "cookies"), ("chrome-web-data", "credit_cards")):
        db = tmp_path / f"{role}.db"
        db.write_bytes(files[role]["content"])
        con = sqlite3.connect(db)
        assert con.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1


@pytest.mark.sample
def test_test_case_reaches_T1():
    r = sample_run(TEST_CASE)
    checks = r.u["environment_checks"]
    answered = [c for c in checks if c.get("answer") not in (None, "")]
    assert len(answered) >= 10, "T1: the probes made must be listed with the answer given"
    kinds = {c["check"] for c in checks}
    assert {"cpuid", "rdtsc"} <= kinds
    # T1 means it got past them: code written at run time ran afterwards.
    assert r.doc["evidence"]["code_written_at_run_time_executed"], \
        "T1 not shown; limitations: " + json.dumps(r.doc["limitations"])[:2000]
