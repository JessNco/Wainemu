"""Unit tests that need no emulator run."""
import json

from wainemu.sanitize import blob, text


def test_text_escapes_everything_outside_printable_ascii():
    s = text('a"b\nc\x00\u202e\U0001F600\\')
    assert s == 'a"b\\x0ac\\x00\\u202e\\U0001f600\\'
    assert json.loads(json.dumps(s)) == s


def test_text_is_capped():
    s = text("x" * 10000, cap=100)
    assert len(s) < 130 and s.endswith("...[+9900 chars]")


def test_blob():
    b = blob(b"MZ\x90\x00" + b"A" * 100, preview=8)
    assert b["size"] == 104 and b["preview"] == "MZ\\x90\\x00AAAA" and len(b["sha256"]) == 64
