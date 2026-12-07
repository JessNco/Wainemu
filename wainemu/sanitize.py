"""Make data produced by a sample safe to carry in the output.

Everything a sample produced (strings, paths, API arguments, network data) passes through here
before it reaches the JSON document: it is length-capped and every character outside printable
ASCII is escaped, so text from a sample can never add lines, keys or structure to the output, and
an agent reading it sees escape sequences, not formatting. The JSON encoder then quotes it.
"""
from __future__ import annotations

import hashlib

DEFAULT_CAP = 512


def text(value, cap: int = DEFAULT_CAP) -> str:
    """Return value as a printable-ASCII string of at most about `cap` characters."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("latin-1")
    elif not isinstance(value, str):
        value = str(value)
    out = []
    n = 0
    for i, ch in enumerate(value):
        o = ord(ch)
        if 0x20 <= o < 0x7F:
            piece = ch
        elif o < 0x100:
            piece = f"\\x{o:02x}"
        elif o < 0x10000:
            piece = f"\\u{o:04x}"
        else:
            piece = f"\\U{o:08x}"
        if n + len(piece) > cap:
            out.append(f"...[+{len(value) - i} chars]")
            break
        out.append(piece)
        n += len(piece)
    return "".join(out)


def blob(data: bytes, preview: int = 64) -> dict:
    """Describe a byte buffer from a sample: size, hash and a short escaped preview."""
    data = bytes(data or b"")
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "preview": text(data[:preview], cap=4 * preview)}
