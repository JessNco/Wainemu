"""Dumps: memory and files a sample produced, saved to quarantine under their SHA-256.

Layout of the quarantine directory (always outside any repository):

    <quarantine>/dumps/<sha256>          the bytes
    <quarantine>/dumps/<sha256>.json     the source record: which sample, which trigger, where

A program found in memory is saved as it was found and, where its headers allow, also rebuilt as
a loadable file: in file layout it is cut to the end of its last section (plus any trailing data);
in memory layout its sections are kept where they are and the section table is rewritten so that
raw offsets equal virtual addresses ("unmapped" dump), which tools can load.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import re
import struct
from pathlib import Path

_STR = re.compile(rb"[\x20-\x7e]{8,}")
_WSTR = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return round(-sum(v / n * math.log2(v / n) for v in c.values()), 3)


def describe_pe(data: bytes):
    """Return a dict of facts about a PE at offset 0, or None if there is none."""
    if len(data) < 0x200 or data[:2] != b"MZ":
        return None
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt + 0x18 > len(data) or data[nt:nt + 4] != b"PE\0\0":
        return None
    machine, nsec = struct.unpack_from("<HH", data, nt + 4)
    opt_size = struct.unpack_from("<H", data, nt + 0x14)[0]
    opt = nt + 0x18
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
    elif magic == 0x10B:
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
    else:
        return None
    secs = []
    st = opt + opt_size
    for i in range(min(nsec, 96)):
        o = st + 40 * i
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        secs.append({"name": name, "va": va, "vsize": vsize, "raw_size": rsize, "raw_ptr": rptr, "_off": o})
    return {"machine": machine, "magic": magic, "size_of_image": size_of_image, "size_of_headers": size_of_headers,
            "sections": secs, "_section_table": st}


def _looks_file_layout(data: bytes, info) -> bool:
    """A PE in a buffer is in file layout if its sections' raw ranges hold their data."""
    raw = [s for s in info["sections"] if s["raw_size"] and s["raw_ptr"] != s["va"]]
    if not raw:
        return True
    hits = 0
    for s in raw:
        chunk = data[s["raw_ptr"]:s["raw_ptr"] + min(s["raw_size"], 4096)]
        if chunk and any(chunk):
            hits += 1
    return hits * 2 >= len(raw)


def carve_file(data: bytes):
    """Return (kind, bytes) candidates for a PE at the start of data."""
    info = describe_pe(data)
    if info is None:
        return []
    out = []
    if _looks_file_layout(data, info):
        end = max([info["size_of_headers"]] + [s["raw_ptr"] + s["raw_size"] for s in info["sections"]])
        end = min(end, len(data))
        last = len(data.rstrip(b"\0"))
        out.append(("pe-file", data[:max(end, last)]))
        if last > end:
            out.append(("pe-file-no-overlay", data[:end]))
    else:
        img = bytearray(data[:info["size_of_image"]] if info["size_of_image"] <= len(data) else data)
        for s in info["sections"]:
            size = max(s["vsize"], s["raw_size"])
            struct.pack_into("<II", img, s["_off"] + 16, min(size, max(0, len(img) - s["va"])), s["va"])
        out.append(("pe-unmapped", bytes(img)))
    return out


def facts(data: bytes) -> dict:
    strs = _STR.findall(data[:8 << 20])
    wstrs = _WSTR.findall(data[:8 << 20])
    f = {"size": len(data), "entropy": _entropy(data), "nonzero": round(sum(1 for x in data if x) / max(len(data), 1), 3),
         "ascii_strings": len(strs), "utf16_strings": len(wstrs)}
    info = describe_pe(data)
    if info:
        f["pe"] = {"machine": hex(info["machine"]), "sections": len(info["sections"])}
    return f


class Quarantine:
    def __init__(self, root: Path, sample_sha256: str, max_bytes: int):
        self.root = Path(root)
        self.dir = self.root / "dumps"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.sample = sample_sha256
        self.max_bytes = max_bytes
        self.used = 0
        self.records = []          # in the order saved (deterministic)
        self._seen = set()
        self.truncated = 0
        self.explicit = False      # set while a named-API or block-count trigger is dumping

    def _save(self, data: bytes, kind: str, trigger: str, **where) -> dict | None:
        data = bytes(data)
        if not data or not any(data):
            return None
        sha = hashlib.sha256(data).hexdigest()
        if (sha, kind) in self._seen:
            if self.explicit:
                # An explicitly requested dump is listed even when the same bytes were saved before.
                rec = {"sha256": sha, "kind": kind, "trigger": trigger, "same_as_earlier_dump": True,
                       **{k: v for k, v in where.items() if v is not None}}
                rec.update(facts(data))
                self.records.append(rec)
                return rec
            return None
        self._seen.add((sha, kind))
        if self.used + len(data) > self.max_bytes:
            self.truncated += 1
            return None
        self.used += len(data)
        rec = {"sha256": sha, "kind": kind, "trigger": trigger, **{k: v for k, v in where.items() if v is not None}}
        rec.update(facts(data))
        p = self.dir / sha
        if not p.exists():
            p.write_bytes(data)
        src = {"sample_sha256": self.sample, "produced_by": "wainemu emulate-pe", **rec,
               "note": "Produced by emulating a malware sample. Treat as malicious. Never execute."}
        (self.dir / f"{sha}.json").write_text(json.dumps(src, indent=1, sort_keys=True))
        rec["path"] = str(p)
        self.records.append(rec)
        return rec

    def _with_pe(self, data, kind, trigger, **where):
        rec = self._save(data, kind, trigger, **where)
        for ckind, cbytes in carve_file(data):
            if cbytes != data:
                self._save(cbytes, ckind, trigger, **where)
            elif rec is not None:
                rec["kind"] = ckind
        return rec

    def save_region(self, data, trigger, base, block=None, tag=""):
        return self._with_pe(data, "region", trigger, address=hex(base), block=block)

    def save_section(self, data, trigger, name, va, block=None):
        return self._save(data, "section", trigger, section=name, address=hex(va), block=block)

    def save_image(self, data, trigger, base, block=None):
        return self._with_pe(data, "image", trigger, address=hex(base), block=block)

    def save_pe_candidate(self, data, trigger, base, block=None):
        if describe_pe(data) is None:
            return None
        return self._with_pe(data, "allocation", trigger, address=hex(base), block=block)

    def save_file(self, data, trigger, untrusted_path):
        rec = self._with_pe(data, "dropped-file", trigger)
        if rec is not None:
            rec["untrusted_path"] = untrusted_path
        return rec

    def save_buffer(self, data, trigger, address=None, block=None):
        return self._with_pe(data, "injected-buffer", trigger, address=address, block=block)
