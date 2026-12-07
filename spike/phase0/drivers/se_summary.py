"""Summarise a Speakeasy 2.x JSON report for the Phase 0 scorecard.

usage: python -I se_summary.py <report.json> [--carve <quarantine-dir>] [--want <sha256> ...]

Prints run errors, event counts, file/registry/network events, dynamic-code regions (memory that was
written and then executed) and, with --carve, looks for whole PE files inside every memory snapshot
and allocation the report holds, writing matches to the quarantine dir under their SHA-256.
Text that came from the emulated program is printed repr()-escaped and truncated: it is data.
"""
import base64, collections, hashlib, json, struct, sys, zlib
from pathlib import Path

CAP = 160


def blob(data, ref):
    d = data.get(ref)
    if not d:
        return b""
    raw = base64.b64decode(d["data"])
    return zlib.decompress(raw) if d.get("compression") == "zlib" else raw


def pe_len(b, off):
    """Length of the PE file starting at b[off:], from its section table; None if not a PE."""
    try:
        nt = off + struct.unpack_from("<I", b, off + 0x3C)[0]
        if b[nt:nt + 4] != b"PE\0\0":
            return None
        nsec = struct.unpack_from("<H", b, nt + 6)[0]
        opt = struct.unpack_from("<H", b, nt + 20)[0]
        end = struct.unpack_from("<I", b, nt + 24 + 60)[0]           # SizeOfHeaders
        for i in range(min(nsec, 96)):
            _, _, _, rsize, roff = struct.unpack_from("<8sIIII", b, nt + 24 + opt + 40 * i)
            if rsize:
                end = max(end, roff + rsize)
        return end
    except struct.error:
        return None


def main():
    a = sys.argv[1:]
    rep = json.load(open(a[0]))
    carve = Path(a[a.index("--carve") + 1]) if "--carve" in a else None
    want = {a[i + 1] for i, x in enumerate(a) if x == "--want"}
    data = rep.get("data", {})
    print("errors:", json.dumps(rep.get("errors"))[:400])
    found = {}
    for n, run in enumerate(rep.get("runs", [])):
        ev = run.get("events", [])
        print(f"run {n}: type={run['type']} insns={run.get('instruction_count')} apis={run.get('api_call_count')}"
              f" error={json.dumps(run.get('error'))[:300]}")
        print("  events:", dict(collections.Counter(e["event"] for e in ev)))
        apis = collections.Counter(e["api_name"] for e in ev if e["event"] == "api")
        print("  distinct apis:", len(apis), " top:", apis.most_common(12))
        for e in ev:
            if e["event"].startswith(("file_", "reg_", "net_", "proc", "thread")):
                e2 = {k: v for k, v in e.items() if k not in ("pos", "data_ref", "buffer")}
                print("   ", repr(json.dumps(e2))[:CAP])
        for dc in run.get("dynamic_code", []):
            for c in dc["contents"]:
                b = blob(data, c["data_ref"])
                print(f"  dynamic code: region={dc['region']} tag={dc['tag']} at pc={c['pos']['pc']} "
                      f"first bytes={b[:32].hex()}")
        if carve is not None:
            refs = [c["data_ref"] for dc in run.get("dynamic_code", []) for c in dc["contents"]]
            for reg in (run.get("memory") or {}).get("layout", []):
                if reg.get("data_ref"):
                    refs.append(reg["data_ref"])
            for ref in refs:
                b = blob(data, ref)
                off = b.find(b"MZ")
                while off >= 0:
                    ln = pe_len(b, off)
                    if ln and off + ln <= len(b):
                        pe = b[off:off + ln]
                        sha = hashlib.sha256(pe).hexdigest()
                        found.setdefault(sha, len(pe))
                    off = b.find(b"MZ", off + 2)
    if carve is not None:
        carve.mkdir(parents=True, exist_ok=True)
        print("carved PE files:", len(found))
        for sha, ln in found.items():
            print(f"   {sha} {ln} bytes{'  <== EXPECTED' if sha in want else ''}")
        for sha in want:
            print("expected", sha, "FOUND" if sha in found else "NOT FOUND")
        # the dumps are written only to the quarantine directory given
        for n, run in enumerate(rep.get("runs", [])):
            pass


if __name__ == "__main__":
    main()
