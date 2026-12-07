"""Speakeasy 2.x library driver: emulate a PE and dump heap/virtual allocations that hold a PE file
at the moment the program first makes memory executable, before it can wipe them.

This is the Phase 4 "dump trigger" idea in about forty lines, to test whether the engine's hooks
are enough to build it. Run only through contain.sh.

usage: python -I se_dump_driver.py <pe> <quarantine-dir> [max-seconds]
"""
import hashlib, json, struct, sys
from pathlib import Path

import speakeasy
from speakeasy.config import SpeakeasyConfig

pe_path, qdir = sys.argv[1], Path(sys.argv[2])
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 300
qdir.mkdir(parents=True, exist_ok=True)

cfg = SpeakeasyConfig().model_dump(mode="json")
cfg["limits"].update(per_run_time=float(limit), api_calls=200000)
cfg["runs"]["exports"] = False
cfg["memory"].update(accesses=False, final_contents=False, freed_regions=False)
cfg["code"]["coverage"] = False
se = speakeasy.Speakeasy(config=cfg, auto_mount=False)
allocs = {}            # base -> requested size
dumped = {}            # sha256 -> (source, size)


def save(src, data):
    if data[:2] != b"MZ" or len(data) < 0x200:
        return
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt + 4 > len(data) or data[nt:nt + 4] != b"PE\0\0":
        return
    sha = hashlib.sha256(data).hexdigest()
    if sha not in dumped:
        (qdir / sha).write_bytes(data)
        dumped[sha] = (src, len(data))


def scan(reason):
    for base, size in list(allocs.items()):
        try:
            save(f"{reason}: alloc {base:#x}+{size:#x}", se.mem_read(base, size))
        except Exception:
            pass


def on_alloc(emu, name, func, argv):
    ret = func(argv)
    size = argv[2] if "HeapAlloc" in name else argv[1]
    if ret and 0 < size < (512 << 20):
        allocs[ret] = size
    return ret


def on_free(emu, name, func, argv):
    base = argv[2] if "HeapFree" in name else argv[0]
    scan(f"before {name}")
    allocs.pop(base, None)
    return func(argv)


def on_protect(emu, name, func, argv):
    if argv[2] & 0xF0:                      # any PAGE_EXECUTE_* value
        scan(f"before {name}(exec)")
    return func(argv)


se.add_api_hook(on_alloc, "kernel32", "HeapAlloc")
se.add_api_hook(on_alloc, "ntdll", "RtlAllocateHeap")
se.add_api_hook(on_alloc, "kernel32", "VirtualAlloc")
se.add_api_hook(on_free, "kernel32", "HeapFree")
se.add_api_hook(on_free, "ntdll", "RtlFreeHeap")
se.add_api_hook(on_protect, "kernel32", "VirtualProtect")
mod = se.load_module(pe_path)
se.run_module(mod)
scan("end of run")
rep = json.loads(se.get_json_report())
runs = rep.get("runs", [])
print(json.dumps({"runs": [{"type": r["type"], "insns": r.get("instruction_count"), "apis": r.get("api_call_count"),
                            "error": r.get("error")} for r in runs],
                  "dumped": {k: v for k, v in dumped.items()}}, indent=1)[:20000])
