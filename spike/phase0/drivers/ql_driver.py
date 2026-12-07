"""Qiling 1.4.x driver for the Phase 0 runs. Run only through contain.sh.

usage: python -I ql_driver.py <pe> <rootfs> <quarantine-or-out-dir> [seconds] [--dump-heap]

Runs the PE with Qiling's Windows layer, counts the API calls it logs, records the APIs it reports
as not implemented, and with --dump-heap saves any PE file found in heap or virtual allocations
when the program frees them or makes memory executable (the same trigger as se_dump_driver.py).
"""
import collections, hashlib, json, logging, re, struct, sys, time
from pathlib import Path

from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_INTERCEPT
from qiling.loader import pe as ql_pe

# Finding: Qiling 1.4.6 assumes every DLL has an import directory; Wine's ntdll.dll has none and
# the loader dies with AttributeError. Skip import processing for such a DLL.
_orig_init_imports = ql_pe.QlLoaderPE.init_imports
def _init_imports(self, pe, is_driver):
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return
    return _orig_init_imports(self, pe, is_driver)
ql_pe.QlLoaderPE.init_imports = _init_imports

pe_path, rootfs, outdir = sys.argv[1], sys.argv[2], Path(sys.argv[3])
limit = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4].isdigit() else 540
dump = "--dump-heap" in sys.argv
outdir.mkdir(parents=True, exist_ok=True)

missing = collections.Counter()
calls = []


class Catch(logging.Handler):
    def emit(self, rec):
        m = rec.getMessage()
        hit = re.search(r"api (\S+) \((\S+)\) is not implemented", m)
        if hit:
            missing[f"{hit.group(2)}.{hit.group(1)}"] += 1
        elif len(calls) < 5000 and re.match(r"\w+\(.*\)", m):
            calls.append(m[:200])


ql = Qiling([pe_path], rootfs, verbose=QL_VERBOSE.DEFAULT)
ql.log.addHandler(Catch())
allocs, dumped = {}, {}


def save(src, data):
    if data[:2] != b"MZ" or len(data) < 0x200:
        return
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt + 4 <= len(data) and data[nt:nt + 4] == b"PE\0\0":
        sha = hashlib.sha256(data).hexdigest()
        if sha not in dumped:
            (outdir / sha).write_bytes(data)
            dumped[sha] = [src, len(data)]


def scan(why):
    for b, n in list(allocs.items()):
        try:
            save(f"{why}: {b:#x}+{n:#x}", bytes(ql.mem.read(b, n)))
        except Exception:                                    # noqa: BLE001
            pass


def heapalloc_exit(ql, address, params, retval):
    n = params.get("dwBytes") or params.get("Size") or params.get("dwSize")
    if retval and n:
        allocs[retval] = n


def heapfree_enter(ql, address, params):
    scan("before free")
    allocs.pop(params.get("lpMem") or params.get("BaseAddress") or 0, None)


def protect_enter(ql, address, params):
    if (params.get("flNewProtect") or 0) & 0xF0:
        scan("before VirtualProtect(exec)")


if dump:
    for api in ("HeapAlloc", "RtlAllocateHeap", "VirtualAlloc"):
        ql.os.set_api(api, heapalloc_exit, QL_INTERCEPT.EXIT)
    for api in ("HeapFree", "RtlFreeHeap"):
        ql.os.set_api(api, heapfree_enter, QL_INTERCEPT.ENTER)
    ql.os.set_api("VirtualProtect", protect_enter, QL_INTERCEPT.ENTER)

t0 = time.time()
err = None
try:
    ql.run(timeout=limit * 1_000_000)
except Exception as e:                                       # noqa: BLE001
    err = f"{type(e).__name__}: {e}"[:500]
if dump:
    scan("end of run")
pc = ql.arch.regs.arch_pc
print(json.dumps({"error": err, "seconds": round(time.time() - t0, 1), "pc": hex(pc),
                  "pc_region": (ql.mem.get_mapinfo() and [m[3] for m in ql.mem.get_mapinfo() if m[0] <= pc < m[1]]),
                  "missing_apis": dict(missing), "api_log_lines": len(calls), "last_calls": calls[-25:],
                  "dumped": dumped}, indent=1)[:40000])
