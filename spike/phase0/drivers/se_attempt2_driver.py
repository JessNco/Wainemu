"""Second attempt at the standing test case with Speakeasy 2.1.x (Phase 0 spike, not product code).

Adds to se_testcase_driver.py:
  - full Unicorn speed: no per-instruction Python hook (Speakeasy counts instructions with one only
    when memory tracing, dynamic-code snapshots or an instruction limit are on; all are off here);
    progress is measured in basic blocks instead;
  - a dispatcher for direct `syscall` instructions (Windows 10 19045 numbering, matching the
    profile set below): each call is logged with number, name, arguments and the answer given;
    unknown numbers get STATUS_NOT_IMPLEMENTED and are listed;
  - deterministic `rdtsc`/`rdtscp` (Unicorn 2.1 has no hook for them and returns the host clock):
    every site found in the image before the run, and in each new block during it, gets a hook on
    the instruction after it that overwrites EDX:EAX with a counter; first runs of sites found
    late are counted as misses;
  - deterministic `cpuid`: answers come from a fresh Unicorn probe CPU with the hypervisor bit
    cleared; every leaf asked is logged;
  - read logs for the PEB, the TEB and KUSER_SHARED_DATA (offset, first PC, count);
  - checkpoints every 5 s to a file (blocks, PC, section, sections executed so far), so a run that
    is killed still says where it was.
Run only through contain.sh.

usage: python -I se_attempt2_driver.py <pe> <quarantine-dir> <tag> [seconds]
"""
import collections, hashlib, json, math, struct, sys, threading, time
from pathlib import Path

import capstone
import pefile
import speakeasy
import unicorn as U
from unicorn import x86_const as X
from speakeasy.config import SpeakeasyConfig

pe_path, qdir, tag = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
limit = int(sys.argv[4]) if len(sys.argv) > 4 else 560
qdir.mkdir(parents=True, exist_ok=True)
ckpt = open(qdir / f"{tag}.checkpoints.jsonl", "w")

pe = pefile.PE(pe_path, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode("latin-1"), base + s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
         bool(s.Characteristics & 0x20000000)) for s in pe.sections]


def sec_of(a):
    for name, va, size, _, _ in secs:
        if va <= a < va + size:
            return name
    return None


cfg = SpeakeasyConfig().model_dump(mode="json")
cfg["limits"].update(per_run_time=float(limit), api_calls=200000, instructions=0)
cfg["runs"]["exports"] = False
cfg["memory"].update(accesses=False, final_contents=False, freed_regions=False)
cfg["memory"]["dynamic_code_contents"]["enabled"] = False
cfg["code"]["coverage"] = False
cfg["system"]["os_ver"] = {"major": 10, "minor": 0, "build": 19045}
from speakeasy.engines import unicorn_eng as _ue
_ue_cls = next(c for c in vars(_ue).values() if isinstance(c, type) and hasattr(c, "_hook_cpuid"))
_ue_cls._hook_cpuid = lambda self, eng, ud: on_cpuid(self, eng, ud)   # bound late: on_cpuid is defined below
se = speakeasy.Speakeasy(config=cfg, auto_mount=False)
mod = se.load_module(pe_path)
uc = se.emu.emu_eng.emu                       # the Unicorn object Speakeasy drives
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# ---------------------------------------------------------------- rdtsc
tsc = {"value": 0x2_0000_0000, "fixed": 0, "armed": None, "late_sites": 0, "late_first_runs": 0}
rdtsc_sites = {}                                 # address -> times fixed


def on_rdtsc_site(_uc, addr, _size, _ud):
    tsc["armed"] = addr


def on_after_rdtsc(_uc, addr, _size, site):
    if tsc["armed"] != site:
        return
    tsc["armed"] = None
    tsc["value"] += 0x2400                       # fixed step per read
    uc.reg_write(X.UC_X86_REG_RAX, tsc["value"] & 0xFFFFFFFF)
    uc.reg_write(X.UC_X86_REG_RDX, tsc["value"] >> 32)
    tsc["fixed"] += 1
    rdtsc_sites[site] = rdtsc_sites.get(site, 0) + 1


def hook_rdtsc_site(addr, size):
    if addr in rdtsc_sites:
        return False
    rdtsc_sites[addr] = 0
    uc.hook_add(U.UC_HOOK_CODE, on_rdtsc_site, None, addr, addr)
    uc.hook_add(U.UC_HOOK_CODE, on_after_rdtsc, addr, addr + size, addr + size)
    return True


prescan = 0
for name, va, size, raw, is_exec in secs:
    if not is_exec or not raw:
        continue
    blob = se.mem_read(va, size)
    for pat in (b"\x0f\x31", b"\x0f\x01\xf9"):
        off = blob.find(pat)
        while off >= 0:
            prescan += hook_rdtsc_site(va + off, len(pat))
            off = blob.find(pat, off + 1)

# ---------------------------------------------------------------- blocks, first execution, late rdtsc
stats = {"blocks": 0}
seen_blocks = set()
first_exec = {}


def on_block(_uc, addr, size, _ud):
    stats["blocks"] += 1
    if addr in seen_blocks:
        return
    seen_blocks.add(addr)
    try:
        code = bytes(uc.mem_read(addr, size))
    except U.UcError:
        return
    for i in md.disasm(code, addr):
        if i.mnemonic in ("rdtsc", "rdtscp") and hook_rdtsc_site(i.address, i.size):
            tsc["late_sites"] += 1
            tsc["late_first_runs"] += 1          # this first run used the host clock


uc.hook_add(U.UC_HOOK_BLOCK, on_block)
exec_hooks = {}


def on_first_exec(_uc, addr, _size, name):
    if name not in first_exec:
        lo, sz = next((va, size) for n, va, size, _, _ in secs if n == name)
        blob = bytes(uc.mem_read(lo, sz))
        added = 0
        for pat in (b"\x0f\x31", b"\x0f\x01\xf9"):
            off = blob.find(pat)
            while off >= 0:
                added += hook_rdtsc_site(lo + off, len(pat))
                off = blob.find(pat, off + 1)
        tsc.setdefault("sites_hooked_at_first_exec", {})[name] = added
        first_exec[name] = {"pc": hex(addr), "blocks": stats["blocks"], "t": round(time.time() - t0, 1)}
        ckpt.write(json.dumps({"event": "first_exec", "section": name, **first_exec[name]}) + "\n")
        ckpt.flush()


for name, va, size, raw, _ in secs:
    if raw == 0 or name in (".rdata", ".data", ".rsrc"):
        exec_hooks[name] = uc.hook_add(U.UC_HOOK_CODE, on_first_exec, name, va, va + size - 1)

# ---------------------------------------------------------------- cpuid
cpuid_log = collections.OrderedDict()
probe = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
probe.mem_map(0x1000, 0x1000)
probe.mem_write(0x1000, b"\x0f\xa2")


def on_cpuid(_self, _uc_engine, _ud):
    leaf, sub = uc.reg_read(X.UC_X86_REG_RAX) & 0xFFFFFFFF, uc.reg_read(X.UC_X86_REG_RCX) & 0xFFFFFFFF
    probe.reg_write(X.UC_X86_REG_RAX, leaf)
    probe.reg_write(X.UC_X86_REG_RCX, sub)
    probe.emu_start(0x1000, 0x1002)
    a, b, c, d = (probe.reg_read(r) & 0xFFFFFFFF for r in (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX,
                                                           X.UC_X86_REG_RCX, X.UC_X86_REG_RDX))
    if leaf == 1:
        c &= ~(1 << 31)                          # no hypervisor present
    if 0x40000000 <= leaf <= 0x400000FF:
        a = b = c = d = 0                        # no hypervisor vendor leaves
    for r, v in zip((X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX), (a, b, c, d)):
        uc.reg_write(r, v)
    k = f"{leaf:#x}/{sub:#x}"
    e = cpuid_log.setdefault(k, {"count": 0, "first_pc": hex(uc.reg_read(X.UC_X86_REG_RIP)),
                                 "answer": [hex(a), hex(b), hex(c), hex(d)]})
    e["count"] += 1
    return 1                                     # skip Unicorn's own cpuid


# Speakeasy's engine already owns the cpuid hook (it clears the hypervisor bit of leaf 1 and lets
# Unicorn answer the rest); it was replaced by on_cpuid before the engine was built, see top.

# ---------------------------------------------------------------- direct syscalls (Windows 10 19045 x64)
NAMES = {0x0F: "NtClose", 0x16: "NtQueryInformationProcess-old?", 0x19: "NtQueryInformationProcess",
         0x0D: "NtSetInformationThread", 0x36: "NtQuerySystemInformation", 0x18: "NtAllocateVirtualMemory",
         0x50: "NtProtectVirtualMemory", 0x23: "NtQueryVirtualMemory", 0x3F: "NtReadVirtualMemory",
         0x3A: "NtWriteVirtualMemory", 0x33: "NtOpenFile", 0x4A: "NtCreateSection", 0x28: "NtMapViewOfSection",
         0x2A: "NtUnmapViewOfSection", 0x25: "NtQueryInformationThread", 0x2C: "NtTerminateProcess",
         0x43: "NtContinue", 0x1E: "NtFreeVirtualMemory", 0x55: "NtCreateFile", 0x06: "NtReadFile",
         0x08: "NtWriteFile", 0x11: "NtQueryInformationFile", 0x1A: "NtSetInformationFile"}
syscalls, unimplemented = [], collections.Counter()
STATUS_SUCCESS, NOT_IMPL, INVALID_HANDLE, PORT_NOT_SET = 0, 0xC0000002, 0xC0000008, 0xC0000353


def rd(reg):
    return uc.reg_read(reg)


def stack_arg(i):                                # 5th argument onwards
    return struct.unpack("<Q", bytes(uc.mem_read(rd(X.UC_X86_REG_RSP) + 0x28 + 8 * (i - 4), 8)))[0]


def write_out(ptr, data):
    if ptr:
        uc.mem_write(ptr, data)


def on_syscall(_emu):
    num = rd(X.UC_X86_REG_RAX) & 0xFFFF
    a = [rd(X.UC_X86_REG_R10), rd(X.UC_X86_REG_RDX), rd(X.UC_X86_REG_R8), rd(X.UC_X86_REG_R9)]
    name = NAMES.get(num, f"#{num:#x}")
    ans, note = NOT_IMPL, ""
    try:
        if name == "NtClose":
            ans = INVALID_HANDLE if a[0] in (0, 0x1234) or a[0] > 0xFFFF else STATUS_SUCCESS
        elif name == "NtQueryInformationProcess":
            cls, out, ln, retlen = a[1], a[2], a[3], stack_arg(4)
            if cls == 7:                                     # ProcessDebugPort
                write_out(out, b"\0" * min(ln, 8)); ans, note = STATUS_SUCCESS, "DebugPort=0"
            elif cls == 0x1E:                                # ProcessDebugObjectHandle
                write_out(out, b"\0" * min(ln, 8)); ans, note = PORT_NOT_SET, "no debug object"
            elif cls == 0x1F:                                # ProcessDebugFlags
                write_out(out, struct.pack("<I", 1)); ans, note = STATUS_SUCCESS, "NoDebugInherit=1"
            else:
                note = f"class {cls:#x} not implemented"
            if ans == STATUS_SUCCESS and retlen:
                write_out(retlen, struct.pack("<I", min(ln, 8)))
        elif name == "NtSetInformationThread":
            ans, note = (STATUS_SUCCESS, "ThreadHideFromDebugger accepted") if a[1] == 0x11 else (NOT_IMPL, f"class {a[1]:#x}")
        elif name == "NtQuerySystemInformation":
            if a[0] == 0x23:                                 # SystemKernelDebuggerInformation
                write_out(a[1], b"\x00\x01"); ans, note = STATUS_SUCCESS, "KdDebuggerEnabled=0 NotPresent=1"
            else:
                note = f"class {a[0]:#x} not implemented"
        elif name == "NtQueryInformationThread" and a[1] == 0x11:
            write_out(a[2], b"\0"); ans, note = STATUS_SUCCESS, "not hidden"
        elif name == "NtProtectVirtualMemory":
            pbase, psize = struct.unpack("<QQ", bytes(uc.mem_read(a[1], 8)) + bytes(uc.mem_read(a[2], 8)))
            perm = {0x02: U.UC_PROT_READ, 0x04: U.UC_PROT_READ | U.UC_PROT_WRITE,
                    0x20: U.UC_PROT_READ | U.UC_PROT_EXEC, 0x40: U.UC_PROT_ALL}.get(a[3], U.UC_PROT_ALL)
            lo, hi = pbase & ~0xFFF, (pbase + psize + 0xFFF) & ~0xFFF
            uc.mem_protect(lo, hi - lo, perm)
            write_out(stack_arg(4), struct.pack("<I", 0x40)); ans = STATUS_SUCCESS
            note = f"{lo:#x}+{hi - lo:#x} -> {a[3]:#x}"
        elif name == "NtTerminateProcess":
            ans, note = STATUS_SUCCESS, "process asked to end"
            se.emu.emu_eng.stop()
    except Exception as e:                                   # noqa: BLE001
        ans, note = 0xC0000005, f"driver error {type(e).__name__}"
    if ans == NOT_IMPL:
        unimplemented[name] += 1
    if len(syscalls) < 500:
        syscalls.append({"n": hex(num), "name": name, "args": [hex(x) for x in a], "pc": hex(rd(X.UC_X86_REG_RIP)),
                         "section": sec_of(rd(X.UC_X86_REG_RIP)), "answer": hex(ans), "note": note})
    uc.reg_write(X.UC_X86_REG_RAX, ans)


se.add_syscall_instruction_hook(on_syscall)

# Finding: Speakeasy 2.1.0's HttpSendRequest handler reads the DWORD arguments dwHeadersLength and
# dwOptionalLength as full 64-bit stack slots; with garbage in the upper half it tries to read
# gigabytes and dies with MemoryError. Mask them to 32 bits before the handler runs.
http_bodies = []


def on_http_send(emu, name, func, argv):
    argv[2] &= 0xFFFFFFFF
    argv[4] &= 0xFFFFFFFF
    if argv[3] and argv[4]:
        try:
            body = se.mem_read(argv[3], min(argv[4], 4096))
            http_bodies.append({"api": name, "length": argv[4], "sha256": hashlib.sha256(body).hexdigest(),
                                "first_bytes_hex": body[:64].hex()})
        except Exception:                                    # noqa: BLE001
            pass
    return func(argv)


se.add_api_hook(on_http_send, "wininet", "HttpSendRequestA")
se.add_api_hook(on_http_send, "wininet", "HttpSendRequestW")

# ---------------------------------------------------------------- PEB / TEB / KUSER_SHARED_DATA reads
reads = collections.defaultdict(lambda: {"count": 0})


def watch(name, lo, size):
    def cb(_uc, _access, addr, sz, _value, _ud):
        e = reads[f"{name}+{addr - lo:#x}"]
        if e["count"] == 0:
            e["first_pc"] = hex(uc.reg_read(X.UC_X86_REG_RIP))
            e["size"] = sz
            try:
                e["value"] = bytes(uc.mem_read(addr, sz)).hex()
            except U.UcError:
                pass
        e["count"] += 1
    uc.hook_add(U.UC_HOOK_MEM_READ, cb, None, lo, lo + size - 1)


# Speakeasy's x64 TEB is at 0x7ffde000 (gs base) and the PEB at 0x7ffdf000 (what gs:[0x60] holds).
watch("TEB", 0x7FFDE000, 0x1000)
watch("PEB", 0x7FFDF000, 0x1000)
watch("KUSER_SHARED_DATA", 0x7FFE0000, 0x1000)

# ---------------------------------------------------------------- checkpoints
t0 = time.time()
done = threading.Event()


def sampler():
    while not done.wait(5):
        try:
            pc = uc.reg_read(X.UC_X86_REG_RIP)
        except Exception:                                    # noqa: BLE001
            continue
        ckpt.write(json.dumps({"t": round(time.time() - t0, 1), "blocks": stats["blocks"], "pc": hex(pc),
                               "section": sec_of(pc), "executed": sorted(first_exec), "syscalls": len(syscalls),
                               "rdtsc_fixed": tsc["fixed"], "cpuid": sum(v["count"] for v in cpuid_log.values())}) + "\n")
        ckpt.flush()


threading.Thread(target=sampler, daemon=True).start()
se.run_module(mod)
done.set()

# ---------------------------------------------------------------- report
rep = json.loads(se.get_json_report())
run = rep["runs"][0] if rep.get("runs") else {}
out = {"tag": tag, "seconds": round(time.time() - t0, 1), "stop": run.get("error"), "blocks": stats["blocks"],
       "distinct_blocks": len(seen_blocks), "first_exec": first_exec,
       "apis": [e["api_name"] for e in run.get("events", []) if e["event"] == "api"][:300],
       "api_events": [{"pc": e["pos"]["pc"], "api": e["api_name"],
                       "args": [str(x.get("display", x.get("value")))[:200] for x in e.get("args", [])],
                       "ret": str(e.get("return_value", e.get("ret_val")))[:60]}
                      for e in run.get("events", []) if e["event"] == "api"][:3000],
       "other_events": [{k: (str(v)[:300] if k != "pos" else v.get("pc")) for k, v in e.items() if k not in ("data_ref", "buffer")}
                        for e in run.get("events", []) if e["event"] != "api"][:2000],
       "http_bodies": http_bodies,
       "syscalls": syscalls, "syscalls_unimplemented": dict(unimplemented),
       "cpuid": cpuid_log, "rdtsc": {**tsc, "sites_hooked_before_run": prescan, "sites_used": sum(1 for v in rdtsc_sites.values() if v)},
       "reads": dict(sorted(reads.items(), key=lambda kv: -kv[1]["count"])[:60]), "sections": []}
pc = int(run["error"]["pc"], 16) if run.get("error") and run["error"].get("pc") else uc.reg_read(X.UC_X86_REG_RIP)
out["stop_pc"], out["stop_pc_section"] = hex(pc), sec_of(pc)
for name, va, size, raw, _ in secs:
    b = se.mem_read(va, size)
    cnt = collections.Counter(b)
    ent = -sum(c / len(b) * math.log2(c / len(b)) for c in cnt.values()) if b else 0
    sha = hashlib.sha256(b).hexdigest()
    if raw == 0 and any(b):
        (qdir / sha).write_bytes(b)
    out["sections"].append({"name": name, "entropy": round(ent, 2), "nonzero": round(1 - cnt.get(0, 0) / max(len(b), 1), 3),
                            "sha256": sha})
(qdir / f"{tag}.result.json").write_text(json.dumps(out, indent=1))
print(json.dumps({k: v for k, v in out.items() if k not in ("reads", "syscalls", "apis")}, indent=1)[:20000])
