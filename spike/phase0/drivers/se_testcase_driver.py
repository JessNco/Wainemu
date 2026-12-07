"""Speakeasy 2.x driver for the standing test case: how far does the protector get?

Records, per memory-only section of the image, the first write, the number of writes, and whether
code there ever ran; at the end (budget or exit) it reports each section's entropy and non-zero
share, the stop reason and the PC with the section it lies in, and saves each section's final
bytes to the quarantine dir under their SHA-256. Run only through contain.sh.

usage: python -I se_testcase_driver.py <pe> <quarantine-dir> [seconds] [--watch-writes] [--insns=N]
(--watch-writes adds a Python callback per write into the memory-only sections: slow.)
"""
import collections, hashlib, json, math, sys
from pathlib import Path

import pefile
import speakeasy
from speakeasy.config import SpeakeasyConfig

pe_path, qdir = sys.argv[1], Path(sys.argv[2])
limit = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 540
watch = "--watch-writes" in sys.argv
insn_budget = next((int(a.split("=", 1)[1]) for a in sys.argv if a.startswith("--insns=")), 0)
qdir.mkdir(parents=True, exist_ok=True)

pe = pefile.PE(pe_path, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode("latin-1"), base + s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData)
        for s in pe.sections]

cfg = SpeakeasyConfig().model_dump(mode="json")
cfg["limits"].update(per_run_time=float(limit), api_calls=200000, instructions=insn_budget)
cfg["runs"]["exports"] = False
cfg["memory"].update(accesses=False, final_contents=False, freed_regions=False)
cfg["code"]["coverage"] = False
se = speakeasy.Speakeasy(config=cfg, auto_mount=False)

writes = collections.Counter()
first_write = {}
ran = {}


def sec_of(addr):
    for name, va, size, _ in secs:
        if va <= addr < va + size:
            return name
    return None


def on_write(emu, access, addr, size, value, ctx=None):
    name = sec_of(addr)
    writes[name] += 1
    if name not in first_write:
        first_write[name] = hex(emu.get_pc())
    return True


def on_dyn(emu, mm):
    name = sec_of(emu.get_pc())
    ran.setdefault(name or f"{mm.get_base():#x}:{mm.get_tag()}", hex(emu.get_pc()))


for name, va, size, raw in secs:
    if raw == 0 and watch:                         # memory-only sections: the ones to watch
        se.add_mem_write_hook(on_write, begin=va, end=va + size - 1)
se.add_dyn_code_hook(on_dyn)

syscalls, interrupts = [], collections.Counter()


def on_syscall(emu):
    # a direct `syscall` instruction in the program itself: Speakeasy does not dispatch these
    if len(syscalls) < 200:
        syscalls.append({"pc": hex(emu.get_pc()), "eax": hex(emu.reg_read("rax") & 0xFFFFFFFF),
                         "section": sec_of(emu.get_pc())})


def on_interrupt(emu, number):
    interrupts[number] += 1


se.add_syscall_instruction_hook(on_syscall)
se.add_interrupt_hook(on_interrupt)

mod = se.load_module(pe_path)
se.run_module(mod)

rep = json.loads(se.get_json_report())
run = rep["runs"][0] if rep.get("runs") else {}
out = {"stop": run.get("error"), "insns": run.get("instruction_count"),
       "apis": [e["api_name"] for e in run.get("events", []) if e["event"] == "api"][:400],
       "writes_to_memory_only_sections": dict(writes), "first_write_pc": first_write,
       "dynamic_code_first_run": ran, "direct_syscalls": syscalls, "interrupts": dict(interrupts),
       "sections": []}
pc = int(run["error"]["pc"], 16) if run.get("error") and run["error"].get("pc") else None
out["stop_pc_section"] = sec_of(pc) if pc else None
for name, va, size, raw in secs:
    try:
        b = se.mem_read(va, size)
    except Exception as e:                         # noqa: BLE001
        out["sections"].append({"name": name, "error": str(e)})
        continue
    cnt = collections.Counter(b)
    ent = -sum(c / len(b) * math.log2(c / len(b)) for c in cnt.values()) if b else 0
    sha = hashlib.sha256(b).hexdigest()
    if raw == 0 and any(b):
        (qdir / sha).write_bytes(b)
    out["sections"].append({"name": name, "size": size, "entropy": round(ent, 2),
                            "nonzero": round(1 - cnt.get(0, 0) / max(len(b), 1), 3), "sha256": sha})
print(json.dumps(out, indent=1)[:60000])
