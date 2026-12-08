"""One emulation session: Speakeasy driven with Wainemu's hooks, budgets and collectors.

This module runs only inside the containment namespace (see `wainemu.inner`). It never executes
a sample's code on the real CPU: the code is interpreted by Unicorn inside Speakeasy.

Lessons from the Phase 0 evaluation that are built in here:
- No per-instruction Python callback: Speakeasy's instruction limit, memory tracing, coverage and
  dynamic-code snapshots (each of which adds one) stay off. The budget is counted in basic blocks
  by one block hook, which also finds new code.
- `rdtsc`/`rdtscp` and `cpuid` give deterministic answers from the machine profile.
- 32-bit API arguments are masked to 32 bits before Speakeasy's handlers see them.
- Direct `syscall` instructions are dispatched to Speakeasy's ntdll handlers, and every number
  that is not implemented is logged and listed as a limitation.
- Heap and virtual allocations holding a program are saved before they are freed.
"""
from __future__ import annotations

import collections
import hashlib
import io
import json
import math
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import capstone
import pefile
import speakeasy
import unicorn as U
from unicorn import x86_const as X

from . import dumps as dumpmod
from . import profile as profmod
from . import syscalls
from .netscript import NetScript

ENGINE_VERSION = "speakeasy-emulator " + getattr(speakeasy, "__version__", "2.1.0")
IMAGE_SCN_MEM_EXECUTE = 0x20000000
NOT_IMPLEMENTED = 0xC0000002


class Unsupported(Exception):
    """The input is not something this build emulates (for example a 32-bit program)."""


@dataclass
class Budget:
    max_blocks: int = 1_000_000_000
    max_seconds: float = 540.0
    api_loop_calls: int = 5000
    max_api_calls: int = 3_000_000
    max_trace_events: int = 2_000_000
    max_dump_bytes: int = 512 * 1024 * 1024
    quantum_blocks: int = 100_000                     # a thread runs at most this many blocks before the next one
    drift_blocks: int = 100_000                       # the simulated clock moves 1 ms every this many blocks


@dataclass
class DumpTriggers:
    apis: list = field(default_factory=list)          # e.g. ["kernel32.VirtualProtect"]: dump at first call
    at_blocks: list = field(default_factory=list)     # dump image and dynamic regions at these block counts
    section_check_every: int = 1 << 21                # blocks between checks for a section becoming non-empty


# --------------------------------------------------------------------------- helpers
def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return round(-sum(v / n * math.log2(v / n) for v in c.values()), 3)


class Session:
    def __init__(self, sample: Path, out_dir: Path, quarantine: Path, prof: dict, netscript: NetScript,
                 budget: Budget, triggers: DumpTriggers, override: dict | None = None):
        self.sample_path = Path(sample)
        self.data = self.sample_path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.out = Path(out_dir)
        self.prof = prof
        self.net = netscript
        self.budget = budget
        self.triggers = triggers
        self.override = override or {}
        self.quarantine = dumpmod.Quarantine(Path(quarantine), self.sha256, budget.max_dump_bytes)
        self.limitations = collections.OrderedDict()   # key -> dict
        self.stats = {"blocks": 0, "distinct_blocks": 0}
        self.stop = None                               # why the run ended, set by us or read from the engine
        self.first_exec = collections.OrderedDict()    # section or region -> info
        self.cpuid_log = collections.OrderedDict()
        self.reads = collections.OrderedDict()
        self.tsc = {"value": prof["timing"]["tsc_start"], "reads": 0, "late_sites": 0, "late_first_runs": 0}
        self.rdtsc_sites = {}
        self.syscall_log = []
        self.syscall_counts = collections.Counter()
        self.http_log = []                             # scripted HTTP exchanges
        self.tcp_log = []
        self.inject_log = []
        self.api_overrides_hit = collections.Counter()
        self.ui_answers = collections.Counter()
        self._seen = set()
        self.deferred_unhooks = []
        self.reply_reads = []
        self._t0 = None
        self._stopping = False
        self.sched = None
        self.ip_names = {}                             # address -> names that resolved to it
        self.budget_quantum = budget.quantum_blocks
        self.budget_drift = budget.drift_blocks
        self._parse_pe()

    # ------------------------------------------------------------------ limitations
    def limit(self, kind: str, detail: str = "", untrusted: str | None = None, **extra):
        key = (kind, detail, untrusted)
        e = self.limitations.get(key)
        if e is None:
            e = {"kind": kind, "detail": detail, "count": 0}
            if untrusted is not None:
                e["untrusted_detail"] = untrusted
            e.update(extra)
            self.limitations[key] = e
        e["count"] += 1
        return e

    # ------------------------------------------------------------------ PE
    def _parse_pe(self):
        try:
            pe = pefile.PE(data=self.data, fast_load=True)
        except pefile.PEFormatError as e:
            raise Unsupported(f"not a PE file: {e}") from None
        if pe.FILE_HEADER.Machine != 0x8664:
            raise Unsupported(f"machine {pe.FILE_HEADER.Machine:#x} is not x64; this build emulates 64-bit programs only")
        if pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress:
            raise Unsupported(".NET assemblies are not emulated")
        self.pe = pe
        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.image_size = pe.OPTIONAL_HEADER.SizeOfImage
        self.entry = self.image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.sections = []
        for s in pe.sections:
            name = s.Name.rstrip(b"\0").decode("latin-1")
            self.sections.append({"name": name, "va": self.image_base + s.VirtualAddress,
                                  "size": max(s.Misc_VirtualSize, s.SizeOfRawData), "raw": s.SizeOfRawData,
                                  "exec": bool(s.Characteristics & IMAGE_SCN_MEM_EXECUTE),
                                  "file_entropy": entropy(s.get_data()) if s.SizeOfRawData else 0.0})

    def section_of(self, addr: int):
        for s in self.sections:
            if s["va"] <= addr < s["va"] + s["size"]:
                return s
        return None

    # ------------------------------------------------------------------ setup
    def _build(self):
        vfs = self.out / "vfs"
        cfg = profmod.speakeasy_config(self.prof, vfs, self.net)
        cfg["limits"].update(per_run_time=float(self.budget.max_seconds), total_time=float(self.budget.max_seconds),
                             api_calls=self.budget.max_api_calls, api_loop_calls=self.budget.api_loop_calls,
                             instructions=0)
        cfg["runs"]["exports"] = False
        cfg["memory"].update(accesses=False, final_contents=False, freed_regions=False, strings=True)
        cfg["memory"]["dynamic_code_contents"]["enabled"] = False
        cfg["code"]["coverage"] = False
        self.speakeasy_config = cfg
        self._patch_engine_classes()
        from . import fakesecrets
        fakesecrets.install_dpapi(self.prof)   # the profile's invented data protection secret
        self.se = speakeasy.Speakeasy(config=cfg, auto_mount=False)
        name = self.prof.get("sample_file_name", "setup.exe")
        self.module = self.se.load_module(data=self.data, filename=name)
        self.emu = self.se.emu
        self.uc = self.emu.emu_eng.emu
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self._install_hooks()

    # ------------------------------------------------------------------ engine class patches
    def _patch_engine_classes(self):
        """Patches that must be in place before Speakeasy builds its objects (one session per process)."""
        from speakeasy.engines import unicorn_eng
        from speakeasy.windows import netman
        from . import sehfix
        sehfix.install()
        sess = self
        eng_cls = next(c for c in vars(unicorn_eng).values() if isinstance(c, type) and hasattr(c, "_hook_cpuid"))
        eng_cls._hook_cpuid = lambda self_, uc_engine, ud: sess._on_cpuid()

        orig_get_address = netman.NetworkManager.get_address

        def get_address(self_, domain):
            ip = sess.net.resolve(domain)
            ip = ip if ip else orig_get_address(self_, domain)
            if ip:
                names = sess.ip_names.setdefault(ip, [])
                if domain.lower() not in names:
                    names.append(domain.lower())
            return ip
        netman.NetworkManager.get_address = get_address

        def get_response(self_):
            if self_.response is None:
                path = self_.objname.path or "/"
                if self_.objname.query:
                    path += "?" + self_.objname.query
                idx, status, headers, body = sess.net.http_reply(self_.verb.upper(), self_.get_server(), self_.get_port(), path)
                self_.response = io.BytesIO(body)
                self_._wainemu_status = status
                self_._wainemu_headers = headers
                sess.http_log.append({"method": self_.verb.upper(), "host": self_.get_server(), "port": self_.get_port(),
                                      "path": path, "rule": idx, "status": status, "reply": body})
                if idx is None:
                    sess.limit("network_unscripted", "an HTTP request matched no rule of the network script; it got 404")
            return self_.response
        netman.WininetRequest.get_response = get_response

        def get_response_headers(self_):
            self_.get_response()
            status = getattr(self_, "_wainemu_status", 200)
            reason = {200: "OK", 404: "Not Found", 403: "Forbidden", 500: "Internal Server Error"}.get(status, "OK")
            hdrs = [f"HTTP/1.1 {status} {reason}", f"Content-Length: {len(self_.response.getvalue())}"]
            hdrs += [f"{k}: {v}" for k, v in getattr(self_, "_wainemu_headers", {}).items()]
            return hdrs
        netman.WininetRequest.get_response_headers = get_response_headers

        orig_connect = netman.NetworkManager.connect

        def connect(self_, sock, host, port):
            orig_connect(self_, sock, host, port)
            idx, replies = sess.net.tcp_replies(host, port, sess.ip_names.get(host, ()))
            sock.curr_packet = io.BytesIO(b"".join(replies))
            sock._wn_rule = sess.net.tcp_rules[idx] if idx is not None else None
            sess.tcp_log.append({"host": host, "port": port, "rule": idx})
            # A connection with no tcp rule may still be an HTTP exchange answered from the http rules
            # (wainemu.winsock); what it sends decides whether it is unscripted.
        netman.NetworkManager.connect = connect

    # ------------------------------------------------------------------ hooks
    def _install_hooks(self):
        se, uc = self.se, self.uc
        self._patch_api_dispatch()
        uc.hook_add(U.UC_HOOK_BLOCK, self._on_block)
        self._next_event = 0
        self._schedule()
        # rdtsc sites present in the file's executable sections
        for s in self.sections:
            if s["raw"] and s["exec"]:
                self._scan_rdtsc(s["va"], bytes(self.se.mem_read(s["va"], s["size"])))
        self.prescan_sites = len(self.rdtsc_sites)
        se.add_syscall_instruction_hook(self._on_syscall)
        self._watch_reads()
        self._install_api_hooks()

    def _patch_api_dispatch(self):
        """Mask arguments narrower than 64 bits (DWORD, BOOL, ...) before a Speakeasy handler reads them,
        and record which APIs ran without a handler."""
        emu = self.emu
        orig_resolve = emu.resolve_api_implementation
        orig_argv = emu.get_func_argv
        orig_stub = emu._handle_api_stub
        orig_unsupported = emu._handle_unsupported_api
        orig_sig = emu._handle_api_from_signature
        from speakeasy.windows import api_resolution
        pending = {"masks": None}
        sess = self

        def resolve(dll, name):
            impl = orig_resolve(dll, name)
            pending["masks"] = None
            if isinstance(impl, api_resolution.HandlerImplementation):
                sig = emu.get_handler_signature(dll, impl.name, impl.argc)
                if sig is not None:
                    masks = []
                    for p in sig.params:
                        n = p.slots(8)
                        masks.extend([p.value_mask(8)] + [None] * (n - 1))
                    pending["masks"] = masks
            return impl

        def get_func_argv(conv, argc):
            argv = orig_argv(conv, argc)
            masks, pending["masks"] = pending["masks"], None
            if masks:
                for i, m in enumerate(masks[:len(argv)]):
                    if m is not None:
                        argv[i] &= m
            return argv

        def stub(call):
            sess.limit("api_stubbed", "an API with no handler and no declaration returned 1", untrusted=call.api_name)
            return orig_stub(call)

        def unsupported(call):
            sess.limit("api_unsupported", "an API with no handler ended the run", untrusted=call.api_name)
            return orig_unsupported(call)

        def from_sig(dll, name, sig, call_pc):
            sess.limit("api_from_declaration", "an API with no handler was answered from its declaration (returns 0)",
                       untrusted=f"{dll}.{name}")
            return orig_sig(dll, name, sig, call_pc)

        emu.resolve_api_implementation = resolve
        emu.get_func_argv = get_func_argv
        emu._handle_api_stub = stub
        emu._handle_api_unsupported = unsupported
        emu._handle_unsupported_api = unsupported
        emu._handle_api_from_signature = from_sig

    # ------------------------------------------------------------------ block hook (the only per-block Python)
    def _schedule(self):
        cands = [self.budget.max_blocks] if self.budget.max_blocks > 0 else []
        b = self.stats["blocks"]
        cands.append((b // self.triggers.section_check_every + 1) * self.triggers.section_check_every)
        cands += [x for x in self.triggers.at_blocks if x > b]
        self._next_event = min(cands)

    def _on_block(self, uc, addr, size, _ud):
        st = self.stats
        st["blocks"] += 1
        if st["blocks"] >= self._next_event:
            self._periodic()
        sch = self.sched
        if sch is not None:
            run = self.emu.curr_run
            if run is not sch.run:
                # A new run (the program's entry, a child process, an initializer): its thread becomes
                # the first thread of a fresh scheduler state, at its first block.
                if addr == getattr(run, "start_addr", None) or self.section_of(addr) is not None \
                        or not self._is_engine_pc(addr):
                    sch.new_run(run)
                    sch.adopt_main()
            elif st["blocks"] >= sch.slice_end or st["blocks"] >= sch.next_drift:
                sch.on_block(addr, st["blocks"])
        if self.deferred_unhooks:
            for h in self.deferred_unhooks:
                self.uc.hook_del(h)
            self.deferred_unhooks.clear()
        if addr in self._seen:
            return
        self._seen.add(addr)
        self._new_block(addr, size)

    def _periodic(self):
        b = self.stats["blocks"]
        if self.budget.max_blocks and b >= self.budget.max_blocks and not self._stopping:
            self._stopping = True
            self.stop = {"reason": "budget_blocks", "detail": f"block budget of {self.budget.max_blocks} reached"}
            self.limit("budget_blocks", f"stopped after {self.budget.max_blocks} basic blocks")
            self.se.stop()
            return
        if b in self.triggers.at_blocks:
            self._dump_state(f"blocks:{b}")
        if b % self.triggers.section_check_every == 0:
            self._check_sections_filled()
        self._schedule()

    def _new_block(self, addr, size):
        sec = self.section_of(addr)
        if sec is not None:
            key = sec["name"]
            if key not in self.first_exec:
                info = {"kind": "section", "section": key, "pc": hex(addr), "block": self.stats["blocks"],
                        "empty_in_file": sec["raw"] == 0}
                self.first_exec[key] = info
                blob = bytes(self.se.mem_read(sec["va"], sec["size"]))
                self._scan_rdtsc(sec["va"], blob)
                if sec["raw"] == 0 or blob != self._file_section_bytes(sec):
                    info["written_at_run_time"] = True
                    self._dump_section(sec, f"first execution of section {key}", blob)
                    self._dump_image(f"first execution of section {key}")
        else:
            mm = self.emu.get_address_map(addr)
            tag = (mm.tag or "") if mm else ""
            base = mm.base if mm else addr & ~0xFFF
            if self._is_engine_region(tag):
                return
            key = f"region@{base:#x}"
            if key not in self.first_exec:
                info = {"kind": "region", "region": hex(base), "size": hex(mm.size if mm else 0), "pc": hex(addr),
                        "block": self.stats["blocks"], "untrusted_tag": tag[:80]}
                self.first_exec[key] = info
                if mm:
                    data = bytes(self.se.mem_read(mm.base, mm.size))
                    self._scan_rdtsc(mm.base, data)
                    self.quarantine.save_region(data, "first execution outside the original image", mm.base,
                                                block=self.stats["blocks"], tag=tag)
                self.scan_allocations("first execution outside the original image")
        try:
            code = bytes(self.uc.mem_read(addr, size))
        except U.UcError:
            return
        for i in self.md.disasm(code, addr):
            if i.mnemonic in ("rdtsc", "rdtscp") and self._hook_rdtsc(i.address, i.size):
                self.tsc["late_sites"] += 1
                self.tsc["late_first_runs"] += 1

    @staticmethod
    def _is_engine_region(tag: str) -> bool:
        """Memory the engine owns: its synthetic modules (API traps), stacks and system structures.
        Everything else that executes outside the image was allocated or mapped at run time."""
        return tag.lower().startswith("emu.")

    def _file_section_bytes(self, sec) -> bytes:
        for s in self.pe.sections:
            if self.image_base + s.VirtualAddress == sec["va"]:
                d = s.get_data()[:sec["size"]]
                return d + b"\0" * (sec["size"] - len(d))
        return b""

    # ------------------------------------------------------------------ rdtsc / cpuid
    def _scan_rdtsc(self, base: int, blob: bytes):
        for pat in (b"\x0f\x31", b"\x0f\x01\xf9"):
            off = blob.find(pat)
            while off >= 0:
                self._hook_rdtsc(base + off, len(pat))
                off = blob.find(pat, off + 1)

    def _hook_rdtsc(self, addr: int, size: int) -> bool:
        if addr in self.rdtsc_sites:
            return False
        self.rdtsc_sites[addr] = 0
        self.uc.hook_add(U.UC_HOOK_CODE, self._on_rdtsc_site, None, addr, addr)
        self.uc.hook_add(U.UC_HOOK_CODE, self._on_after_rdtsc, addr, addr + size, addr + size)
        return True

    def _on_rdtsc_site(self, _uc, addr, _size, _ud):
        self._armed = addr

    def _on_after_rdtsc(self, _uc, addr, _size, site):
        if getattr(self, "_armed", None) != site:
            return
        self._armed = None
        self.tsc["value"] += self.prof["timing"]["tsc_step_per_read"]
        self.tsc["reads"] += 1
        # Simulated sleeps move the counter too (the tick count is in milliseconds).
        v = self.tsc["value"] + self._tick_ms() * self.prof["timing"]["tsc_frequency_hz"] // 1000
        self.uc.reg_write(X.UC_X86_REG_RAX, v & 0xFFFFFFFF)
        self.uc.reg_write(X.UC_X86_REG_RDX, (v >> 32) & 0xFFFFFFFF)
        self.rdtsc_sites[site] += 1

    def _tick_ms(self) -> int:
        k32 = getattr(self, "_k32", None)
        if k32 is None:
            try:
                k32 = self.emu.api.mods.get("kernel32") if hasattr(self.emu.api, "mods") else None
            except Exception:  # noqa: BLE001
                k32 = None
            self._k32 = k32 or False
        return int(getattr(k32, "tick_counter", 0) or 0) if k32 else 0

    def _cpuid_answer(self, leaf: int, sub: int):
        probe = getattr(self, "_probe", None)
        if probe is None:
            probe = self._probe = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
            probe.mem_map(0x1000, 0x1000)
            probe.mem_write(0x1000, b"\x0f\xa2")
        probe.reg_write(X.UC_X86_REG_RAX, leaf)
        probe.reg_write(X.UC_X86_REG_RCX, sub)
        probe.emu_start(0x1000, 0x1002)
        a, b, c, d = (probe.reg_read(r) & 0xFFFFFFFF for r in (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX,
                                                               X.UC_X86_REG_RCX, X.UC_X86_REG_RDX))
        cpu = self.prof["cpu"]
        if leaf == 0:
            v = cpu["vendor"].encode()[:12].ljust(12, b"\0")
            b, d, c = struct.unpack("<III", v)
        elif leaf == 1:
            if not cpu.get("hypervisor"):
                c &= ~(1 << 31)
            b = (b & 0x00FFFFFF) | ((min(cpu["cores"], 255)) << 16 & 0x00FF0000) | (b & 0xFF000000)
        elif 0x40000000 <= leaf <= 0x400000FF and not cpu.get("hypervisor"):
            a = b = c = d = 0
        elif 0x80000002 <= leaf <= 0x80000004:
            brand = cpu["brand"].encode()[:48].ljust(48, b"\0")
            off = (leaf - 0x80000002) * 16
            a, b, c, d = struct.unpack("<IIII", brand[off:off + 16])
        return a, b, c, d

    def _on_cpuid(self):
        uc = self.uc
        leaf, sub = uc.reg_read(X.UC_X86_REG_RAX) & 0xFFFFFFFF, uc.reg_read(X.UC_X86_REG_RCX) & 0xFFFFFFFF
        a, b, c, d = self._cpuid_answer(leaf, sub)
        for r, v in zip((X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX), (a, b, c, d)):
            uc.reg_write(r, v)
        k = f"{leaf:#x}/{sub:#x}" if leaf in (4, 7, 0xB, 0xD, 0xF, 0x10, 0x12, 0x14) else f"{leaf:#x}"
        e = self.cpuid_log.get(k)
        if e is None:
            e = self.cpuid_log[k] = {"leaf": k, "count": 0, "first_pc": hex(uc.reg_read(X.UC_X86_REG_RIP)),
                                     "answer": [hex(a), hex(b), hex(c), hex(d)]}
        e["count"] += 1
        return 1

    # ------------------------------------------------------------------ PEB / TEB / KUSER reads
    PEB_FIELDS = {0x2: "BeingDebugged", 0xBC: "NtGlobalFlag", 0x30: "ProcessHeap", 0x18: "Ldr", 0x10: "ImageBaseAddress",
                  0x118: "OSMajorVersion", 0x11C: "OSMinorVersion", 0x120: "OSBuildNumber", 0xB8: "NumberOfProcessors",
                  0x68: "ProcessHeap flags (low)", 0x20: "ProcessParameters"}
    TEB_FIELDS = {0x60: "PEB pointer", 0x30: "TEB self", 0x40: "ClientId.UniqueProcess", 0x48: "ClientId.UniqueThread",
                  0x8: "StackBase", 0x10: "StackLimit", 0x68: "LastErrorValue"}
    KUSER_FIELDS = {0x2D4: "KdDebuggerEnabled", 0x26C: "NtMajorVersion", 0x270: "NtMinorVersion", 0x260: "NtBuildNumber",
                    0x320: "TickCount", 0x8: "InterruptTime", 0x14: "SystemTime", 0x3C0: "ProcessorFeatures",
                    0x2EC: "SafeBootMode?", 0x2F0: "SharedDataFlags"}

    def _watch_reads(self):
        try:
            proc = self.emu.get_current_process()
            peb = proc.peb.address
        except Exception:  # noqa: BLE001
            peb = 0x7FFDF000
        try:
            teb = self.emu.curr_thread.teb.address
        except Exception:  # noqa: BLE001
            teb = 0x7FFDE000
        self.addr_peb, self.addr_teb = peb, teb
        for name, lo, fields in (("PEB", peb, self.PEB_FIELDS), ("TEB", teb, self.TEB_FIELDS),
                                 ("KUSER_SHARED_DATA", 0x7FFE0000, self.KUSER_FIELDS)):
            self.uc.hook_add(U.UC_HOOK_MEM_READ, self._make_read_cb(name, lo, fields), None, lo, lo + 0xFFF)

    def _make_read_cb(self, name, lo, fields):
        reads = self.reads

        def cb(uc, _access, addr, size, _value, _ud):
            pc = uc.reg_read(X.UC_X86_REG_RIP)
            if self.section_of(pc) is None and self._is_engine_pc(pc):
                return
            off = addr - lo
            k = f"{name}+{off:#x}"
            e = reads.get(k)
            if e is None:
                try:
                    val = bytes(uc.mem_read(addr, size)).hex()
                except U.UcError:
                    val = None
                e = reads[k] = {"what": f"{name}+{off:#x}", "field": fields.get(off, ""), "count": 0,
                                "first_pc": hex(pc), "size": size, "value": val}
            e["count"] += 1
        return cb

    def _is_engine_pc(self, pc: int) -> bool:
        mm = self.emu.get_address_map(pc)
        return mm is None or self._is_engine_region(mm.tag or "")

    # ------------------------------------------------------------------ syscall
    def _on_syscall(self, _emu):
        syscalls.dispatch(self)

    # ------------------------------------------------------------------ API hooks
    def _install_api_hooks(self):
        se = self.se
        from .apihooks import install
        install(self, se)

    # ------------------------------------------------------------------ dumps
    def _dump_section(self, sec, why, blob=None):
        blob = blob if blob is not None else bytes(self.se.mem_read(sec["va"], sec["size"]))
        if any(blob):
            self.quarantine.save_section(blob, why, sec["name"], sec["va"], block=self.stats["blocks"])

    def _dump_image(self, why):
        try:
            img = bytes(self.se.mem_read(self.image_base, self.image_size))
        except Exception:  # noqa: BLE001
            return
        self.quarantine.save_image(img, why, self.image_base, block=self.stats["blocks"])

    def _dump_state(self, why):
        self.quarantine.explicit = True
        try:
            self._dump_state_inner(why)
        finally:
            self.quarantine.explicit = False

    def _dump_state_inner(self, why):
        self._dump_image(why)
        for key, info in list(self.first_exec.items()):
            if info["kind"] == "region":
                base = int(info["region"], 16)
                mm = self.emu.get_address_map(base)
                if mm:
                    self.quarantine.save_region(bytes(self.se.mem_read(mm.base, mm.size)), why, mm.base,
                                                block=self.stats["blocks"], tag=mm.tag or "")
        self.scan_allocations(why)

    @staticmethod
    def _watch_filled(sec) -> bool:
        """Sections empty in the file that matter when they fill: executable ones and large ones
        (a packer's memory-only .text/.rdata/.data), not a program's ordinary small .bss."""
        return sec["raw"] == 0 and (sec["exec"] or sec["size"] >= 0x10000)

    def _check_sections_filled(self):
        for sec in self.sections:
            if self._watch_filled(sec) and not sec.get("filled"):
                try:
                    blob = bytes(self.se.mem_read(sec["va"], sec["size"]))
                except Exception:  # noqa: BLE001
                    continue
                if any(blob):
                    sec["filled"] = self.stats["blocks"]
                    self._dump_section(sec, f"section {sec['name']} became non-empty", blob)

    def scan_allocations(self, why):
        if hasattr(self, "allocs"):
            for base, size in list(self.allocs.items()):
                try:
                    head = bytes(self.se.mem_read(base, 2))
                except Exception:  # noqa: BLE001
                    continue
                if head == b"MZ":
                    try:
                        self.quarantine.save_pe_candidate(bytes(self.se.mem_read(base, size)), why, base,
                                                          block=self.stats["blocks"])
                    except Exception:  # noqa: BLE001
                        pass

    # ------------------------------------------------------------------ run
    def run(self):
        self._build()
        self._t0 = time.monotonic()
        ck = open(self.out / "checkpoints.jsonl", "w")
        done = threading.Event()

        def sampler():
            while not done.wait(5):
                try:
                    pc = self.uc.reg_read(X.UC_X86_REG_RIP)
                    sec = self.section_of(pc)
                    ck.write(json.dumps({"t": round(time.monotonic() - self._t0, 1), "blocks": self.stats["blocks"],
                                         "pc": hex(pc), "section": sec["name"] if sec else None,
                                         "executed": list(self.first_exec)[:50]}) + "\n")
                    ck.flush()
                except Exception:  # noqa: BLE001
                    pass
        threading.Thread(target=sampler, daemon=True).start()
        try:
            self.se.run_module(self.module)
        finally:
            done.set()
            self.wall = time.monotonic() - self._t0
        self.scan_allocations("end of run")
        self._check_sections_filled()
        if any(i["kind"] == "region" or i.get("written_at_run_time") for i in self.first_exec.values()):
            # Unpacked programs decrypt strings and fill tables as they run: keep the image as it ended.
            self._dump_image("end of run")
        for sec in self.sections:
            if sec["raw"] == 0 and sec.get("filled") is not None and sec["name"] not in self.first_exec:
                self._dump_section(sec, "end of run")
        ck.close()
        return self
