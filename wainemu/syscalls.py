"""Direct `syscall` instructions.

Speakeasy treats a `syscall` instruction as a no-op. Protectors and loaders use direct system
calls to avoid hooks in ntdll, so a no-op makes them take wrong branches without any trace. This
dispatcher maps the number to an Nt function (Windows 10 x64 numbering; the low numbers below are
stable from Windows 10 1607 to Windows 11), answers the anti-debug queries from the machine profile,
and passes everything else to Speakeasy's own ntdll handler of the same name. A number with no name
or no handler gets STATUS_NOT_IMPLEMENTED, and is logged and listed as a limitation, so a run never
fails silently here.
"""
from __future__ import annotations

import struct

from unicorn import x86_const as X

# Windows 10 x64 system call numbers (stable across 1607..22H2 for this range).
NAMES = {
    0x04: "NtWaitForSingleObject", 0x06: "NtReadFile", 0x07: "NtDeviceIoControlFile", 0x08: "NtWriteFile",
    0x0D: "NtSetInformationThread", 0x0E: "NtSetEvent", 0x0F: "NtClose", 0x10: "NtQueryObject",
    0x11: "NtQueryInformationFile", 0x12: "NtOpenKey", 0x13: "NtEnumerateValueKey", 0x16: "NtQueryKey",
    0x17: "NtQueryValueKey", 0x18: "NtAllocateVirtualMemory", 0x19: "NtQueryInformationProcess",
    0x1C: "NtSetInformationProcess", 0x1D: "NtCreateKey", 0x1E: "NtFreeVirtualMemory", 0x20: "NtReleaseMutant",
    0x21: "NtQueryInformationToken", 0x23: "NtQueryVirtualMemory", 0x24: "NtOpenThreadToken",
    0x25: "NtQueryInformationThread", 0x26: "NtOpenProcess", 0x27: "NtSetInformationFile",
    0x28: "NtMapViewOfSection", 0x2A: "NtUnmapViewOfSection", 0x2C: "NtTerminateProcess",
    0x30: "NtOpenProcessTokenEx", 0x31: "NtQueryPerformanceCounter", 0x32: "NtEnumerateKey", 0x33: "NtOpenFile",
    0x34: "NtDelayExecution", 0x35: "NtQueryDirectoryFile", 0x36: "NtQuerySystemInformation",
    0x37: "NtOpenSection", 0x3A: "NtWriteVirtualMemory", 0x3C: "NtDuplicateObject", 0x3D: "NtQueryAttributesFile",
    0x3F: "NtReadVirtualMemory", 0x40: "NtOpenEvent", 0x43: "NtContinue", 0x45: "NtQueueApcThread",
    0x46: "NtYieldExecution", 0x48: "NtCreateEvent", 0x49: "NtQueryVolumeInformationFile",
    0x4A: "NtCreateSection", 0x4D: "NtCreateProcessEx", 0x4E: "NtCreateThread", 0x50: "NtProtectVirtualMemory",
    0x52: "NtResumeThread", 0x53: "NtTerminateThread", 0x55: "NtCreateFile", 0x5A: "NtQuerySystemTime",
    0x5B: "NtWaitForMultipleObjects", 0x60: "NtSetValueKey",
}

STATUS_SUCCESS = 0
STATUS_NOT_IMPLEMENTED = 0xC0000002
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_PORT_NOT_SET = 0xC0000353
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
LOG_CAP = 2000


def _args(uc, n):
    regs = [uc.reg_read(r) for r in (X.UC_X86_REG_R10, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9)]
    rsp = uc.reg_read(X.UC_X86_REG_RSP)
    for i in range(4, n):
        try:
            regs.append(struct.unpack("<Q", bytes(uc.mem_read(rsp + 0x28 + 8 * (i - 4), 8)))[0])
        except Exception:  # noqa: BLE001
            regs.append(0)
    return regs


def _w(uc, ptr, data):
    if ptr:
        uc.mem_write(ptr, data)


def _anti_debug(sess, name, a):
    """Answers that come from the profile. Returns (status, note) or None to pass the call on."""
    uc = sess.uc
    dbg = sess.prof["debugger"]
    if name == "NtQueryInformationProcess":
        cls, out, ln, retlen = a[1] & 0xFFFFFFFF, a[2], a[3] & 0xFFFFFFFF, a[4]
        if cls == 7:   # ProcessDebugPort
            _w(uc, out, struct.pack("<Q", 0xFFFFFFFFFFFFFFFF if dbg["present"] else 0)[:min(ln, 8)])
            _w(uc, retlen, struct.pack("<I", 8))
            return STATUS_SUCCESS, "ProcessDebugPort: no debugger"
        if cls == 0x1E:  # ProcessDebugObjectHandle
            _w(uc, out, b"\0" * min(ln, 8))
            return STATUS_PORT_NOT_SET, "ProcessDebugObjectHandle: no debug object"
        if cls == 0x1F:  # ProcessDebugFlags
            _w(uc, out, struct.pack("<I", 0 if dbg["present"] else 1))
            _w(uc, retlen, struct.pack("<I", 4))
            return STATUS_SUCCESS, "ProcessDebugFlags: NoDebugInherit=1"
    if name == "NtSetInformationThread" and (a[1] & 0xFFFFFFFF) == 0x11:
        return STATUS_SUCCESS, "ThreadHideFromDebugger accepted"
    if name == "NtQueryInformationThread" and (a[1] & 0xFFFFFFFF) == 0x11:
        _w(uc, a[2], b"\0")
        return STATUS_SUCCESS, "ThreadHideFromDebugger: not hidden"
    if name == "NtQuerySystemInformation" and (a[0] & 0xFFFFFFFF) == 0x23:
        _w(uc, a[1], b"\x01\x00" if dbg["kernel_debugger"] else b"\x00\x01")
        return STATUS_SUCCESS, "SystemKernelDebuggerInformation: none"
    if name == "NtClose":
        h = a[0]
        try:
            ok = sess.emu.get_object_from_handle(h) is not None
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            return STATUS_INVALID_HANDLE, "handle not open"
    return None


def dispatch(sess):
    uc = sess.uc
    num = uc.reg_read(X.UC_X86_REG_RAX) & 0xFFFF
    pc = uc.reg_read(X.UC_X86_REG_RIP)
    name = NAMES.get(num)
    a = _args(uc, 11)
    status, note = STATUS_NOT_IMPLEMENTED, ""
    try:
        r = _anti_debug(sess, name, a) if name else None
        if r is not None:
            status, note = r
        elif name:
            status, note = _via_handler(sess, name, a)
    except Exception as e:  # noqa: BLE001
        status, note = STATUS_NOT_IMPLEMENTED, f"dispatcher error {type(e).__name__}"
    sess.syscall_counts[name or f"#{num:#x}"] += 1
    if status == STATUS_NOT_IMPLEMENTED:
        sess.limit("syscall_not_implemented", f"direct syscall {num:#x} ({name or 'unknown number'}) "
                   "answered STATUS_NOT_IMPLEMENTED")
    if len(sess.syscall_log) < LOG_CAP:
        sec = sess.section_of(pc)
        sess.syscall_log.append({"number": hex(num), "name": name or "", "pc": hex(pc),
                                 "section": sec["name"] if sec else None,
                                 "args": [hex(x) for x in a[:6]], "status": hex(status), "note": note})
    uc.reg_write(X.UC_X86_REG_RAX, status)
    sch = getattr(sess, "sched", None)
    if sch is not None and sch.pending is not None:
        # The thread blocked or yielded in a system call: switch at the next block (wainemu.sched).
        sch.slice_end = 0


def _via_handler(sess, name, a):
    """Call Speakeasy's ntdll handler for `name` with the syscall's arguments."""
    emu = sess.emu
    mod, attrs = emu.get_api_handler("ntdll", name)
    if not attrs:
        alt = "Zw" + name[2:]
        mod, attrs = emu.get_api_handler("ntdll", alt)
    if not attrs:
        # A handler Wainemu adds for an API the engine lacks (wainemu.missing) answers the syscall too.
        table = getattr(sess, "hook_table", None)
        for n in (name, "Zw" + name[2:]):
            e = table.entries.get(("ntdll", n)) if table else None
            if e and e["replace"] is not None:
                rv = e["replace"](f"ntdll.{n}", None, list(a))
                return (rv or 0) & 0xFFFFFFFF, "via wainemu handler"
        return STATUS_NOT_IMPLEMENTED, "no handler"
    _hname, func, argc, _conv, _ = attrs
    from speakeasy.winenv.api import api as apimod
    argv = list(a[:argc]) + [0] * max(0, argc - len(a))
    sig = emu.get_handler_signature("ntdll", _hname, argc)
    if sig is not None:
        vals = []
        for p, v in zip(sig.params, argv):
            m = p.value_mask(8)
            vals.append(v & m if m else v)
        argv = vals + argv[len(vals):]
    try:
        ctx = apimod.ApiContext(func_name=f"ntdll.{_hname}", args=apimod.HandlerArgs.from_slots(argv))
    except Exception:  # noqa: BLE001
        ctx = apimod.NO_CONTEXT
    rv = emu.api.call_api_func(mod, func, argv, ctx=ctx)
    if rv is None:
        rv = 0
    if not isinstance(rv, int):
        return STATUS_NOT_IMPLEMENTED, "handler needs a guest callback"
    return rv & 0xFFFFFFFF, "via engine handler"
