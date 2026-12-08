"""API hooks: allocation tracking for dumps, injection buffers, profile answers and overrides."""
from __future__ import annotations

import struct

GB = 1 << 30
MB = 1 << 20

ALLOC_APIS = [("kernel32", "HeapAlloc", 2, "ret"), ("ntdll", "RtlAllocateHeap", 2, "ret"),
              ("kernel32", "VirtualAlloc", 1, "ret"), ("kernel32", "LocalAlloc", 1, "ret"),
              ("kernel32", "GlobalAlloc", 1, "ret"), ("kernel32", "HeapReAlloc", 3, "ret"),
              ("kernel32", "VirtualAllocEx", 2, "ret"), ("msvcrt", "malloc", 0, "ret")]
FREE_APIS = [("kernel32", "HeapFree", 2), ("ntdll", "RtlFreeHeap", 2), ("kernel32", "VirtualFree", 0),
             ("kernel32", "LocalFree", 0), ("kernel32", "GlobalFree", 0), ("msvcrt", "free", 0),
             ("kernel32", "HeapReAlloc", 2)]
PROTECT_APIS = [("kernel32", "VirtualProtect", 2), ("kernel32", "VirtualProtectEx", 3)]
INJECT_WRITE_APIS = [("kernel32", "WriteProcessMemory"), ("ntdll", "NtWriteVirtualMemory"),
                     ("ntdll", "ZwWriteVirtualMemory")]
PAGE_EXEC = 0xF0


class HookTable:
    """One Speakeasy hook per API, so that the engine's handler runs exactly once per call.

    pre(argv) runs before the handler; post(argv, ret) after it and may return a new value;
    replace(argv) answers instead of the handler (the last one registered wins)."""

    def __init__(self, se):
        self.se = se
        self.entries = {}

    def _entry(self, mod, api, argc=0):
        key = (mod.lower(), api)
        e = self.entries.get(key)
        if e is None:
            e = self.entries[key] = {"pre": [], "post": [], "replace": None}

            def cb(emu, name, func, argv, e=e):
                for f in e["pre"]:
                    f(name, argv)
                if e["replace"] is not None:
                    ret = e["replace"](name, func, argv)
                else:
                    ret = func(argv) if func else 0
                for f in e["post"]:
                    r = f(name, argv, ret)
                    if r is not None:
                        ret = r
                return ret
            self.se.add_api_hook(cb, mod, api, argc=argc)
        return e

    def pre(self, mod, api, f):
        self._entry(mod, api)["pre"].append(f)

    def post(self, mod, api, f):
        self._entry(mod, api)["post"].append(f)

    def replace(self, mod, api, f, argc=0):
        self._entry(mod, api, argc)["replace"] = f


def install(sess, se):
    sess.allocs = {}
    table = HookTable(se)
    sess.hook_table = table

    def on_alloc(size_idx):
        def cb(name, argv, ret):
            try:
                size = argv[size_idx] & 0xFFFFFFFFFFFF
            except IndexError:
                size = 0
            if ret and 0 < size < (512 << 20):
                sess.allocs[ret] = size
        return cb

    def on_free(base_idx):
        def cb(name, argv):
            sess.scan_allocations(f"before {name}")
            try:
                sess.allocs.pop(argv[base_idx], None)
            except IndexError:
                pass
        return cb

    def on_protect(prot_idx):
        def cb(name, argv):
            if argv[prot_idx] & PAGE_EXEC:
                sess.scan_allocations(f"before {name} to an executable protection")
        return cb

    for mod, api, idx in FREE_APIS:
        table.pre(mod, api, on_free(idx))
    for mod, api, idx, _ in ALLOC_APIS:
        table.post(mod, api, on_alloc(idx))
    for mod, api, idx in PROTECT_APIS:
        table.pre(mod, api, on_protect(idx))

    def on_inject_write(name, argv):
        hproc, addr, buf, size = argv[0], argv[1], argv[2], argv[3] & 0xFFFFFFFFFFFF
        data = b""
        if buf and 0 < size <= 256 * MB:
            try:
                data = bytes(se.mem_read(buf, size))
            except Exception:  # noqa: BLE001
                data = b""
        rec = sess.quarantine.save_buffer(data, f"buffer passed to {name}", address=hex(addr), block=sess.stats["blocks"]) \
            if data else None
        sess.inject_log.append({"api": name, "process_handle": hex(hproc), "target_address": hex(addr), "size": size,
                                "dump_sha256": rec["sha256"] if rec else None})

    for mod, api in INJECT_WRITE_APIS:
        table.pre(mod, api, on_inject_write)

    # ---------------------------------------------------------------- answers from the machine profile
    prof = sess.prof

    def const(value, label):
        def cb(name, func, argv):
            sess.ui_answers[label] += 1
            return value
        return cb

    loc = prof["locale"]
    table.replace("kernel32", "GetUserDefaultUILanguage", const(loc["ui_language"], "ui_language"))
    table.replace("kernel32", "GetSystemDefaultUILanguage", const(loc["ui_language"], "ui_language"))
    table.replace("kernel32", "GetUserDefaultLCID", const(loc["lcid"], "lcid"))
    table.replace("kernel32", "GetSystemDefaultLCID", const(loc["lcid"], "lcid"))
    table.replace("kernel32", "GetUserDefaultLangID", const(loc["lcid"], "lcid"))
    table.replace("kernel32", "GetSystemDefaultLangID", const(loc["lcid"], "lcid"))
    table.replace("kernel32", "IsDebuggerPresent", const(1 if prof["debugger"]["present"] else 0, "debugger"))

    def check_remote(name, func, argv):
        if argv[1]:
            se.mem_write(argv[1], struct.pack("<I", 1 if prof["debugger"]["remote_present"] else 0))
        sess.ui_answers["debugger"] += 1
        return 1
    table.replace("kernel32", "CheckRemoteDebuggerPresent", check_remote)

    def mem_status(name, func, argv):
        (buf,) = argv[:1]
        total = prof["memory"]["total_mb"] * MB
        try:
            if struct.unpack("<I", bytes(se.mem_read(buf, 4)))[0] != 64:
                return func(argv)
        except Exception:  # noqa: BLE001
            return func(argv)
        se.mem_write(buf, struct.pack("<IIQQQQQQQ", 64, 31, total, total * 61 // 100, total + 2 * GB, total,
                                      128 << 40, (128 << 40) - 300 * MB, 0))
        sess.ui_answers["memory"] += 1
        return 1
    table.replace("kernel32", "GlobalMemoryStatusEx", mem_status)

    disp = prof["display"]

    def enum_display(wide):
        cw = 2 if wide else 1

        def enc(s, n):
            b = s.encode("utf-16-le" if wide else "latin-1")[: (n - 1) * cw]
            return b + b"\0" * (n * cw - len(b))

        def cb(name, func, argv):
            lp_device, idx, out, _flags = argv[0], argv[1] & 0xFFFFFFFF, argv[2], argv[3]
            if lp_device:
                return func(argv)
            sess.ui_answers["display_device"] += 1
            if idx != 0 or not out:
                return 0
            cb_size = struct.unpack("<I", bytes(se.mem_read(out, 4)))[0]
            body = struct.pack("<I", cb_size) + enc(disp["device_name"].replace("\\\\", "\\"), 32) + \
                enc(disp["device_string"], 128) + struct.pack("<I", 0x5) + \
                enc("PCI\\VEN_10DE&DEV_21C4&SUBSYS_00000000&REV_A1", 128) + \
                enc("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{3C8F1E2A-6B4D-4E1A-9F0B-2C7D5E8A1B34}\\0000", 128)
            se.mem_write(out, body[:max(cb_size, 4)])
            return 1
        return cb
    table.replace("user32", "EnumDisplayDevicesA", enum_display(False))
    table.replace("user32", "EnumDisplayDevicesW", enum_display(True))

    def disk_free(name, func, argv):
        free = prof["disk"]["free_gb"] * GB
        total = prof["disk"]["total_gb"] * GB
        for ptr, val in zip(argv[1:4], (free, total, free)):
            if ptr:
                se.mem_write(ptr, struct.pack("<Q", val))
        sess.ui_answers["disk"] += 1
        return 1
    table.replace("kernel32", "GetDiskFreeSpaceExA", disk_free)
    table.replace("kernel32", "GetDiskFreeSpaceExW", disk_free)

    # ---------------------------------------------------------------- network replies
    # Where the program looks at what the (scripted) server returned: the first reads of each reply
    # buffer, with the reading instruction. This shows whoever scripts replies where the parser is.
    import unicorn as U
    from unicorn import x86_const as X
    sess.reply_reads = []
    READS_PER_REPLY, REPLIES_WATCHED = 64, 40

    def watch_reply(name, argv, ret, buf_idx=1, len_ptr_idx=3):
        if not ret or len(sess.reply_reads) >= REPLIES_WATCHED * READS_PER_REPLY:
            return
        buf, lp = argv[buf_idx], argv[len_ptr_idx]
        try:
            n = struct.unpack("<I", bytes(se.mem_read(lp, 4)))[0] if lp else 0
        except Exception:  # noqa: BLE001
            return
        if not buf or not n:
            return
        state = {"left": READS_PER_REPLY, "reply": sess.reply_watch_count}
        sess.reply_watch_count += 1
        holder = {}

        def cb(uc, _access, addr, size, _value, _ud):
            if state["left"] <= 0:
                return
            pc = uc.reg_read(X.UC_X86_REG_RIP)
            sec = sess.section_of(pc)
            if sec is None and sess._is_engine_pc(pc):
                return
            state["left"] -= 1
            sess.reply_reads.append({"reply": state["reply"], "api": name, "offset": addr - buf, "size": size,
                                     "pc": hex(pc), "section": sec["name"] if sec else None})
            if state["left"] == 0 and "h" in holder:
                sess.deferred_unhooks.append(holder["h"])
        holder["h"] = sess.uc.hook_add(U.UC_HOOK_MEM_READ, cb, None, buf, buf + n - 1)
    sess.reply_watch_count = 0
    sess.deferred_unhooks = []
    table.post("wininet", "InternetReadFile", watch_reply)
    table.post("winhttp", "WinHttpReadData", watch_reply)

    def status_code(name, func, argv):
        """The engine answers HTTP_QUERY_STATUS_CODE with 200 whatever the reply; answer the scripted status."""
        from speakeasy.windows import netman
        level = argv[1] & 0xFFFFFFFF
        if (level & 0xFFFF) != 19:          # HTTP_QUERY_STATUS_CODE
            return func(argv)
        req = sess.emu.get_network_manager().get_wininet(argv[0], netman.WininetRequest)
        if req is None:
            return func(argv)
        req.get_response()
        status = getattr(req, "_wainemu_status", 200)
        buf, lp = argv[2], argv[3]
        wide = name.endswith("W")
        if level & 0x20000000:              # HTTP_QUERY_FLAG_NUMBER
            out, out_len = struct.pack("<I", status), 4
        else:
            out = (str(status) + "\0").encode("utf-16-le" if wide else "latin-1")
            out_len = len(out) - (2 if wide else 1)
        have = struct.unpack("<I", bytes(se.mem_read(lp, 4)))[0] if lp else 0
        if not buf or have < len(out):
            if lp:
                se.mem_write(lp, struct.pack("<I", len(out)))
            sess.emu.set_last_error(122)    # ERROR_INSUFFICIENT_BUFFER
            return 0
        se.mem_write(buf, out)
        se.mem_write(lp, struct.pack("<I", out_len))
        return 1
    table.replace("wininet", "HttpQueryInfoA", status_code)
    table.replace("wininet", "HttpQueryInfoW", status_code)

    from . import syncapi, missing
    missing.install(sess, table)
    missing.install_more(sess, table)
    syncapi.install(sess, table)
    from . import winsock, files
    winsock.install(sess, table)
    files.install(sess, table)
    from . import sqlite
    sqlite.install(sess, table)

    # ---------------------------------------------------------------- console output
    # What the program writes to its standard output and error (a Go program's fatal error and stack
    # trace name exactly what it missed). Kept whole up to 64 KB; it is sample data (untrusted).
    sess.console = bytearray()
    CONSOLE_CAP = 64 * 1024

    def std_handle(h):
        proc = sess.emu.get_current_process()
        return proc is not None and h in (proc.stdout, proc.stderr) and \
            sess.emu.get_handle_table().get(h) is None

    def console_write(wide):
        def cb(name, argv):
            h, buf, n = argv[0], argv[1], argv[2] & 0xFFFFFFFF
            if not buf or not n or len(sess.console) >= CONSOLE_CAP or not std_handle(h):
                return
            nbytes = min(n * (2 if wide else 1), 2 * CONSOLE_CAP)
            try:
                data = bytes(se.mem_read(buf, nbytes))
            except Exception:  # noqa: BLE001
                return
            if wide:
                data = data.decode("utf-16-le", "replace").encode("utf-8", "replace")
            sess.console += data[:CONSOLE_CAP - len(sess.console)]
        return cb
    table.pre("kernel32", "WriteFile", console_write(False))
    table.pre("kernel32", "WriteConsoleA", console_write(False))
    table.pre("kernel32", "WriteConsoleW", console_write(True))

    # ---------------------------------------------------------------- named-API dump triggers
    fired = set()

    def dump_trigger(name, argv):
        if name not in fired:
            fired.add(name)
            sess._dump_state(f"first call to {name}")
    for full in sess.triggers.apis:
        mod, _, api = full.partition(".")
        table.pre(mod, api, dump_trigger)

    # ---------------------------------------------------------------- second-pass overrides
    for o in sess.override.get("api_returns", []):
        mod, _, api = o["api"].partition(".")
        value = int(o["return"])

        def make(v, label):
            def cb(name, func, argv):
                sess.api_overrides_hit[label] += 1
                return v
            return cb
        table.replace(mod, api, make(value, o["api"]), argc=int(o.get("argc", 0)))
