"""Handlers for APIs the engine has no handler for, added as real samples need them (Phase 5).

Each answers the way an ordinary, undebugged Windows 10 desktop would, from the machine profile.
Without these the engine answers from the API's declaration with 0, which for most of them means
failure and for some (a delay, a file disposition) silently skips what the program asked for.
"""
from __future__ import annotations

import struct

STATUS_SUCCESS = 0
STATUS_INVALID_INFO_CLASS = 0xC0000003
ERROR_NOT_FOUND = 1168
ERROR_INSUFFICIENT_BUFFER = 122


def install(sess, table):
    se, emu, prof = sess.se, sess.emu, sess.prof

    def k32():
        mods = getattr(emu.api, "mods", {}) or {}
        for name, mod in mods.items():
            if "kernel32" in str(name).lower():
                return mod
        return None

    def io_status(ptr, status=0, info=0):
        if ptr:
            se.mem_write(ptr, struct.pack("<QQ", status, info))

    def wstr(ptr, nbytes):
        return bytes(se.mem_read(ptr, nbytes)).decode("utf-16-le", "replace")

    # ------------------------------------------------------------ files
    def set_information_file(name, func, argv):
        handle, iosb, info, length, cls = argv[0], argv[1], argv[2], argv[3] & 0xFFFFFFFF, argv[4] & 0xFFFFFFFF
        fm = emu.get_file_manager()
        f = fm.get_file_from_handle(handle) if hasattr(fm, "get_file_from_handle") else None
        path = getattr(f, "path", None)
        if cls in (13, 64):                     # FileDispositionInformation(Ex): delete on close
            flag = se.mem_read(info, 1)[0] if cls == 13 else struct.unpack("<I", bytes(se.mem_read(info, 4)))[0] & 1
            if flag and path:
                fm.delete_file(path)
        elif cls in (10, 65):                   # FileRenameInformation(Ex)
            n = struct.unpack("<I", bytes(se.mem_read(info + 16, 4)))[0]
            new = wstr(info + 20, min(n, 1040))
            for prefix in ("\\??\\", "\\\\?\\"):
                if new.startswith(prefix):
                    new = new[len(prefix):]
            if path and new:
                if not (len(new) > 1 and new[1] == ":"):
                    import ntpath
                    new = ntpath.join(ntpath.dirname(path), new.lstrip(":"))
                try:
                    fm.move_file(path, new)
                except Exception:  # noqa: BLE001
                    pass
        elif cls not in (4, 14, 19, 20, 33):    # basic, position, allocation, end-of-file, valid data length
            io_status(iosb, STATUS_INVALID_INFO_CLASS)
            return STATUS_INVALID_INFO_CLASS
        io_status(iosb)
        return STATUS_SUCCESS
    for mod, api in (("ntdll", "NtSetInformationFile"), ("ntdll", "ZwSetInformationFile")):
        table.replace(mod, api, set_information_file, argc=5)

    # ------------------------------------------------------------ process and thread information
    def set_information_process(name, func, argv):
        return STATUS_SUCCESS
    for api in ("NtSetInformationProcess", "ZwSetInformationProcess"):
        table.replace("ntdll", api, set_information_process, argc=4)

    def query_information_thread(name, func, argv):
        handle, cls, out, length, retlen = argv[0], argv[1] & 0xFFFFFFFF, argv[2], argv[3] & 0xFFFFFFFF, argv[4]
        if cls == 0x11 and out and length >= 1:      # ThreadHideFromDebugger
            se.mem_write(out, b"\0")
            if retlen:
                se.mem_write(retlen, struct.pack("<I", 1))
            return STATUS_SUCCESS
        if cls == 0 and out and length >= 48:        # ThreadBasicInformation
            th = emu.get_current_thread()
            teb = getattr(getattr(th, "teb", None), "address", 0) or 0
            pid = emu.get_current_process().get_id() if hasattr(emu.get_current_process(), "get_id") else 0
            se.mem_write(out, struct.pack("<I4xQQQQii", 259, teb, pid, getattr(th, "tid", 0), 0xFF, 8, 8))
            if retlen:
                se.mem_write(retlen, struct.pack("<I", 48))
            return STATUS_SUCCESS
        return STATUS_INVALID_INFO_CLASS
    for api in ("NtQueryInformationThread", "ZwQueryInformationThread"):
        table.replace("ntdll", api, query_information_thread, argc=5)

    def delay_execution(name, func, argv):
        ptr = argv[1]
        ms = 0
        if ptr:
            v = struct.unpack("<q", bytes(se.mem_read(ptr, 8)))[0]
            ms = (-v) // 10000 if v < 0 else 0      # relative intervals are negative, in 100 ns
        mod = k32()
        if mod is not None and ms and hasattr(mod, "advance_clock"):
            mod.advance_clock(min(ms, 7 * 24 * 3600 * 1000))
        sess.ui_answers["sleep"] += 1
        return STATUS_SUCCESS
    for api in ("NtDelayExecution", "ZwDelayExecution"):
        table.replace("ntdll", api, delay_execution, argc=2)

    # ------------------------------------------------------------ hardware
    def logical_processor_information(name, func, argv):
        buf, lenp = argv[0], argv[1]
        cores = int(prof["cpu"]["cores"])
        entries = []
        for i in range(cores):
            entries.append(struct.pack("<QI4xB15x", 1 << i, 0, 0))                     # RelationProcessorCore
        mask = (1 << cores) - 1
        for level, size in ((1, 32 << 10), (2, 256 << 10)):
            for i in range(cores):
                entries.append(struct.pack("<QI4xBBHII4x", 1 << i, 2, level, 8, 64, size, 0))
        entries.append(struct.pack("<QI4xBBHII4x", mask, 2, 3, 12, 64, 12 << 20, 0))   # shared L3
        entries.append(struct.pack("<QI4x16x", mask, 3))                              # RelationProcessorPackage
        data = b"".join(entries)
        have = struct.unpack("<I", bytes(se.mem_read(lenp, 4)))[0] if lenp else 0
        if lenp:
            se.mem_write(lenp, struct.pack("<I", len(data)))
        if not buf or have < len(data):
            emu.set_last_error(ERROR_INSUFFICIENT_BUFFER)
            return 0
        se.mem_write(buf, data)
        return 1
    table.replace("kernel32", "GetLogicalProcessorInformation", logical_processor_information, argc=2)

    # ------------------------------------------------------------ credentials, clipboard, desktop, messages
    def cred_enumerate(name, func, argv):
        if argv[2]:
            se.mem_write(argv[2], struct.pack("<I", 0))
        if argv[3]:
            se.mem_write(argv[3], struct.pack("<Q", 0))
        emu.set_last_error(ERROR_NOT_FOUND)            # an ordinary user with no saved credentials
        return 0
    for api in ("CredEnumerateW", "CredEnumerateA"):
        table.replace("advapi32", api, cred_enumerate, argc=4)

    def const(v):
        return lambda name, func, argv: v
    table.replace("user32", "OpenClipboard", const(1), argc=1)
    table.replace("user32", "CloseClipboard", const(1), argc=0)
    table.replace("user32", "GetClipboardData", const(0), argc=1)     # the clipboard is empty
    table.replace("user32", "SetProcessDPIAware", const(1), argc=0)
    table.replace("user32", "OpenInputDesktop", const(0x1F8), argc=3)
    table.replace("kernel32", "TryEnterCriticalSection", const(1), argc=1)
    table.replace("user32", "GetMessagePos", const((540 << 16) | 960), argc=0)

    def message_time(name, func, argv):
        mod = k32()
        return int(getattr(mod, "tick_counter", 0) or 0) & 0x7FFFFFFF
    table.replace("user32", "GetMessageTime", message_time, argc=0)

    def char_test(test):
        def cb(name, func, argv):
            ch = chr(argv[0] & 0xFFFF)
            return 1 if test(ch) else 0
        return cb
    for api, t in (("IsCharUpperW", str.isupper), ("IsCharLowerW", str.islower), ("IsCharAlphaW", str.isalpha),
                   ("IsCharAlphaNumericW", str.isalnum)):
        table.replace("user32", api, char_test(t), argc=1)
