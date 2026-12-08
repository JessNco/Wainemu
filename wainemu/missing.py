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


def install_more(sess, table):
    """APIs that Go programs (the runtime and its net and os packages) call, added for Go support."""
    se, emu, prof = sess.se, sess.emu, sess.prof
    import ipaddress

    def wd(a, v):
        if a:
            se.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def wq(a, v):
        if a:
            se.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    # Go's runtime asks to hear about suspend and resume; there is nothing to hear.
    def power_notify(name, func, argv):
        h = emu.get_handle_table().new_handle(object())
        wq(argv[2], h)
        return 0
    table.replace("powrprof", "PowerRegisterSuspendResumeNotification", power_notify, argc=3)
    table.replace("powrprof", "PowerUnregisterSuspendResumeNotification", lambda n, f, a: 0, argc=1)

    # ------------------------------------------------------------ network adapters (the profile's one adapter)
    net = prof["network"]

    def adapter_block(base):
        """IP_ADAPTER_ADDRESSES_LH for the profile's Ethernet adapter, laid out at `base`."""
        ip = ipaddress.ip_address(net["ip_address"])
        mask = ipaddress.ip_network(f"0.0.0.0/{net['subnet_mask']}").prefixlen
        gw = ipaddress.ip_address(net.get("gateway", str(ipaddress.ip_network(f"{ip}/{mask}", strict=False)[1])))
        dns = ipaddress.ip_address(net.get("dns_server", str(gw)))
        mac = bytes(int(x, 16) for x in net["mac_address"].replace(":", "-").split("-"))
        name = b"{4D36E972-E325-11CE-BFC1-08002BE10318}\0"
        desc = (net["adapter_description"] + "\0").encode("utf-16-le")
        friendly = "Ethernet\0".encode("utf-16-le")
        suffix = "\0".encode("utf-16-le")
        off = {"ad": 0, "uni": 0x1C0, "dns": 0x200, "gw": 0x220, "sa_uni": 0x240, "sa_dns": 0x250, "sa_gw": 0x260,
               "pfx": 0x270, "sa_pfx": 0x2A0, "name": 0x2B0}
        off["desc"] = off["name"] + len(name) + (-(off["name"] + len(name)) % 2)
        off["friendly"] = off["desc"] + len(desc)
        off["suffix"] = off["friendly"] + len(friendly)
        size = off["suffix"] + len(suffix)
        buf = bytearray(size)
        A = lambda k: base + off[k]   # noqa: E731

        def sockaddr(ipa):
            return struct.pack("<HH4s8x", 2, 0, ipa.packed)
        ad = bytearray(0x1C0)
        struct.pack_into("<II", ad, 0x00, 0x1C0, 7)                     # Length, IfIndex
        struct.pack_into("<QQQQQQQQQ", ad, 0x08, 0, A("name"), A("uni"), 0, 0, A("dns"), A("suffix"), A("desc"),
                         A("friendly"))
        ad[0x50:0x50 + len(mac)] = mac
        struct.pack_into("<IIIII", ad, 0x58, len(mac), 0x1C5, 1500, 6, 1)   # flags, Mtu, IfType ethernet, OperStatus up
        struct.pack_into("<I", ad, 0x6C, 7)
        struct.pack_into("<Q", ad, 0xB0, A("pfx"))
        struct.pack_into("<QQ", ad, 0xB8, 1_000_000_000, 1_000_000_000)
        struct.pack_into("<Q", ad, 0xD0, A("gw"))
        struct.pack_into("<II", ad, 0xD8, 25, 25)
        struct.pack_into("<Q", ad, 0xE0, (6 << 48) | (1 << 24))
        struct.pack_into("<I", ad, 0x110, 1)                            # NET_IF_CONNECTION_DEDICATED
        buf[0:0x1C0] = ad
        uni = bytearray(0x40)
        struct.pack_into("<IIQQi", uni, 0, 0x40, 0, 0, A("sa_uni"), 16)
        struct.pack_into("<IIIIIIB", uni, 0x20, 3, 3, 4, 0xFFFFFFFF, 0xFFFFFFFF, 86400, mask)   # DHCP, preferred
        buf[off["uni"]:off["uni"] + 0x40] = uni
        for k, sa_k, ipa in (("dns", "sa_dns", dns), ("gw", "sa_gw", gw)):
            buf[off[k]:off[k] + 0x20] = struct.pack("<IIQQi4x", 0x20, 0, 0, A(sa_k), 16)
            buf[off[sa_k]:off[sa_k] + 16] = sockaddr(ipa)
        buf[off["sa_uni"]:off["sa_uni"] + 16] = sockaddr(ip)
        pnet = ipaddress.ip_network(f"{ip}/{mask}", strict=False).network_address
        buf[off["pfx"]:off["pfx"] + 0x30] = struct.pack("<IIQQi4xI", 0x30, 0, 0, A("sa_pfx"), 16, mask).ljust(0x30, b"\0")
        buf[off["sa_pfx"]:off["sa_pfx"] + 16] = sockaddr(pnet)
        for k, v in (("name", name), ("desc", desc), ("friendly", friendly), ("suffix", suffix)):
            buf[off[k]:off[k] + len(v)] = v
        return bytes(buf)

    def get_adapters_addresses(name, func, argv):
        family, _flags, _res, out, psize = argv[0] & 0xFFFFFFFF, argv[1], argv[2], argv[3], argv[4]
        if family not in (0, 2):                     # AF_UNSPEC, AF_INET; IPv6 only: none here
            return 232                               # ERROR_NO_DATA
        need = len(adapter_block(0))
        have = struct.unpack("<I", bytes(se.mem_read(psize, 4)))[0] if psize else 0
        if not out or have < need:
            wd(psize, need)
            return 111                               # ERROR_BUFFER_OVERFLOW
        se.mem_write(out, adapter_block(out))
        sess.ui_answers["network_adapters"] += 1
        return 0
    table.replace("iphlpapi", "GetAdaptersAddresses", get_adapters_addresses, argc=5)

    # ------------------------------------------------------------ Winsock catalogue: one IFS TCP/IP provider
    def enum_protocols(name, func, argv):
        _protos, buf, plen = argv[0], argv[1], argv[2]
        size = 628                                   # sizeof(WSAPROTOCOL_INFOW)
        have = struct.unpack("<I", bytes(se.mem_read(plen, 4)))[0] if plen else 0
        if not buf or have < size:
            wd(plen, size)
            emu.set_last_error(10055)                # WSAENOBUFS
            return 0xFFFFFFFF
        e = bytearray(size)
        struct.pack_into("<IIII", e, 0, 0x20066, 0, 0, 0)   # XP1_IFS_HANDLES | orderly | guaranteed | ...
        e[16:32] = bytes.fromhex("e70f1ce62f44d1119a8700a0c91e80b4")      # MSAFD TCP provider id (Windows' own)
        struct.pack_into("<I", e, 32, 1001)                                 # dwCatalogEntryId
        struct.pack_into("<i", e, 36, 1)                                    # ProtocolChain.ChainLen
        struct.pack_into("<iiiiiiiiiiii", e, 0x60, 2, 2, 16, 16, 2, 1, 6, 0, 0, 0, 0, 0)
        e[0x60 + 48:0x60 + 48 + 4] = b"\0\0\0\0"
        nm = "MSAFD Tcpip [TCP/IP]".encode("utf-16-le")
        e[0x9C:0x9C + len(nm)] = nm
        se.mem_write(buf, bytes(e))
        return 1
    table.replace("ws2_32", "WSAEnumProtocolsW", enum_protocols, argc=3)

    # ------------------------------------------------------------ files
    def set_attributes(name, func, argv):
        return 1
    table.replace("kernel32", "SetFileAttributesW", set_attributes, argc=2)
    table.replace("kernel32", "SetFileAttributesA", set_attributes, argc=2)

    def set_info_by_handle(name, func, argv):
        h, cls, info, size = argv[0], argv[1] & 0xFFFFFFFF, argv[2], argv[3] & 0xFFFFFFFF
        fm = emu.get_file_manager()
        f = fm.get_file_from_handle(h) if hasattr(fm, "get_file_from_handle") else None
        path = getattr(f, "path", None)
        if cls in (4, 21) and info and path:         # FileDispositionInfo(Ex): delete on close
            flag = se.mem_read(info, 1)[0]
            if flag:
                fm.delete_file(path)
        return 1
    table.replace("kernel32", "SetFileInformationByHandle", set_info_by_handle, argc=4)

    # ------------------------------------------------------------ process creation attribute lists
    def init_attr_list(name, func, argv):
        lst, count, _flags, psize = argv[0], argv[1] & 0xFFFFFFFF, argv[2], argv[3]
        need = 0x30 + 0x18 * max(count, 1)
        have = struct.unpack("<Q", bytes(se.mem_read(psize, 8)))[0] if psize else 0
        if not lst or have < need:
            wq(psize, need)
            emu.set_last_error(ERROR_INSUFFICIENT_BUFFER)
            return 0
        se.mem_write(lst, b"\0" * need)
        return 1
    table.replace("kernel32", "InitializeProcThreadAttributeList", init_attr_list, argc=4)
    table.replace("kernel32", "UpdateProcThreadAttribute", lambda n, f, a: 1, argc=7)
    table.replace("kernel32", "DeleteProcThreadAttributeList", lambda n, f, a: 0, argc=1)
