"""Directory handles and handle-based file queries, as Go's os package uses them.

Go (1.23 and later) lists a directory by opening it (CreateFileW with FILE_FLAG_BACKUP_SEMANTICS)
and reading entries with GetFileInformationByHandleEx(FileIdBothDirectory(Restart)Info or
FileFullDirectory(Restart)Info), after GetVolumeInformationByHandleW. The engine cannot open a
directory, so os.ReadDir and filepath.Glob saw nothing: a stealer's search of a profile folder
found no files. Here a directory that exists in the emulated file system opens as a directory
handle and lists its entries (from the configured and planted files).
"""
from __future__ import annotations

import fnmatch
import ntpath
import os
import struct
import zlib

FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
INVALID = 0xFFFFFFFFFFFFFFFF
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_ARCHIVE = 0x20
ERROR_NO_MORE_FILES = 18
ERROR_INVALID_PARAMETER = 87
ERROR_MORE_DATA = 234
VOLUME_SERIAL = 0x5A3C1E27
FS_FLAGS = 0x03E706FF        # NTFS on Windows 10, including FILE_SUPPORTS_OPEN_BY_FILE_ID


class DirHandle:
    """An open directory: its path and the position of a listing."""

    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.ref_cnt = 0
        self.id = 0
        self.name = ""
        self.address = None


def install(sess, table):
    emu, se = sess.emu, sess.se
    ft = sess.prof["clock"]

    def fm():
        return emu.get_file_manager()

    def wd(a, v):
        if a:
            se.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def entries(path):
        """The directory's children: (name, is_dir, size), in a fixed order."""
        out = []
        for name, is_dir in fm().find_matching_entries(path.rstrip("\\") + "\\*"):
            size = 0
            if not is_dir:
                size = file_size(path.rstrip("\\") + "\\" + name)
            out.append((name, is_dir, size))
        # Names as configured (the engine lowercases them); keep the configured spelling where known.
        spelled = {}
        for p in fm().walk_files():
            d = path.rstrip("\\").lower() + "\\"
            if p.lower().startswith(d):
                first = p[len(d):].split("\\")[0]
                spelled[first.lower()] = first
        out = [(spelled.get(n, n), d, s) for n, d, s in out]
        out.sort(key=lambda e: e[0].lower())
        return [(".", True, 0), ("..", True, 0)] + out

    def file_size(path):
        try:
            f = fm().get_emu_file(path)
            host = getattr(f, "path", None) or (f.get("path") if isinstance(f, dict) else None)
            if host and os.path.exists(host):
                return os.path.getsize(host)
        except Exception:  # noqa: BLE001
            pass
        return 0

    # ------------------------------------------------------------------ opening a directory
    def create_post(wide):
        def cb(name, argv, ret):
            if (ret & 0xFFFFFFFFFFFFFFFF) not in (INVALID, 0xFFFFFFFF):
                return None
            flags = argv[5] & 0xFFFFFFFF
            disp = argv[4] & 0xFFFFFFFF
            if not flags & FILE_FLAG_BACKUP_SEMANTICS or disp not in (3, 4):     # OPEN_EXISTING, OPEN_ALWAYS
                return None
            try:
                path = emu.read_mem_string(argv[0], 2 if wide else 1)
            except Exception:  # noqa: BLE001
                return None
            if path.startswith("\\\\?\\"):
                path = path[4:]
            full = fm().get_full_path(path)
            if not fm().is_directory(full):
                return None
            h = emu.get_handle_table().new_handle(DirHandle(full))
            try:
                fm().record_open(full, handle=h, disposition=disp, access=argv[1] & 0xFFFFFFFF)
            except Exception:  # noqa: BLE001
                pass
            emu.set_last_error(0)
            return h
        return cb
    table.post("kernel32", "CreateFileW", create_post(True))
    table.post("kernel32", "CreateFileA", create_post(False))

    def dir_of(h):
        o = emu.get_handle_table().get(h)
        return o if isinstance(o, DirHandle) else None

    # ------------------------------------------------------------------ volume information
    def volume_info_by_handle(name, func, argv):
        h, vname, vlen, pserial, pmaxc, pflags, fsname, fslen = argv[:8]
        if vname and vlen & 0xFFFFFFFF:
            se.mem_write(vname, b"\0\0")
        wd(pserial, VOLUME_SERIAL)
        wd(pmaxc, 255)
        wd(pflags, FS_FLAGS)
        if fsname and (fslen & 0xFFFFFFFF) >= 5:
            se.mem_write(fsname, "NTFS\0".encode("utf-16-le"))
        return 1
    table.replace("kernel32", "GetVolumeInformationByHandleW", volume_info_by_handle, argc=8)

    # ------------------------------------------------------------------ listing
    def filetime():
        k = sess.sched.k32() if sess.sched else None
        return (k.boot_time if k is not None else 0x01DB5E2A00000000)

    def pack_entry(cls, name, is_dir, size, idx):
        nm = name.encode("utf-16-le")
        attrs = FILE_ATTRIBUTE_DIRECTORY if is_dir else FILE_ATTRIBUTE_ARCHIVE
        t = filetime()
        alloc = (size + 4095) & ~4095
        if cls in (10, 11):        # FILE_ID_BOTH_DIR_INFO
            hdr = struct.pack("<IIqqqqqqIIIBx24s2xq", 0, idx, t, t, t, t, size, alloc, attrs, len(nm), 0, 0, b"\0" * 24,
                              0x10000 + idx)
        else:                      # FILE_FULL_DIR_INFO
            hdr = struct.pack("<IIqqqqqqIII", 0, idx, t, t, t, t, size, alloc, attrs, len(nm), 0)
        rec = hdr + nm
        return rec + b"\0" * (-len(rec) % 8)

    def info_by_handle_ex(name, func, argv):
        h, cls, buf, size = argv[0], argv[1] & 0xFFFFFFFF, argv[2], argv[3] & 0xFFFFFFFF
        d = dir_of(h)
        if d is None:
            return func(argv) if func else 0
        if cls in (11, 15):        # restart
            d.pos = 0
            cls -= 1
        if cls not in (10, 14):
            if cls == 0:           # FileBasicInfo
                t = filetime()
                se.mem_write(buf, struct.pack("<qqqqI4x", t, t, t, t, FILE_ATTRIBUTE_DIRECTORY))
                return 1
            if cls == 1:           # FileStandardInfo
                se.mem_write(buf, struct.pack("<qqIBB2x", 0, 0, 1, 0, 1))
                return 1
            if cls == 9:           # FileAttributeTagInfo
                se.mem_write(buf, struct.pack("<II", FILE_ATTRIBUTE_DIRECTORY, 0))
                return 1
            emu.set_last_error(ERROR_INVALID_PARAMETER)
            return 0
        ents = entries(d.path)
        if d.pos >= len(ents):
            emu.set_last_error(ERROR_NO_MORE_FILES)
            return 0
        out = b""
        prev_off = None
        while d.pos < len(ents):
            rec = pack_entry(cls, *ents[d.pos][:3], d.pos)
            if len(out) + len(rec) > size:
                break
            if prev_off is not None:
                out = out[:prev_off] + struct.pack("<I", len(out) - prev_off) + out[prev_off + 4:]
            prev_off = len(out)
            out += rec
            d.pos += 1
        if not out:
            emu.set_last_error(ERROR_MORE_DATA)
            return 0
        se.mem_write(buf, out)
        return 1
    table.replace("kernel32", "GetFileInformationByHandleEx", info_by_handle_ex, argc=4)

    def info_by_handle(name, func, argv):
        d = dir_of(argv[0])
        if d is None:
            return func(argv) if func else 0
        t = filetime()
        se.mem_write(argv[1], struct.pack("<IqqqIIIIII", FILE_ATTRIBUTE_DIRECTORY, t, t, t, VOLUME_SERIAL, 0, 0, 1,
                                          0, zlib.crc32(d.path.lower().encode()) & 0xFFFF))
        return 1
    table.replace("kernel32", "GetFileInformationByHandle", info_by_handle, argc=2)

    def file_type(name, func, argv):
        if dir_of(argv[0]) is not None:
            return 1               # FILE_TYPE_DISK
        return func(argv) if func else 0
    table.replace("kernel32", "GetFileType", file_type, argc=1)
