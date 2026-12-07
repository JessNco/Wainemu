"""Build a Qiling x8664 Windows rootfs without any Microsoft file.

Qiling needs (a) DLL files to read export tables from and (b) six registry hive files. Microsoft's
are not obtainable legitimately without a Windows licence and install, so this uses:
  - the PE-format DLLs of Wine (LGPL), taken as plain files from the distribution's `libwine`
    package with `apt-get download libwine && dpkg-deb -x` (nothing installed, Wine never run);
  - empty hive files (a root key only) written here in the "regf" format.

usage: python -I make_qiling_rootfs.py <extracted-libwine-dir> <rootfs-dir>
"""
import shutil, struct, sys
from pathlib import Path


def empty_hive(name: str) -> bytes:
    hdr = bytearray(0x1000)
    struct.pack_into("<4sII", hdr, 0, b"regf", 1, 1)
    struct.pack_into("<IIIII", hdr, 0x14, 1, 5, 0, 1, 0x20)     # major, minor, type, format, root cell
    struct.pack_into("<I", hdr, 0x28, 0x1000)                    # size of the hbins
    struct.pack_into("<I", hdr, 0x1FC, 0)
    cs = 0
    for i in range(0, 0x1FC, 4):
        cs ^= struct.unpack_from("<I", hdr, i)[0]
    struct.pack_into("<I", hdr, 0x1FC, cs)
    hbin = bytearray(0x1000)
    struct.pack_into("<4sII", hbin, 0, b"hbin", 0, 0x1000)
    nk = bytearray(0x5C)
    struct.pack_into("<2sH", nk, 0, b"nk", 0x2C)                 # KEY_HIVE_ENTRY | NO_DELETE | COMP_NAME
    struct.pack_into("<IIIIIIIIIIII", nk, 0x10, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                     0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0)
    struct.pack_into("<HH4s", nk, 0x48, 4, 0, b"ROOT")
    cell = struct.pack("<i", -(len(nk) + 4)) + nk
    hbin[0x20:0x20 + len(cell)] = cell
    free_at = 0x20 + len(cell)
    struct.pack_into("<i", hbin, free_at, 0x1000 - free_at)
    return bytes(hdr + hbin)


def main():
    wine, root = Path(sys.argv[1]), Path(sys.argv[2])
    sysdir = root / "Windows" / "System32"
    sysdir.mkdir(parents=True, exist_ok=True)
    for dll in (wine / "usr/lib/x86_64-linux-gnu/wine/x86_64-windows").glob("*.dll"):
        shutil.copy(dll, sysdir / dll.name)
    reg = root / "Windows" / "registry"
    reg.mkdir(parents=True, exist_ok=True)
    for h in ("SECURITY", "SAM", "SOFTWARE", "SYSTEM", "HARDWARE", "NTUSER.DAT"):
        (reg / h).write_bytes(empty_hive(h))
    print("rootfs ready:", root)


if __name__ == "__main__":
    main()
