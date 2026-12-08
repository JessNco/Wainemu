#!/usr/bin/env python3
"""Build the test fixtures with mingw-w64 into a directory (default ./build). Outputs are never committed.

    python3 tests/fixtures/build.py <outdir>
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent
CC = "x86_64-w64-mingw32-gcc"
# No CRT: the entry is start(), so the API trace holds only what the fixture itself calls.
NOCRT = ["-O1", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-e", "start",
         "-Wl,--subsystem,console", "-Wl,--no-insert-timestamp"]
FIXTURES = {
    "fx_apis": ["-lkernel32", "-ladvapi32", "-lwininet"],
    "fx_unpack": ["-lkernel32"],
    "fx_exc": ["-lkernel32"],
    "fx_extras": ["-lkernel32"],
    "fx_probe": ["-lkernel32"],
    "fx_loop": ["-lkernel32"],
    "fx_inject": ["-lkernel32", "-ladvapi32", "-lwininet"],
    "fx_sleep": ["-lkernel32"],
    "fx_antivm": ["-lkernel32", "-ladvapi32", "-luser32"],
    "fx_stealer": ["-lkernel32", "-lwininet"],
    "fx_downloader": ["-lkernel32", "-lwininet"],
    "fx_stub": ["-lkernel32"],
    "fx_c2check": ["-lkernel32", "-lwininet"],
    "fx_threads": ["-lkernel32"],
    "fx_apis2": ["-lkernel32"],
    "fx_strdec": ["-lkernel32"],
    "fx_sysdelay": ["-lkernel32"],
    "fx_manythreads": ["-lkernel32"],
    "fx_dpapi": ["-lkernel32", "-lcrypt32", "-lbcrypt", "-lwininet"],
    "fx_inner": ["-lkernel32", "-Wl,--dynamicbase", "-Wl,--image-base,0x180000000"],
}


def cc(name, libs, out, extra_inc=None):
    cmd = [CC, *NOCRT, str(SRC / f"{name}.c"), "-o", str(out / f"{name}.exe"), *libs]
    if extra_inc:
        cmd[1:1] = ["-I", str(extra_inc)]
    subprocess.run(cmd, check=True)


GO_FIXTURES = ["gx_hello", "gx_sched", "gx_net", "gx_stealer", "gx_browser"]


def build_go(out: Path):
    """Go fixtures (standard library only), cross-compiled for windows/amd64 with the toolchain that
    tests/fixtures/go/go.mod names (the go command fetches it from the Go module proxy if needed).
    Skipped, with a note, if no go command is installed; the Go tests then skip."""
    go = shutil.which("go")
    if go is None:
        print("go not found: Go fixtures not built", file=sys.stderr)
        return
    env = {**os.environ, "GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": "-mod=mod"}
    for name in GO_FIXTURES:
        r = subprocess.run([go, "build", "-trimpath", "-ldflags=-buildid=", "-o", str(out / f"{name}.exe"), f"./{name}"],
                           cwd=SRC / "go", env=env, capture_output=True, text=True)
        if r.returncode != 0:
            # Typically: the toolchain named in go.mod could not be fetched. The Go tests then skip.
            print(f"Go fixture {name} not built: {r.stderr.strip()[-400:]}", file=sys.stderr)
            return


def main(out: Path) -> int:
    if shutil.which(CC) is None:
        print(f"{CC} not found", file=sys.stderr)
        return 3
    out.mkdir(parents=True, exist_ok=True)
    for name, libs in FIXTURES.items():
        cc(name, libs, out)
    inner = (out / "fx_inner.exe").read_bytes()
    enc = bytes(b ^ ((0xA7 + i * 31) & 0xFF) for i, b in enumerate(inner))
    gen = out / "gen"
    gen.mkdir(exist_ok=True)
    rows = ",".join(str(b) for b in enc)
    (gen / "inner_blob.h").write_text(f"static const unsigned char inner_blob[] = {{{rows}}};\n"
                                      f"static const unsigned int inner_len = {len(enc)};\n")
    cc("fx_crypter", ["-lkernel32"], out, extra_inc=gen)
    build_go(out)
    # C++ with the normal (static) CRT: throw/catch goes through table-based SEH and RtlUnwindEx.
    subprocess.run([CC.replace("gcc", "g++"), "-O1", "-static", "-Wl,--no-insert-timestamp",
                    str(SRC / "fx_cxx.cpp"), "-o", str(out / "fx_cxx.exe")], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "build")))
