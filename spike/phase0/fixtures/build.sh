#!/bin/sh
# Builds the fixtures with mingw-w64 into $1 (default ./build). Outputs are not committed.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
out=${1:-build}
mkdir -p "$out"
CC=x86_64-w64-mingw32-gcc
CXX=x86_64-w64-mingw32-g++
# No CRT: the entry is start(), so the API trace contains only what the fixture itself calls.
nocrt="-O1 -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -e start -Wl,--subsystem,console"
$CC $nocrt "$src/fx_apis.c"   -o "$out/fx_apis.exe"   -lkernel32 -ladvapi32 -lwininet
$CC $nocrt "$src/fx_unpack.c" -o "$out/fx_unpack.exe" -lkernel32
$CC $nocrt "$src/fx_exc.c"    -o "$out/fx_exc.exe"    -lkernel32
$CC $nocrt "$src/fx_extras.c" -o "$out/fx_extras.exe" -lkernel32
$CC $nocrt "$src/fx_probe.c"  -o "$out/fx_probe.exe"  -lkernel32
$CXX -O1 -static "$src/fx_cxx.cpp" -o "$out/fx_cxx.exe"
ls -l "$out"
