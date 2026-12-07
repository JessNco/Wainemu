# Phase 0 spike: Windows emulation engine evaluation

Throwaway evaluation code for `docs/windows-emulator-phase0.md`. Not product code; nothing here is
imported by the analysis pipeline. Compiled fixtures, samples, dumps, reports and virtual environments are kept
outside the repository and are never committed.

## Fixtures (`fixtures/`, built with mingw-w64: `fixtures/build.sh <outdir>`)

| File | Tests | Passing output |
|---|---|---|
| `fx_apis.c` | file write, Run-key registry value, WinINet HTTP GET to a `.invalid` host | `fx-apis: done`, plus the file, registry and URL in the emulator's log |
| `fx_unpack.c` | XOR-decode a function into `VirtualAlloc` memory, `VirtualProtect` to RX, call it | `fx-unpack: 0x1337`; `Sleep(1234)` called from the allocated region |
| `fx_exc.c` | vectored exception handler: `int3`, `ud2`, write to address 0, `CONTEXT.Dr0` read | `fx-exc: 3/3 dr0=0` |
| `fx_cxx.cpp` | C++ throw/catch: table-based SEH, `RaiseException` + `RtlUnwindEx`, normal CRT start-up | `fx-cxx: caught 42` |
| `fx_extras.c` | `CreateThread` + wait; a direct `syscall` instruction (NtClose, number 0x0F) | `fx-extras: thread=1 sys=C0000008` |

Each fixture writes `C:\result_<name>.txt` and calls `OutputDebugStringA` with its result line.

## Drivers (`drivers/`)

| File | Purpose |
|---|---|
| `contain.sh` | runs one engine command with an empty environment, `unshare -n -r` (no network), 600 s wall clock, 8 GiB address space, 1 GiB file size, 2 MB console cap |
| `netns_proof.sh` | shows that connections fail inside that namespace (run before any sample) |
| `se_summary.py` | summarises a Speakeasy JSON report (events, dynamic code, carving PE files) |
| `se_dump_driver.py` | Speakeasy library run that dumps PE files from allocations before `HeapFree` / exec `VirtualProtect` (crypter stubs) |
| `se_testcase_driver.py` | Speakeasy library run for the VMProtect test case: section state at stop, direct syscalls, interrupts |
| `make_qiling_rootfs.py` | builds a Qiling rootfs from Wine's PE DLLs (extracted from the `libwine` .deb, never run) and empty registry hives |
| `ql_driver.py` | Qiling run with missing-API capture and the same dump trigger as `se_dump_driver.py` |
| `determinism.py` | compares two reports/logs with wall-clock fields removed |

Engines were installed each in its own venv: `pip install speakeasy-emulator` (2.1.0),
`pip install qiling` (1.4.6), `pip install dumpulator` (0.2.6).
