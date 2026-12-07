# Phase 0 scorecard: choosing the Windows emulation engine

Status: spike done 2026-12-07, branch `the Phase 0 branch of the private pipeline repository`. Fixtures and driver scripts are in
`spike/phase0/`. Samples, dumps and reports stayed in a quarantine directory outside the
repository and are referred to by SHA-256 only. 64-bit only, as decided.

**Recommendation: Speakeasy 2.1.0.** In the first attempt no engine reached T1. **In the second
attempt (end of this page), Speakeasy reached T3 on the test case, repeatably.**

## How it was run

- Each engine in its own virtual environment: `speakeasy-emulator` 2.1.0, `qiling` 1.4.6,
  `dumpulator` 0.2.6 (the latest on PyPI on 2026-12-07).
- Every emulator run went through `drivers/contain.sh`: empty environment, `unshare -n -r`,
  600 s wall clock, 8 GiB address space, 1 GiB file size, console output capped at 2 MB.
- **No network in the namespace, proven before the first sample run** (`drivers/netns_proof.sh`):
  connections to the local proxy port, 1.1.1.1:443 and 8.8.8.8:53 fail with "Network is
  unreachable", and pypi.org fails name resolution.
- All three samples were fetched from the handover store and verified by hash. None was run
  anywhere but inside an engine.
- Nothing a sample printed addressed an analyst or an AI. The test case's `.rdata` holds only filler
  words such as "Reset Save Offset Handle Locale".

## Scorecard

Legend: **R** = verified by running it here; **D** = read in the installed source or its documentation
only. "Fixture" names refer to `spike/phase0/fixtures/`.

| Criterion | Speakeasy 2.1.0 | Qiling 1.4.6 | Dumpulator 0.2.6 |
|---|---|---|---|
| Starts from a plain PE | yes (R) | yes, given a rootfs (R) | **no**: needs a minidump taken on real Windows (D) |
| Needs Windows files | **no**: own synthetic DLLs (R) | **yes**: real DLLs plus six registry hives. Ran here on Wine's PE DLLs (unpacked from the `libwine` .deb, never run) and empty generated hives (R) | the dump carries the real process memory, including Microsoft DLLs (D) |
| (a) API fixture: file, registry, HTTP | pass: file content, Run key and value, HTTP host, port and headers as events (R). The URL path is only in the API log | file and HTTP pass. `RegCreateKeyExA` is not implemented, so it falls into Wine code, which fails (R) | not run |
| (b) self-unpacking fixture | pass. The region is reported as dynamic code with its bytes, and `Sleep` is shown called from it (R) | pass. No built-in written-then-executed tracking (R) | not run |
| (c) VEH: `int3`, `ud2`, access violation, `Dr0` | **pass 3/3** (R) | **fail**: crashes at the `int3` (`struct.error`) (R) | `ZwRaiseException`/`ZwContinue` present (D) |
| Table-based SEH (C++ throw/catch, `RtlUnwindEx`) | **fail**: `RtlUnwindEx` loops until the API-loop limit (R) | fail: dies in Wine's msvcrt (`_lock` not implemented) (R) | real ntdll in the dump would do it (D) |
| Threads | **partial**: thread created, but it runs only after the main thread exits, and `WaitForSingleObject` returns at once (R) | worked in the fixture (thread=1) (R) | `ZwCreateThreadEx` present (D) |
| Direct `syscall` instruction | **ignored**: the instruction is a no-op (eax unchanged). A hook API exists to handle it (R) | ignored (R) | its whole design: emulates at the syscall layer, but only 34 of 463 declared syscalls have code (D) |
| Memory written then executed, and dumps | **built in**: `dynamic_code` snapshots (R). A dump-before-free hook took about 40 lines (R) | hooks only; the same dump hook worked (R) | hooks (D) |
| Hooks for APIs; stub one from config | per-API Python hooks, which also stub missing APIs (R). Config can only stub all unknown APIs to return 1 (D) | `set_api` enter/exit/replace hooks (R). No config stubs (D) | syscall hooks (D) |
| Missing-API report | unsupported API → run error naming it; stubbed ones only as log warnings (D/R) | "not implemented" log lines, collected by the driver (R) | `NotImplementedError` (D) |
| Files, registry and network simulation with capture | yes, as structured JSON events (R) | file and HTTP in the log; registry read-only from hives (R) | files only (D) |
| Determinism (two runs) | **identical** full JSON reports on 4 fixtures (R). Test case: see below | identical logs on 3 fixtures (R) | n/a |
| Speed | about 1.8 million instructions/s on the test case (R) | similar order (R) | n/a |
| Licence | MIT | GPLv2 (constrains the separate repository's licence) | BSL-1.0 |
| Maintenance (PyPI) | 2.0.0 and 2.1.0 released 2026-11-17 and 2026-11-19, a large rewrite | last release 2023-08-04 | last release 2023-10-02 |
| Wrapper work for Phases 1 to 4 | **smallest**: JSON report, limits, dynamic code and config already exist. Missing: a dump-trigger driver, syscall dispatch, per-API config stubs, a thread scheduler fix, SEH unwind fix | large: a legitimate rootfs, registry writes, VEH, structured output | blocked: no dump without running the sample on Windows |

## Known-answer cases: the two crypter stubs

| Stub | Expected inner | Speakeasy | Qiling |
|---|---|---|---|
| `640aa431…` | `61c48684…d016` | **exact match** (R) | **exact match** (R) |
| `147fd3dd…` | `e1c13d04…f511` | **exact match** (R) | **exact match** (R) |

- Both engines needed the same small driver hook: save any heap allocation holding a PE file just
  before `HeapFree`. The stubs zero the buffer before freeing it, so Speakeasy's built-in
  freed-region snapshot alone holds only zeros.
- Speakeasy ran each stub to completion (about 87 and 113 million instructions, about 40 s). Each
  went on into the inner program, which loaded `winhttp.dll` and then called `ExitProcess`.
- Qiling also got into the inner program, but was still running at the 540 s budget.

## The standing test case `f0d89955…7e42` (VMProtect 3.x layout)

| Engine | Level | Why it stopped |
|---|---|---|
| Speakeasy | **T0** (budget respected, no crash) | Wall-clock budget (540 s, about 1.0 billion instructions), still executing inside the protector's section `.L,Z`. |
| Qiling | **T0** | Budget (540 s). The protector's self-integrity step calls `ZwOpenFile`, `ZwCreateSection` and `ZwMapViewOfSection`, which are not implemented. The call fell through into Wine's ntdll, and the protector then made only `ZwClose(0)` calls; no section was unpacked. |
| Dumpulator | **not run** | Needs a minidump taken on real Windows, which would mean running the sample on a real CPU. |

What Speakeasy saw before the budget (R):

- One `HeapAlloc`.
- The protector opened its own file and mapped it with `ZwOpenFile`, `ZwCreateSection`,
  `ZwMapViewOfSection` and `ZwUnmapViewOfSection` (an integrity check).
- It set `.text` and `.SA7` RWX, and `.rdata`, part of `.SA7` and `.rsrc` RW, with `ZwProtectVirtualMemory`.
- It then decompressed into the memory-only sections:
  - `.text` went from empty to entropy 6.48, 89% non-zero. A linear disassembly decodes about 98%,
    with 818 `sub rsp,` prologues: it is real x64 code.
  - `.data` reached entropy 5.82.
  - `.rdata` stays at 7.64 and holds only filler words, no import names.
- No code in `.text` had run by the budget, no imports were resolved, and no anti-debug or anti-VM
  probe was visible as an API call.
- A second, instruction-bounded run (600 M instructions) saw no direct `syscall` instruction and no
  interrupt up to that point.
- So: **T0 reached. T1 not shown.** No environment check was observed before the budget; the checks
  VMProtect makes inline (PEB flags, CPUID, rdtsc, direct syscalls) are not logged by any engine
  without the instrumentation Phase 2 adds.
- **Short of T2**: `.text` was filled but never executed.
- The limiting factor is speed: the protector's virtualised loader had not finished in about a
  billion instructions.

Determinism on the test case (R): two Speakeasy runs, each stopped at exactly 600,000,000 instructions.
- Same in both: the stop PC (`0x1405014d3`), the API sequence, no direct syscalls, and identical
  `.text`, `.rdata`, `.data`, `.L,Z`, `.rsrc` and `.reloc`.
- **Not identical:** 509 bytes inside `.SA7` (offset `0xdebb0`) were still zero in one run and
  already filled in the other.
- So Speakeasy is deterministic on the fixtures but not on the protector. The likely cause (not
  proven) is a host-dependent input such as `rdtsc`, which Unicorn derives from the host clock.
- Phase 1's "seeded time" requirement must therefore cover `rdtsc` and `cpuid` with an instruction
  hook, not only the API clock.

## Recommendation

**Speakeasy 2.1.0.** Reasons:

1. It is the only engine that runs without Microsoft files: no DLLs or hives to source, so the
   containment and licensing story is clean.
2. It passed the most fixtures, and both stubs gave their known answers.
3. Its output is already structured JSON, deterministic across runs, with dynamic-code tracking,
   limits and a machine profile in its config. That is much of Phase 1 and part of Phase 4.
4. It is MIT-licensed and actively maintained (two releases in November 2026).
5. On the test case it went furthest: past the self-integrity mapping that stopped Qiling, through
   to a filled `.text`.

Qiling's only advantage seen was thread scheduling in one fixture. GPLv2, no release since 2023 and
the need for Windows DLLs outweigh it. Dumpulator answers a different question: "start from a public
sandbox's memory dump", the plan's second fallback. Keep it in mind for that, not as the engine.

## Risks

- **Direct syscalls are a silent no-op** in Speakeasy (and Qiling). VMProtect 3.x uses them for its
  anti-debug queries, so a run can take wrong branches without any limitation being recorded.
  Phase 2 must add a syscall dispatcher (the hook exists) before T1 can be judged.
- **SEH unwinding** (`RtlUnwindEx`) loops, and **threads** run only after the main thread ends.
  Both are Phase 5 items with fixtures already written (`fx_cxx`, `fx_extras`).
- **Speed:** about 1.8 M instructions/s inside a 10-minute budget gives about 1 billion
  instructions. VMProtect's loader may need more. Options:
  - raise the budget for this command;
  - cut Python per-instruction work: Speakeasy already avoids per-instruction hooks, so first
    profile where the time goes;
  - snapshot and resume across budget windows.
- The 2.x rewrite is new (released three weeks ago), so its API may still move. Pin the exact version.
- The test case may still never reach T2 inside any engine; the plan's fallbacks stand.

## Decision point for the owner

**No candidate reached T1.** Per the plan, stop and choose before spending more. Phase 0 suggests a
cheap option first: with Speakeasy, add a direct-syscall dispatcher, a longer budget and a
probe log (PEB/CPUID/rdtsc/syscall), then re-run the test case once (about a day of driver work).
The other choices are the plan's fallbacks: public sandbox reports, or a sandbox memory dump plus
Dumpulator-style emulation.

## What was verified and what was only read

- **Run here:**
  - every fixture result, the stub hashes and the test-case levels;
  - Qiling's need for DLLs and hives, and its loader crash on a DLL with no import table (worked
    around in `ql_driver.py`);
  - determinism on fixtures;
  - the namespace proof.
- **Read only:**
  - Dumpulator's capabilities: it was never run, as there is no legitimate dump;
  - Speakeasy's config-level stub option and its missing-API reporting paths;
  - the licences and the release dates (from PyPI).
  - The GitHub activity of the three projects was not checked: this session's GitHub access is
    limited to this repository.

## Second attempt (2026-12-07, Speakeasy 2.1.0)

Asked for by the owner after the first scorecard: one more attempt at the test case with a
direct-syscall dispatcher, deterministic `rdtsc`/`cpuid`, a PEB/TEB read log and a longer
budget. Driver: `spike/phase0/drivers/se_attempt2_driver.py`. New fixture: `fx_probe.c`
(inline `rdtsc`, `cpuid` and PEB checks).

**Budget kept at 10 minutes.** The request allowed up to 60 minutes per run. The original brief
sets 10 minutes per sample run as a fixed rule, so runs stayed at 560 s inside a 600 s outer limit.
In place of the longer budget:
- the driver writes a checkpoint every 5 s;
- the speed fix below meant the runs did not need a longer budget.

Runs of the test case: two full runs (`run1`, `run2`), plus two repeatability runs (`rep1`,
`rep2`) with the run-2 driver. All were inside the no-network namespace.

### Result: T3 reached (verified by running)

| Level | Evidence (run 2) |
|---|---|
| T0 | ran contained, budgets respected |
| T1 | protector and payload environment checks listed below, each with the answer given; execution continued past all of them |
| T2 | `.SA7` first executed at about 232 M blocks (264 s); `.text` first executed at `0x140042780` (about 235 M blocks, 309 s); imports resolved (see below) |
| T3 | network attempts with host and request, self-deletion, a mutex and 100 threads, from the payload's own code in `.text` |

**What made the difference: speed, not the dispatcher.**
- Speakeasy adds a per-instruction Python callback whenever it counts instructions. It does so if
  memory tracing, dynamic-code snapshots or an instruction limit is on.
- With all three off, Unicorn ran about 0.9 M basic blocks/s, against about 1.8 M instructions/s
  before.
- The protector needed about 235 M blocks (some billions of instructions) before it handed over to
  the payload: beyond the first attempt's reach.
- No direct `syscall` instruction was executed at any point. The protector reached the kernel only
  through ntdll exports, which Speakeasy implements.

**Stop reason (run 2):** Speakeasy's API-loop limit (5,000 calls with no new call site) in
`wininet.InternetSetOptionA`, at 371 s. The payload was cycling through its C2 retry loop because
Speakeasy's canned HTTP replies are not what it expects. Run 1 stopped earlier, at the first
`HttpSendRequestA`, on a Speakeasy bug (next section).

### Speakeasy bug found (worked around in the driver)

- `HttpSendRequestA/W` read the DWORD arguments `dwHeadersLength` and `dwOptionalLength` as full
  64-bit stack slots. The payload left garbage in the upper half (`0x8b8b3300000088`), and the
  handler tried to allocate that much and died with `MemoryError`.
- The same pattern shows in the fixture log: `dwFlags` is displayed as
  `INTERNET_FLAG_RELOAD|0x100000000`.
- The driver masks the two arguments. A wrapper should mask every DWORD argument, or the bug should
  be reported upstream.

### Environment checks seen, and the answer each got

By the protector (VMProtect stub, in `.L,Z`), all through ntdll exports:

| Check | Answer given |
|---|---|
| `ZwOpenFile` + `ZwCreateSection` + `ZwMapViewOfSection` of its own file (integrity) | success; Speakeasy maps the real file bytes |
| `ZwQuerySystemInformation(SystemBasicInformation)` | success |
| `ZwQueryInformationProcess(ProcessBasicInformation)` | success |
| `ZwSetInformationProcess(class 0x15)`, twice | success |
| `ZwQueryInformationThread(class 0)` | success |
| `ZwSetInformationThread(class 4)`, twice | success |
| `ZwDelayExecution(0)` | returned at once |
| `rdtsc` | about 107,500 reads, each answered from a fixed counter (+0x2400 per read) |
| `cpuid` leaf 1 (also with ECX `0x40000000`) | Unicorn's Haswell model, hypervisor bit clear |
| PEB reads | `+0x18` Ldr (10 times), `+0x30` (3), `+0x120` (3), `+0x10` ImageBase; TEB `+0x60` (17), `+0x10` |

`BeingDebugged` (PEB `+0x2`) and `NtGlobalFlag` (`+0xBC`) were **not** read directly. The
protector's anti-debug path seen here is the `Zw*` calls above.

By the payload (unpacked `.text`):

| Check | Answer given |
|---|---|
| `cpuid` 0, brand string `0x80000002-4` | "GenuineIntel", "Intel Core Processor (Haswell)". This is a QEMU-style brand string, not a retail one, and a possible tell. |
| `RegOpenKeyExW(HKLM\HARDWARE\DESCRIPTION\System\BIOS)` | `ERROR_FILE_NOT_FOUND` (2), a tell, yet the payload continued |
| `GetEnvironmentVariableW("windows_tracing_logfile")`, `GetFileAttributesW("C:\BVTBin")` | not found. These two are known probes for the Defender emulator. |
| `CreateToolhelp32Snapshot` + `Process32*W` | Speakeasy's process list of 10 entries |
| `Thread32First/Next` | one thread |
| `GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN)` | 1920 x 1080 |
| `EnumDisplayDevicesW` | one device with **empty** name and description strings: a tell |
| `GetLogicalProcessorInformation`, `GlobalMemoryStatusEx`, `GetSystemInfo` | Speakeasy defaults |
| `GetUserNameW` / `GetComputerNameW` | `speakeasy_user` / `speakeasy_host`: obvious tells, to be fixed in the Phase 2 machine profile |
| `GetUserDefaultUILanguage` | `0xFFFF`: an invalid answer from Speakeasy |
| `GetTickCount`, `GetTickCount64`, `QueryPerformanceCounter`, `Sleep` (random 26–873 ms) | simulated clock |
| `WriteProcessMemory` into ntdll, three times (5–6 bytes; one at `NtProtectVirtualMemory`) | success. This looks like hooking or patching; the other two targets have no export name in Speakeasy's synthetic ntdll. |

### Payload behaviour seen (T3 evidence; data from the sample, hosts defanged, none contacted)

- **Files:**
  - renamed and deleted its own file (`FileDispositionInformationEx`, `FileRenameInformation`,
    `DeleteFileW`);
  - created mutex `Global\<8 hex digits>`.
- **HTTPS (port 443, `InternetConnectA`):**
  - `GET /health` to a relay host (name withheld here; reported through the usual channels);
  - `GET /getPage/<page name withheld>?return_content=false` to `api.telegra[.]ph`;
  - `POST /` with a 136-byte JSON-RPC body to `matic.rpc.sentio[.]xyz`, then to
    `polygon-bor-rpc.publicnode[.]com` and `rpc-polygon.blockmachine[.]io`. The body is
    `{"jsonrpc":"2.0","method":"eth_call","params":[{"to":"<contract address withheld>…`, SHA-256
    `f83a8817…37f9`.
  - User agent: a Chrome 129 / Windows NT 11.0 string.
- **Reading:** a `/health` check on a relay, then a telegra.ph page, then a Polygon smart-contract
  `eth_call` across several public RPC endpoints. This is consistent with resolving the C2 address
  from a blockchain dead drop. That is an inference from the API trace, not verified.
- **Threads:** 150 `CreateThread` calls, 100 thread starts recorded (one per request, with
  `WaitForSingleObject` timeouts of 15 s).

### The unpacked image (run 2)

- `.text` holds real x64 code and has executed: entropy 6.48, 89% non-zero.
- **Imports resolve:**
  - `.rdata` holds 82 import-table pointers into Speakeasy's kernel32, user32, gdi32 and shell32;
  - `.data` holds runtime-resolved pointers into wininet, advapi32, ws2_32, winhttp, msvcrt and
    ntdll.
- **Readable strings are few:** 46 ASCII (8 or more characters) in `.rdata`, 29 in `.data`, plus
  a few UTF-16. The hosts and paths above were never visible statically; they appeared only in
  API arguments at run time.
- Nothing seen addressed an analyst or an AI.
- Dumps of `.text`, `.rdata`, `.data` and `.SA7` are in quarantine under their SHA-256, as is each
  run's result JSON.

### Repeatability

**Identical across three runs** (verified by running): `run2`, `rep1` and `rep2` (the last two ran in
parallel) agree on all of the following:
- 239,752,670 blocks;
- the stop (`api_loop_limit` at `0x1400375dc`);
- `.text` first executed at block 235,003,887;
- every recorded API event with its arguments and return value (the first 3,000 are stored);
- the `cpuid` answers, the PEB/TEB/KUSER reads and the HTTP bodies;
- the SHA-256 of every section at the end.

`rdtsc` was fixed 107,537 times with no first-run misses. Every site was hooked before the run,
or when its section first executed. This settles the first attempt's non-determinism: it came from
`rdtsc` reading the host clock.

### Next obstacle and its size

1. **Network replies (Phase 3), the main one.**
   - The payload loops on its C2 retry because Speakeasy answers every request with the same canned
     reply. Getting past it needs scripted replies:
     - a `/health` answer;
     - a telegra.ph page;
     - a JSON-RPC `eth_call` result encoding a C2 address.
   - That address would be invented, never a real one. All of this is Phase 3 work.
   - Size: moderate. The reply format can be read from the payload's parsing code or guessed from
     the request.
2. **Machine profile (Phase 2).** Fix the names `speakeasy_user`/`speakeasy_host`, the missing BIOS
   key, the empty display device and the invalid UI language. The payload did not stop on them
   here, but later stages may.
3. **Speakeasy argument-width bug.** Mask DWORD arguments in the wrapper, or fix upstream. It is
   small but crashes runs.
4. **Not needed on this sample:** direct syscalls (none were made). Keep the dispatcher for other
   VMProtect builds.

### Verified by running versus read only

- **Verified by running:**
  - the levels and timings, the checks with their answers, the API arguments and hosts;
  - the import pointers and string counts;
  - the HttpSendRequest crash and its fix;
  - the speed difference, and its cause, shown by turning the counting options off.
- **Read or inferred only:**
  - the purpose of each `Zw*` information class (0x15, 4, 0) and of the ntdll patches;
  - the dead-drop reading of the network sequence;
  - that `C:\BVTBin` and `windows_tracing_logfile` are Defender-emulator probes (from public
    knowledge, not checked here).
