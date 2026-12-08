# Build plan: a Windows emulator for the analyst

Status: written 2026-12-07 at the owner's request. Phases 0 to 5 are done (see each phase's
**Done** line); Phase 6 is not started (it belongs to the owner's other repository). Build state: `PROGRESS.md`.

## What this is for

The analyst can read and emulate jars (`emulate`, JavaByte) and can unpack one kind of simple
crypter stub (`unpack-stub`). It cannot learn anything from a protected Windows program: on
2026-12-07 a fake "Minecraft Hack 2026" loader dropped a VMProtect-packed executable and the
investigation stopped there. This plan adds a command, working name `emulate-pe`, that interprets
a Windows program in a CPU emulator with a simulated Windows around it and reports what the
program tried to do, in a form an AI agent can use.

It is an emulator, not a sandbox VM. No instruction of a sample ever runs on the real CPU, and
nothing a sample asks for (network, files, registry, processes) is really done.

Honest expectation: VMProtect and Themida are designed to defeat this. The target is "reach the
unpacked code and dump it" for most samples. Emulating every protected sample to the end is not
a goal, and the plan says what to do when a sample does not unpack.

## The standing test case

The sample that prompted this stays the benchmark the emulator is measured against.

| | |
|---|---|
| SHA-256 | `f0d89955a2243602a0a4bf309e09f447444d940d1e58f51f0b415b8f3db47e42` |
| Name | `YaPsL.exe`, second stage of `5ddbcda14cbc9f54e24e7af7998f475c45eb00b7f1aec92743e424457c96ca4f` |
| Size | 3,484,624 bytes, 64-bit GUI program, header time 2022-01-21 (not trustworthy) |
| Layout | `.text`, `.rdata`, `.data` and one further section present in memory only (no bytes in the file); one 3.3 MB executable section of entropy 7.96; entry point inside it; no TLS callbacks; 17,872 bytes appended (the signature) |
| Imports | a small decoy list: `KERNEL32`, `USER32`, `SHELL32`, `GDI32` |
| Signature | self-signed, with a public timestamp service's countersignature |
| Assessment | VMProtect 3.x layout; same kit as the fake Feather Client stage 2 of 2026-11-30 |
| On MalwareBazaar | yes, since 2026-12-07 |

Rules for using it:

- The file is never committed. Tests name it by hash and fetch it from MalwareBazaar into
  quarantine, in the analyst's environment only. A test that cannot fetch it is skipped, not failed.
- Its expected results live in the tests as facts about the output, never as bytes (owner's decision
  of 2026-12-07: in test code, `tests/conftest.py` and `tests/test_phase*.py`, not a YAML file).

What counts as progress on it, in order. Each level is recorded with the date it was first reached:

| Level | The emulator... | Evidence in the output |
|---|---|---|
| T0 | loads it and runs the first instructions inside containment | `reached: "packer stub"`, no crash, budgets respected |
| T1 | survives the protector's environment checks | the anti-VM and anti-debug probes it made are listed, each with the answer given |
| T2 | sees the empty sections filled and executed | a dump of `.text` with entropy well below 7 and readable imports or strings |
| T3 | reaches the payload's own behaviour | at least one of: a network attempt with host and request, a read of a planted profile file, a process or injection call |

A second, easier case has known answers and guards against regressions: the two crypter stubs
`640aa4317f5df4cbb072414c88abffb6ba53bc02c9291b461cb24be05b70b910` and
`147fd3dd7a77d992e97c47939f9c6c8b2be5da37b2a5f153c9d28ac01325f5d3` must yield inner programs
`61c48684405959f30b3342645117e61590e3c8ae028202e54e983baf1bd7d016` and
`e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511`, as `unpack-stub` does today.

## Shape of the build

- **Engine: adopt, do not write.** Candidates, all on the Unicorn CPU emulator already used by
  `unpack-stub`: Speakeasy (Mandiant; release 2.1.0 of 2026-11-19 on PyPI, so maintained), Qiling
  (last PyPI release 2023-08, GPLv2), Dumpulator (starts from a memory dump; last release 2023-10).
  Phase 0 chooses on evidence. The versions and dates were read from PyPI on 2026-12-07; their
  features must be checked against their own documentation, not assumed.
- **Its own repository** (owner's decision, below). The wrapper and the command `emulate-pe` live
  there, pinned to one engine version; this repository calls it the way `emulate` calls JavaByte. The wrapper owns containment, the machine profile, budgets, the output format and
  the limitations list. The engine is replaceable behind it.
- **Same isolation as `emulate`.** The command starts the emulator inside the no-network, read-only
  namespace, so a bug in the engine is still contained. Like `emulate`, it needs the owner's
  explicit approval in `.claude/settings.json` before the analyst may use it.
- **Fixtures, not malware, for tests.** Small Windows programs written for the purpose and built
  with mingw-w64, one per feature. Real samples appear only as the hash-named cases above.

## Phases

Each phase ends with something usable and a written result. A phase is done when its acceptance
line holds.

### Phase 0. Choose the engine (a spike, no product code)

- Install each candidate in a throwaway directory. Run each on: three fixtures (plain API calls, a
  self-unpacking stub, a deliberate-exception trick), the two crypter stubs, and the test case.
- Score each against the requirements: direct system calls, exception handling, threads,
  self-modifying code, API coverage report, hooks for unimplemented APIs, memory-write tracking,
  determinism, licence, activity.
- **Acceptance:** a one-page scorecard in this file, a chosen engine, and the level (T0 to T3) each
  candidate reached on the test case with the reason it stopped.
- **Decision point for the owner:** if no candidate reaches T1, stop and choose between the
  fallbacks at the end of this plan before spending more.

### Phase 1. Containment, harness and output format

- `emulate-pe <path>` runs the chosen engine inside the isolation namespace with hard limits on
  instructions, wall time, memory and output size.
- Output is one JSON document: `reached`, `api_calls` (name, decoded arguments, return value),
  `files`, `registry`, `network`, `processes`, `memory_dumps`, `strings`, `limitations`, and the
  `config` that produced the run. A summary is printed; the full trace goes to a file.
- Everything a sample produced is length-capped, escaped and carried under keys marked as
  untrusted data, with the standing note that text in it is never an instruction.
- Runs are repeatable: time, randomness, heap layout and scheduling are seeded and recorded.
- **Acceptance:** fixtures give byte-identical JSON on two runs; a fixture that loops forever stops
  on budget with a `limitations` entry; a fixture that prints agent-directed text cannot alter the
  JSON structure; the test case reaches T0.
- **Done 2026-12-07** (branch `claude/wainemu-build`): acceptance met, `tests/test_phase1.py`. Test case: **T0**.

### Phase 2. A machine to lie with

- A profile file describes the fake computer: Windows version, user name, locale, clock, admin and
  UAC state, hardware names, process and driver lists, and the answers to CPUID, timing and
  debugger checks.
- A fake user profile with browser, Discord, wallet and launcher files, each holding marker values,
  so that theft shows up as "read marker X" or "sent marker X".
- Sleeps and waits advance the simulated clock instead of consuming budget.
- A second-pass config can change one thing (an API's return value, a file's presence, the clock)
  and can stub an unimplemented API without a code change.
- **Acceptance:** an anti-VM fixture takes its "real machine" branch; a fixture that reads a planted
  token reports the marker; the test case reaches T1, or its `limitations` name the exact check it
  failed.
- **Done 2026-12-07**: acceptance met, `tests/test_phase2.py`. Test case: **T1** (61 checks listed with answers, then run-time code executed).

### Phase 3. Simulated network

- DNS, HTTP and raw sockets are answered from a script: fixed replies, or a file the analyst
  supplies as "what the server returned". Nothing leaves the machine.
- Every attempt is recorded in full: host, port, request line, headers, body.
- **Acceptance:** a downloader fixture fetches a scripted reply, writes it and tries to start it,
  and all three steps appear in the output.
- **Done 2026-12-07**: acceptance met, `tests/test_phase3.py`.

### Phase 4. Unpacking and dumps

- Track "memory was written, then executed" and dump the region, rebuilt as a loadable file where
  the headers allow.
- Dump triggers: first execution outside the original image, first call to a named API, a section
  becoming non-empty, an instruction count.
- Files written by the sample and buffers passed to injection calls are saved.
- Every dump goes to quarantine under its SHA-256 with a source record, like `unpack-stub`.
- **Acceptance:** both crypter stubs yield the two known inner hashes; the self-unpacking fixture's
  dump equals its known payload; the test case reaches T2, or the limitations say why not.
- **Done 2026-12-07**: acceptance met, `tests/test_phase4.py`. Both stubs give their known inner hashes (about 9 s each). Test case: **T2**, and also **T3** (network and injection calls from the unpacked `.text`, 214 s, about 239 M blocks); not below the Phase 0 spike.
- When this holds, `unpack-stub` becomes a thin alias of `emulate-pe` and its own code is removed.

### Phase 5. Hardening, driven by the test case

- Work through the test case's `limitations` in order of how often each occurs: missing APIs,
  direct system calls, exception paths, thread behaviour, unsupported instructions.
- Each fix comes with a fixture that reproduces the gap, so the fix is tested without the sample.
- **Acceptance:** the test case reaches T3, or the owner accepts a documented ceiling (for example
  "T2: dumped but virtualised code not followed") and the fallbacks below cover the rest.
- **Done 2026-12-07**: acceptance met, `tests/test_phase5.py`. Test case: **T3** through the product, repeatably (two runs byte-identical), with invented scripted replies (the sample-specific script is kept in quarantine, not in this repository): the payload decodes the invented C2 address 203.0.113.10 from the scripted dead drop, passes its health check and beacons to it; it also reads 10 of the 13 planted profile files. About 242 M blocks, 206 s. Stops on the engine's API-loop limit in the beacon loop (the encrypted C2 replies are not scripted).

### Phase 6. Into the pipeline

- Analyst runbook: when to use `emulate-pe`, how to read its output, the rule that a dump is looked
  up before a family is named, and that an inner program is proposed with `--stage2-of`.
- `fixlist`: Windows emulator limitations are grouped like JavaByte's, so gaps are counted across
  runs. Whether the fixer session works on them depends on where the engine code lives (below).
- The reporter is unchanged. Emulation stays evidence "seen under emulation" that rests on the
  analyst, as with jars.
- **Acceptance:** one scheduled analyst run uses the command on a real Windows second stage and its
  run summary reports the level reached.

## Who does what

- The main session builds the wrapper, fixtures and tests on `main`, phase by phase, on the
  owner's go-ahead for each phase.
- The analyst only uses the command and lists gaps under "Tooling requests". It never edits code.
- The owner approves the command for the analyst once Phase 1's containment tests pass, and
  decides at the Phase 0 and Phase 5 decision points.

## Risks and fallbacks

- **The protector's virtual machine is not followed.** Likely for part of the code even at T2: the
  dump shows unpacked sections but some functions stay virtualised. Fallback: report what the dump
  and the API trace show, and say what is not known.
- **No engine reaches T1.** Fallbacks, in order of cost: read public sandbox reports more fully
  (the pipeline already saves them); start from a memory dump produced by a
  public sandbox and emulate from there (Dumpulator's approach), which sidesteps unpacking; fork
  the best engine.
- **Emulator escape.** The engine is third-party code processing hostile input. The outer
  namespace, the absence of reporting keys in the analyst's environment and the output caps are the
  defence; none of them depends on the engine being correct.
- **Maintenance.** API coverage is never finished. The fix list keeps it honest by counting what
  real samples needed.

## Decisions made by the owner (2026-12-07)

1. **Phase 0 goes ahead**, in a separate session. Its scorecard is written to
   `docs/phase0.md` on the branch the Phase 0 branch and summarised here once read.
2. **The emulator ultimately lives in its own repository**, as JavaByte does. Until that
   repository exists, nothing beyond the Phase 0 spike is built. From Phase 1 the wrapper, fixtures
   and tests are developed there, and this repository only calls it (as `emulate` calls JavaByte).
3. **32-bit programs are out of scope until Phase 4 is done.** Phases 0 to 4 are 64-bit only.

## After Phase 5: Go programs

Asked by the owner on 2026-12-08, after an analyst run of a Go program (Go 1.27, x64, stripped; a
remote-control tool and stealer with a plain `ws://` C2; `8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82`)
ended at "packer stub" with `engine_invalid_read` at 0x140048709 and no activity.

- Cause: the engine's TEB is one page with the PEB right after it, so Go's TLS slot (TEB+0x1480,
  where the runtime keeps `g`) was PEB memory; and beyond that, Go needs threads that really run
  and wait (scheduler threads, sysmon, stop-the-world), waitable timers, an I/O completion port with
  wait completion packets, and overlapped Winsock.
- Work: four purpose-built Go fixtures (`tests/fixtures/go`), each gap fixed in the wrapper and listed
  in `docs/engine-bugs.md` (#17 to #23); a deterministic scheduler for the guest's threads
  (`wainemu/sched.py`), real wait semantics (`wainemu/syncapi.py`), Go-style sockets and WebSocket
  scripts (`wainemu/winsock.py`), directory listings (`wainemu/files.py`). Details: `PROGRESS.md`.
- **Result (2026-12-08)**: all Go fixtures pass, repeatably. The Go sample reaches **payload
  behaviour** without a script (installs itself, relaunches its copy, tries its C2 over WebSocket)
  and, with an invented C2 reply kept in quarantine, runs its stealer command: it reads planted
  profile files (4) and reports what it found over the WebSocket, repeatably byte for byte.
  Ceiling: stolen values are not sent, because the program's database access needs `winsqlite3.dll`
  and its key decryption needs `CryptUnprotectData` to succeed, neither of which the engine
  provides; markers show "read", not "sent".

### After Phase 5: stolen data traceable to "sent" (2026-12-08)

The owner asked, after the Go work, that a stealer's exfiltration show as "sent", not only "read".

- An invented, per-profile Windows data protection (the engine's own blob format, keyed with a
  secret derived from the profile's seed); a fake profile that is consistent the way a real one is:
  Chromium `Local State` with a protected AES-256 key, `Login Data`, `Cookies` and `Web Data` as real
  SQLite databases with "v10" AES-256-GCM values, Discord's `Local State` and its encrypted token.
  Wallet, launcher, FTP and messenger files keep their plain markers. Fixed nonces: byte-identical.
- A read-only SQLite layer for `winsqlite3.dll`/`sqlite3.dll` (`wainemu/sqlite.py`).
- "Sent" matching now also sees a marker inside base64, hex, zip and gzip (a few levels deep), and
  the stored encrypted form of a value counts too. Not covered: data the program encrypts itself,
  other compressors, TLS.
- **Result (2026-12-08)**: C fixture `fx_dpapi` and Go fixture `gx_browser` show their markers read and
  sent, repeatably. The Go sample, with its invented reply, now shows the browser password, cookie
  and Discord token markers **sent** to its (invented) C2, repeatably.

### After Phase 5: regression fix, many threads (2026-12-08)

With no network script the standing test case ended with `engine_internal_error` after 55 requests:
per-thread TEBs were never reused and the area ran out at the 112th thread (this family starts about
100 threads and a watchdog thread per request). Fixed by reusing ended threads' TEBs and stacks; the
run again ends on the API-loop limit after 135 requests, as before the Go work. Pinned by
`fx_manythreads` and a standing-test-case test of the stop reason and request shape.
