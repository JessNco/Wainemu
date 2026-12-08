# Progress

Build of Phases 1 to 5 of `docs/plan.md` (64-bit only), then Go support (branch `claude/go-support`,
2026-12-08; see "After Phase 5: Go programs" below). Engine: Speakeasy, pinned
`speakeasy-emulator==2.1.0` (the version `docs/phase0.md` evaluated).

## Where things are

| Phase | State |
|---|---|
| 1. Containment, harness, output | **done 2026-12-07**, test case T0 |
| 2. Machine profile, fake user | **done 2026-12-07**, test case T1 |
| 3. Scripted network | **done 2026-12-07** |
| 4. Unpacking and dumps | **done 2026-12-07**, test case T2 (and T3) |
| 5. Hardening on the test case | **done 2026-12-07** (scope extended by the owner that day), test case T3 with invented replies, repeatably |
| 6 | out of scope (belongs to the owner's other repository) |
| After 5: Go programs | **done 2026-12-08** on `claude/go-support`: Go fixtures pass repeatably; the Go sample reaches payload behaviour (details below) |

## Status

Phase 5's acceptance line holds; the build stops here (Phase 6 belongs to the owner's other repository).
Go support (after Phase 5) is in `main` (82dd1c2); the follow-up "stolen data traceable to sent" is on
`claude/go-support`: `tools/test.sh` on 2026-12-08: **64 passed, 0 failed, 1 skipped** (samples in
quarantine; 13 min; after the many-threads fix). The skip is the standing test
case's scripted run, whose network script was not available in this container (expected). Without
`go`, the Go fixture tests skip; without samples, the sample tests skip.

`tools/test.sh` on 2026-12-07: **50 passed, 0 failed, 0 skipped** (samples in quarantine; 12 min).
Without samples and without `WAINEMU_SAMPLE_STORE`, the 7 sample tests are skipped and 43 pass.

| Case | Result |
|---|---|
| Crypter stub `640aa431…` | inner `61c48684…d016` dumped, 6.9 M blocks, about 9 s |
| Crypter stub `147fd3dd…` | inner `e1c13d04…f511` dumped, 7.2 M blocks, about 9 s |
| Test case `f0d89955…7e42`, no script | **T3** in 214 s (`.text` executes at block 234.6 M; network and injection calls from it) |
| Test case with its network script (kept in quarantine as `scripts/<sha256>-network.json`, because it reveals the sample's request paths; `tests/cases/example-network.json` is a generic invented example) | **T3**, repeatable byte for byte, 206 s, 241.9 M blocks: the payload's relay health check fails, it reads the scripted dead drop, decodes the **invented** C2 address 203.0.113.10, passes that host's health check and sends encrypted beacons to it; it reads 10 planted profile files (browser, wallet, messenger, launcher, FTP). Stops on the engine's API-loop limit in its beacon loop. |

Each phase's acceptance tests are in `tests/test_phase1.py` .. `test_phase5.py`. Nothing the samples
produced addressed an analyst or an AI.

### Phase 5 work, by how often each gap occurred on the test case

| Gap (count on the test case) | Fix | Fixture |
|---|---|---|
| unscripted network exchanges (34 to 49) | invented network script; `HttpQueryInfo` status follows the script; `reply_reads` shows where replies are parsed | `fx_c2check` |
| APIs answered only from their declaration (14 kinds, 1 to 3 calls each) | `wainemu/missing.py` | `fx_apis2`, `fx_sysdelay` (direct syscall) |
| threads run only after the creating thread (300+ threads) | `wainemu/threads.py`: a waited-on thread runs at the wait (replaced by `wainemu/sched.py` in the Go work) | `fx_threads` |
| C++ unwinding loop (from Phase 0, not hit by this sample) | `wainemu/sehfix.py` | `fx_cxx` |
| strings decrypted in place were invisible | image dumped at the end of the run | `fx_strdec` |
| unsupported instructions | none occurred on the test case; nothing to fix | n/a |

How the network script was found (no indicators here; roles only): the `reply_reads` probe showed a
substring search over the health reply, whose needle the end-of-run dump showed in clear; the
dead-drop reply is searched for a JSON key; the image holds an AES S-box, and the payload's own
embedded relay entry decrypts as AES-256-CBC with an IV prefix to `host:port`. The script carries
the invented `203.0.113.10:443` in that format. The key and the sample's strings stay in quarantine.

### Remaining gaps (documented ceiling for this build)
- C2 replies are encrypted with a scheme not worked out; the payload's tasks after check-in are not
  reached. Planted-file theft shows as "read" but not "sent", because the beacons are encrypted with
  the payload's own code (marker matching on the wire cannot see through it).
- (Fixed by the Go work: threads now run interleaved, preemptively and deterministically.)
- Direct-syscall numbers cover the Windows 10 x64 low range only.

## After Phase 5: Go programs (branch `claude/go-support`, 2026-12-08)

Task: make Go programs run far enough to show their behaviour. Trigger: an analyst run of a Go 1.27
x64 remote-control tool and stealer (`8e2b2383…dd82`, stripped, plain `ws://` C2) ended at
"packer stub" with `engine_invalid_read` at 0x140048709 after 11 s, with no activity recorded.

### What the Go runtime needs that the engine did not give (each fixed in the wrapper, each with a fixture)

| Need (where Go uses it) | Engine gap (docs/engine-bugs.md) | Fix | Fixture |
|---|---|---|---|
| TLS slot in the TEB: `g` lives at `gs:[0x1480+8*i]` after `TlsAlloc` (`runtime.wintls`) | #17: TEB is 0x1000 bytes, the PEB follows it, TLS kept in Python; one TEB for all threads | `sched.py`: per-thread 0x2000-byte TEBs, GS follows the running thread; TLS APIs use the TEB | `gx_hello` |
| Real OS threads: sysmon, Ms started by `startm`/`newm`, stop-the-world for GC | #11: threads run only after the creating run ends | `sched.py`: all threads in one engine run, own registers/stack/TEB, deterministic round robin | all |
| Blocking waits with timeouts: `semasleep` (`WaitForSingleObject`, `WaitForMultipleObjects` with a timeout), `usleep` (high-resolution waitable timer) | #19: waits return at once, timers do nothing | `syncapi.py`: events, semaphores, mutexes, waitable timers, threads; simulated clock that jumps to the earliest timeout when every thread waits | `gx_sched` |
| netpoll: completion port, `GetQueuedCompletionStatusEx`, wait completion packets (`NtCreate/Associate/CancelWaitCompletionPacket`) for timed sleeps | #20 | `syncapi.py` | `gx_sched`, `gx_net` |
| Time: `nanotime` reads KUSER_SHARED_DATA InterruptTime | (the engine writes it when its clock moves) | the clock moves 1 ms per 100,000 blocks and by sleeps/timeouts | `gx_sched` |
| Last error read from TEB+0x68 after every system call | #18 | `syncapi.py` keeps both | `gx_net` |
| Resolver `GetAddrInfoW`; sockets: `WSASocketW` + IOCP, `ConnectEx` via `WSAIoctl`, `WSASend`/`WSARecv` overlapped, `SetFileCompletionNotificationModes`, `WSAGetOverlappedResult`, `CancelIoEx` | #21 | `winsock.py` | `gx_net`, `gx_stealer` |
| HTTP from Go's own client (raw sockets, not WinINet) | the script's `http` rules served WinINet only | `winsock.py`: a connection with no `tcp` rule whose first bytes are an HTTP request is answered from the `http` rules | `gx_net`, `gx_stealer` |
| WebSocket C2 (`Sec-WebSocket-Accept` checked by clients such as gorilla/websocket) | none (script feature) | `tcp` rule `"websocket": {"messages_text": [...], "mode": "turns"|"after_handshake"}`: computed accept, framed server messages, client frames unmasked into `untrusted.network.websocket_messages` and marker matching | `gx_net` |
| `os.ReadDir`/`filepath.Glob`: directory handle + `GetFileInformationByHandleEx(File*DirectoryInfo)` | #22 | `files.py` | `gx_stealer` |
| `GetAdaptersAddresses`, `WSAEnumProtocolsW`, `PowerRegisterSuspendResumeNotification` (runtime, net) | #23 | `missing.install_more`, from the profile (adapter gateway and DNS added to the default profile) | `gx_hello` (no declaration-only answers) |
| CPU checks (`cpuid` leaves 0, 1, 7; `xgetbv`) | none: Unicorn's model with the profile's vendor/brand was enough | none | `gx_hello` |
| Vectored exception handlers (`AddVectoredExceptionHandler/ContinueHandler`) | none: registered by the engine; no exception occurred in the fixtures or the sample | none | n/a |
| A child process (the sample relaunches its installed copy): the engine runs it as a new run | the scheduler adopted only the first run | `Sched.new_run`: each run starts a fresh scheduler state at its first block | the Go sample |

Fixtures (`tests/fixtures/go`, standard library only, built by `tests/fixtures/build.py` with the Go
toolchain that `go.mod` names; binaries never committed): `gx_hello` (file write, console),
`gx_sched` (goroutines, channels, a mutex, a timer, a ticker, sleeps), `gx_net` (net/http GET; raw TCP
WebSocket upgrade with accept check, a masked client frame, a server frame), `gx_stealer` (globs the
planted Discord token store, reads it, POSTs the token). Tests: `tests/test_go.py` (each fixture's
expected line, repeatability of two runs byte for byte, the unscripted case, and the Go sample).

Also added: `untrusted.console`, what the program writes to its standard output and error (up to
64 KB, escaped): for Go it carries the runtime's own fatal-error text and stack trace, which name
exactly what a run missed. (Suggested in the earlier build session's notes, below.)

Notes forwarded from the earlier build session (session_019uk4aEH7QdpXAD4XqsVFTe, its own Go 1.24
hello-world on an unpushed branch) were checked against this work: the TEB/PEB overlap as the cause
of the analyst's crash (confirmed: the first run of `gx_hello` here showed the same `PEB+0x480`
reads and the same crash in `runtime.stdcall`), the wait completion packet calls, and real thread
interleaving as the main blocker (confirmed and done). Its TEB fix (moving the PEB, a second TEB
page shared by all threads) was not used: here each thread has its own TEB, since Go's `g` slot is
per thread.

### The Go sample (`8e2b2383…dd82`)

- No script: the runtime starts (4 threads), `main` runs, it installs a copy of itself under the
  user's local application data with a Run key, relaunches the copy (a child process, emulated as
  the next run), and the copy connects to its hard-coded C2 address and sends a WebSocket upgrade;
  the unscripted 404 makes it retry with sleeps until the engine's API-loop limit. Level:
  **payload behaviour**.
- With the invented reply kept in quarantine (`scripts/<sha256>-network.json`: a WebSocket upgrade
  and one command message naming the program's own stealer command, found statically from the
  string switch of its command handler, pclntab-named, never executed): it sends its hello
  (host name and user id from the fake profile), runs the stealer, reads 4 planted files (Chrome
  Local State, Login Data, Cookies; the Discord token store, found by a directory search), and
  sends its stealer report (browser and wallet paths found) over the WebSocket. Repeatable byte for
  byte. Level: **payload behaviour**.
- (Ceiling at first: stolen values not sent, for lack of SQLite and of a profile whose keys
  unprotect. Lifted the same day, see "Stolen data traceable to sent" below.) The run ends on the engine's API-loop limit in the
  program's persistence re-check loop (about 6 simulated hours after start).
- Nothing the sample produced addressed an analyst or an AI.

### Stolen data traceable to "sent" (owner's decision of 2026-12-08, done the same day)

The owner chose to build what was the ceiling above. What was done:

| Piece | Where | Proven by |
|---|---|---|
| Invented data protection: the engine's own `CryptProtectData`/`CryptUnprotectData` blob format (DPAPI version and provider id, description "wainemu invented data protection"), keyed with a secret derived only from the profile's seed and SID (engine bug #24) | `wainemu/fakesecrets.py`, set up in `engine._build` | `fx_dpapi` (round trip) |
| Consistent fake profile: Chromium `Local State` with `encrypted_key` = base64("DPAPI" + protected AES-256 key); `Login Data`, `Cookies`, `Web Data` as real SQLite databases whose password, cookie and card values are "v10" + nonce + AES-256-GCM of the marker; Discord's `Local State` (own key) and its token store with `dQw4w9WgXcQ:` + base64(v10 of the marker token). Fixed nonces. Plain-marker files (wallets, launchers, FTP, messenger, documents) unchanged; one new planted file (`discord-local-state`); every marker unique | `wainemu/profile.py` (`planted_files`) | `test_phase2.py` (each encrypted value decrypts to its marker under the profile's key; the databases are real) |
| SQLite for `winsqlite3.dll` and `sqlite3.dll`, read-only, from the emulated file (also a copy the program made, traced back to the planted file); other calls fail and are listed as `sqlite_unsupported`; every database and statement in `untrusted.sqlite` (engine bug #25) | `wainemu/sqlite.py` | `fx_dpapi`, `gx_browser` |
| "Sent" matching: plain, UTF-16, base64, hex of the marker; the stored encrypted form (and its base64/hex); inside base64 runs, zip members and gzip streams found in anything sent (HTTP bodies, socket data, WebSocket payloads), up to three levels. Not covered: data the program encrypts or compresses otherwise itself, TLS | `wainemu/report.py` (`unwrap`) | `gx_browser` (posts a zip) |
| AES-GCM through BCrypt | the engine's own (worked as is) | `fx_dpapi` |

Dependency decision: the owner approved `cryptography`; it was not needed. The engine already
depends on pycryptodome (its DPAPI and BCrypt use it), so the planted values are built with the
same library; no new package was added, and pycryptodome is now pinned in `pyproject.toml`
(4.7.0, the version installed with the engine).

Test changes, with equal or stronger assertions: `test_phase2.py` no longer requires every
planted file to contain its marker in clear (encrypted files contain its encrypted form, and the
test now decrypts it with the profile's key and compares); `fx_stealer` (C) sends the token as
stored, so the test checks the stored encrypted form in the request body instead of the clear
marker; both still require "read" and "sent".

Result: `fx_dpapi` "rt=1 key=32 pw=20 sent", `gx_browser` "passwords=1 cookies=1 tokens=1 sent=200",
markers read and sent, repeatable. The Go sample with its invented reply: Chrome Login Data and
Cookies (read from its own temp copies through winsqlite3) and the Discord token are decrypted and
**sent** in its stealer report over the WebSocket; repeatable byte for byte; level payload
behaviour.

### Regression fixed: threads beyond the 111th (found by the owner, 2026-12-08)

Symptom: with no network script, the standing test case and three relatives ended with
`engine_internal_error` (standing case at pc 0x140035837, after 55 unscripted requests) instead of
the engine's API-loop limit in the payload's C2 retry loop. Cause: the scheduler gave each thread a
TEB from a fixed area below 4 GB (room for 111) and never took one back; this family starts about
100 threads and then a watchdog thread per request, so the 112th `CreateThread` raised "no room
for another TEB" inside the handler. It cut the run short: 55 of 135 requests, 2,493 of 5,534 API
calls. Fix (`wainemu/sched.py`): an ended thread's TEB and stack are reused once it is no longer the
running thread (all of them when a new run starts), zeroed first; if the area still fills with live
threads, any free range below 4 GB is used. Now the run ends as the pre-Go build did (checked against
a run of commit 63aee37 in its own environment): API-loop limit, 135 requests in the same rounds,
5,534 API calls, 238.8 M blocks (old: 238.6 M). One difference, expected: within each round two
requests made by different threads at about the same time come out in the other order, because
threads now really interleave instead of running one after another. Tests: fixture `fx_manythreads`
(220 threads, at most about 100 alive; fails without the fix at thread 111) and
`test_test_case_unscripted_stops_where_it_did_before_the_go_work` (stop reason, request count and
round shape, compared by shape so that no host or path of the sample is in the repository).

### Open points for the owner (Go work)

- The engine's API-loop limit (5,000 calls with no new call site) ends long idle loops of Go programs
  (every timer and netpoll wake is an API call). It ended the sample's run after its persistence
  re-check loop had run for about 6 simulated hours, which is a reasonable end; a higher limit only
  makes runs longer.

### Decisions (Go work)

1. **One engine run, many threads, switched by the wrapper** (not the engine's run queue): the
   engine's model (a thread is a later run) cannot express threads that wait for each other. The
   switch happens after an API call returns (registers are then complete), at the first block after
   a blocking `syscall`, or in the block hook (preemption), never inside a guest callback.
2. **Deterministic order**: the next thread is the first ready one after the current one in creation
   order; preemption every 100,000 blocks (`Budget.quantum_blocks`); the clock moves 1 ms per
   100,000 blocks (`Budget.drift_blocks`). Both are recorded in `config` and `threads`.
3. **When every thread waits forever** the run ends with stop reason `all_threads_waiting` (nothing
   can happen any more), rather than letting a wait return early.
4. **Per-run scheduler state**: a child process or an initializer is a new engine run; its first
   thread starts a new scheduler state, and the previous run's summary is kept in
   `threads.earlier_runs`.
5. **Sockets complete synchronously when they can** (as Windows does for data already there); a
   receive is left pending only when the scripted peer still has something to say after the
   program's next send; otherwise it returns 0 bytes (peer closed). This keeps runs deterministic.
6. **Go toolchain**: the fixtures name Go 1.27.0 in `go.mod` (the sample's release line); the `go`
   command fetches that toolchain from the Go module proxy if it is not installed. go.dev itself was
   not reachable from this container; the proxy is Go's own distribution channel.
7. **Sample-specific script in quarantine only**, as for the standing test case; the repository's
   tests check only that its hosts are WebSocket rules and that it is not an `http` script.

## How to run

    tools/test.sh                       # whole suite; creates .venv on first use
    .venv/bin/emulate-pe SAMPLE [--net-script net.json] [--override second-pass.json] [--profile p.json]

Needs: Python 3.10+, mingw-w64 (`apt-get install mingw-w64`) to build the fixtures, util-linux
(`unshare`, `prlimit`, `mount`, `timeout`) for containment, and unprivileged user namespaces.

Tests that need a real sample are skipped unless the sample is already in quarantine
(`$WAINEMU_QUARANTINE/samples/<sha256>`, default `~/.local/share/wainemu/quarantine`) or
`WAINEMU_SAMPLE_STORE` is set in the environment (never written into the repository).

## Layout

| Path | What |
|---|---|
| `wainemu/cli.py` | `emulate-pe`: checks the input, refuses output inside a repository, proves the namespace can be made, starts the contained process, prints a summary |
| `wainemu/containment.py` | command line of the containment (timeout, prlimit, unshare -n -r -m); inside: read-only remount of every mount except output and quarantine, and the proof (only `lo`, connections fail, no DNS, root not writable, no proxy/store variables) |
| `wainemu/inner.py` | the contained process: lock down, verify, then emulate; writes result.json, trace.jsonl, run.json |
| `wainemu/engine.py` | the Speakeasy session: block-counting budget, first-execution tracking, rdtsc/cpuid, PEB/TEB/KUSER read log, dumps, engine patches |
| `wainemu/apihooks.py` | one hook per API (so the engine handler runs once): allocations, frees, protect, injection writes, profile answers, dump triggers, overrides |
| `wainemu/syscalls.py` | direct `syscall` dispatcher |
| `wainemu/sched.py`, `wainemu/syncapi.py` | threads, waits, timers, completion ports, the simulated clock (Go work) |
| `wainemu/winsock.py` | overlapped Winsock, `GetAddrInfoW`, HTTP over raw sockets, WebSocket scripts (Go work) |
| `wainemu/files.py` | directory handles and listings (Go work) |
| `wainemu/profile.py`, `wainemu/data/default_profile.json` | machine profile and fake user profile with markers |
| `wainemu/netscript.py` | scripted network |
| `wainemu/dumps.py` | quarantine store, PE carving and rebuild |
| `wainemu/report.py`, `wainemu/sanitize.py` | output document; escaping and capping of sample data |
| `tests/` | tests per phase; `tests/fixtures/*.c` and `build.py` (fixtures built at test time, never committed) |
| `docs/engine-bugs.md` | engine issues worked around, for upstream |

## Decisions taken, and why

1. **This repository is the emulator's own repository** (plan, owner decision 2). The package is
   `wainemu`, the command `emulate-pe`.
2. **Budget unit: basic blocks**, counted by one Python block hook. Speakeasy's instruction limit
   adds a per-instruction callback (Phase 0 lesson); blocks are the cheapest deterministic count.
   Wall time is a second budget (default 540 s inside a 600 s outer limit).
3. **No containment bypass in the CLI.** Every run, fixtures included, goes through the namespace.
   Only `tests/test_phase1.py` calls the containment functions directly, to test them.
4. **Read-only filesystem**, not only no network: every mount is remounted read-only inside the
   mount namespace, and only the output and quarantine directories are writable again. Verified
   from inside before the sample is read; any failure means nothing is emulated (exit 4).
5. **Untrusted data layout**: everything derived from the sample is under the top-level
   `untrusted` object or in keys named `untrusted_*`, escaped to printable ASCII and capped
   (`wainemu/sanitize.py`). Backslashes are not escaped (Windows paths stay readable).
6. **`reached`** is one of `not started`, `packer stub` (only code that was in the file ran; for an
   unpacked program that is its own code), `unpacked code` (code written at run time ran),
   `payload behaviour` (network, process/injection or a planted-file read, made by run-time code,
   or by the program itself if it has no run-time code).
7. **Repeatability**: result.json has no wall-clock values or host paths (those are in run.json);
   start time, seed, TSC start and step are in the profile and recorded in `config`.
8. **Default network answers** (no script): unknown names resolve to 203.0.113.200 (TEST-NET-3),
   HTTP gets 404 with an empty body, sockets get no data; each unscripted exchange is a limitation.
   The engine's canned replies are switched off.
9. **Expected results as test code, not YAML.** The plan names `tests/winemu-cases.yaml`; the
   expectations live in `tests/conftest.py` (hashes) and the phase tests. The owner agreed (2026-12-07).
11. **Sample-specific network scripts stay in quarantine** (owner, 2026-12-07): they would reveal a
    sample's request paths. The repository holds only a generic invented example.
10. **Dumps**: the allocation or region as found, plus carved/rebuilt PE variants; duplicates are
    not saved twice, except that an explicit trigger (named API, block count) is always listed.

## Dependencies

| Package | From | Why |
|---|---|---|
| `speakeasy-emulator==2.1.0` (brings unicorn 2.1.4, capstone, pefile, pydantic) | PyPI | the engine chosen in Phase 0 |
| `pycryptodome==4.7.0` (already brought by the engine; now pinned because `wainemu.fakesecrets` imports it) | PyPI | the invented data protection and the encrypted planted values |
| `pytest` | PyPI | tests |
| `requests`, `pyzipper` | PyPI | `tools/fetch_sample.py` only |
| `mingw-w64` | Ubuntu packages | building the fixtures |
| Go toolchain (`go` 1.24.7 was installed; it fetches go1.27.0 named in `tests/fixtures/go/go.mod`) | go.dev distribution via the Go module proxy (`golang.org/toolchain`) | building the Go fixtures (optional: Go tests skip without `go`) |

## Safety record

- Namespace proof run in this container before the first sample run (2026-12-07):
  `spike/phase0/drivers/netns_proof.sh` printed "Network is unreachable" for 127.0.0.1, 1.1.1.1:443
  and 8.8.8.8:53, a name-resolution failure for pypi.org, and "NO NETWORK". Each emulate-pe run
  also proves it from inside (`config.containment` in result.json).
- Samples were fetched by hash into `~/.local/share/wainemu/quarantine/samples` (outside the
  repository) and verified. Dumps are in `.../quarantine/dumps`. Nothing from them is committed.

## Known gaps

- Direct-syscall numbers are the Windows 10 x64 low range only; others are logged as limitations.
- The PEB/TEB/KUSER read log and the probe list cover the common checks, not all of them.
