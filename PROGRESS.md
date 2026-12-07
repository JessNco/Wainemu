# Progress

Build of Phases 1 to 4 of `docs/plan.md` (64-bit only). Engine: Speakeasy, pinned
`speakeasy-emulator==2.1.0` (the version `docs/phase0.md` evaluated). Branch `claude/wainemu-build`.

## Where things are

| Phase | State |
|---|---|
| 1. Containment, harness, output | **done 2026-12-07**, test case T0 |
| 2. Machine profile, fake user | **done 2026-12-07**, test case T1 |
| 3. Scripted network | **done 2026-12-07** |
| 4. Unpacking and dumps | **done 2026-12-07**, test case T2 (and T3) |
| 5. Hardening on the test case | **done 2026-12-07** (scope extended by the owner that day), test case T3 with invented replies, repeatably |
| 6 | out of scope (belongs to the owner's other repository) |

## Status

Phase 5's acceptance line holds; the build stops here (Phase 6 belongs to the owner's other repository).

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
| threads run only after the creating thread (300+ threads) | `wainemu/threads.py`: a waited-on thread runs at the wait | `fx_threads` |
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
- Threads that are never waited on still run after the creating thread; scheduling is cooperative.
- Direct-syscall numbers cover the Windows 10 x64 low range only.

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
| `pytest` | PyPI | tests |
| `requests`, `pyzipper` | PyPI | `tools/fetch_sample.py` only |
| `mingw-w64` | Ubuntu packages | building the fixtures |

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
