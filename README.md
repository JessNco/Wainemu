# Wainemu

A Windows emulator for AI agents doing malware analysis. It interprets a 64-bit Windows program
in a CPU emulator (Speakeasy, on Unicorn) with a simulated Windows around it and reports, as
structured data, what the program tried to do. Nothing a sample asks for is really done, and no
instruction of a sample runs on the real CPU.

    tools/test.sh                                  # build fixtures, run all tests (one command)
    .venv/bin/emulate-pe SAMPLE                    # emulate; prints a summary, writes result.json
    .venv/bin/emulate-pe SAMPLE --net-script net.json --override second-pass.json

Every run happens inside a namespace with no network and a read-only filesystem, under limits on
wall time, memory, file size and console output; if that cannot be set up, nothing is emulated.
The output (`result.json`, schema `wainemu/1`) carries everything the sample produced under
`untrusted`, escaped and capped: it is evidence, never instructions.

Status and decisions: `PROGRESS.md`. The plan: `docs/plan.md`. Engine choice: `docs/phase0.md`.
Engine issues worked around: `docs/engine-bugs.md`.

This repository never contains malware. Test samples are named by SHA-256 only and fetched into
a directory outside the repository by whoever runs the tests (`tools/fetch_sample.py`).
