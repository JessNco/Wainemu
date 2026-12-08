"""The contained half of emulate-pe. Runs only as `python -I -m wainemu.inner <job.json>` inside
the namespace that `wainemu.containment.build_command` creates. It locks the filesystem down,
proves there is no network, and only then reads and emulates the sample."""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path


def main(job_path: str) -> int:
    job = json.loads(Path(job_path).read_text())
    out = Path(job["out"])
    quarantine = Path(job["quarantine"])
    from . import containment
    try:
        containment.lock_down([out, quarantine])
        evidence = containment.verify([out, quarantine])
    except Exception as e:  # noqa: BLE001
        (out / "containment_failed.json").write_text(json.dumps({"error": str(e)[:500]}))
        print(f"containment failed, sample not emulated: {e}", file=sys.stderr)
        return 70

    from . import engine, report
    from . import profile as profmod
    from .netscript import NetScript
    from .sanitize import text

    override = job.get("override") or {}
    prof = profmod.load_profile(job.get("profile"), override)
    net = NetScript(job.get("netscript_data"), Path(job["netscript_dir"]) if job.get("netscript_dir") else None)
    budget = engine.Budget(**job["budget"])
    triggers = engine.DumpTriggers(**job["triggers"])
    settings = {
        "wainemu": __import__("wainemu").__version__, "engine": engine.ENGINE_VERSION,
        "budget": job["budget"], "dump_triggers": job["triggers"],
        "profile_sha256": profmod.digest(prof),
        "profile": {"os": prof["os"], "user": prof["user"]["name"], "computer": prof["computer"]["name"],
                    "locale": prof["locale"], "clock": prof["clock"], "timing": prof["timing"], "cpu": prof["cpu"]},
        "network_script_sha256": profmod.digest(job.get("netscript_data") or {}),
        "network_script": net.describe(),
        "override_sha256": profmod.digest(override),
        "override": override,
        "repeatability": {"clock_start": prof["clock"]["start_time"], "random_seed": prof["clock"]["random_seed"],
                          "tsc": "counter from timing.tsc_start, +tsc_step_per_read per read",
                          "cpuid": "answers from the cpu profile over Unicorn's model",
                          "heap": "engine allocator, deterministic for the same inputs",
                          "scheduling": "the process's threads take turns: at a blocking wait, a yield, a thread's end, and every "
                                        f"{budget.quantum_blocks} blocks; next is the first ready thread after the "
                                        "current one in creation order (wainemu.sched)",
                          "clock": f"simulated: 1 ms per {budget.drift_blocks} blocks, sleeps and timeouts move it, "
                                   "and when every thread waits it jumps to the earliest timeout",
                          "python_hash_seed": 0},
        "containment": {k: v for k, v in evidence.items() if k != "environment"},
    }
    try:
        sess = engine.Session(Path(job["sample"]), out, quarantine, prof, net, budget, triggers, override)
    except engine.Unsupported as e:
        doc = {"schema": __import__("wainemu").SCHEMA, "reached": "not started",
               "stop": {"reason": "unsupported_input", "detail": text(str(e), 300)},
               "limitations": [{"kind": "unsupported_input", "detail": text(str(e), 300), "count": 1}],
               "config": settings}
        (out / "result.json").write_text(json.dumps(doc, indent=1))
        return 3
    try:
        sess.run()
    except Exception as e:  # noqa: BLE001  the engine crashed; still report what was seen
        sess.limit("wrapper_error", f"the emulation stopped on an internal error: {type(e).__name__}")
        (out / "wrapper_error.txt").write_text(traceback.format_exc()[-8000:])
    doc = report.build(sess, settings)
    (out / "result.json").write_text(json.dumps(doc, indent=1))
    # Full API trace, sanitized, one call per line.
    with open(out / "trace.jsonl", "w") as t:
        rep = json.loads(sess.se.get_json_report())
        n = 0
        for r in rep.get("runs", []):
            for e in r.get("events", []):
                if e.get("event") != "api":
                    continue
                if n >= budget.max_trace_events:
                    break
                t.write(json.dumps({"untrusted_api": text(e["api_name"], 128), "pc": e.get("pos", {}).get("pc"),
                                    "untrusted_args": [text(a.get("display", a.get("value")), 512) for a in e.get("args", [])],
                                    "ret": text(e.get("return_value"), 32)}) + "\n")
                n += 1
    (out / "run.json").write_text(json.dumps({"wall_seconds": round(sess.wall, 2), "blocks": sess.stats["blocks"],
                                              "blocks_per_second": int(sess.stats["blocks"] / max(sess.wall, 1e-6))}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
