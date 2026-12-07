"""Compare two Speakeasy JSON reports (or two console logs) after dropping wall-clock fields.

usage: python -I determinism.py <a> <b>
"""
import json, sys

VOLATILE = {"timestamp", "emulation_total_runtime"}


def load(p):
    t = open(p, encoding="utf-8", errors="replace").read()
    try:
        j = json.loads(t)
    except ValueError:
        return [l for l in t.splitlines() if "seconds" not in l]
    for k in VOLATILE:
        j.pop(k, None)
    return j


a, b = load(sys.argv[1]), load(sys.argv[2])
if a == b:
    print("IDENTICAL")
else:
    sa, sb = json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True)
    i = next((n for n, (x, y) in enumerate(zip(sa, sb)) if x != y), min(len(sa), len(sb)))
    print("DIFFERENT at char", i, ":", repr(sa[max(0, i - 120):i + 80]), "vs", repr(sb[max(0, i - 120):i + 80]))
