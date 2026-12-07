#!/usr/bin/env python3
"""Fetch a test sample by SHA-256 from the sample store named in WAINEMU_SAMPLE_STORE.

Samples are real malware. They are never committed: this writes one into a quarantine directory
outside the repository and verifies its hash. The store's address is deliberately not in this
repository; whoever runs the tests supplies it. A sample that cannot be fetched means the test
that needs it is skipped.

    WAINEMU_SAMPLE_STORE=https://... python3 -I tools/fetch_sample.py <sha256> <quarantine dir>
"""
import hashlib
import io
import os
import re
import sys
from pathlib import Path

LIMIT = 60 * 1024 * 1024


def main() -> int:
    if len(sys.argv) != 3 or not re.fullmatch(r"[0-9a-f]{64}", sys.argv[1]):
        print(__doc__)
        return 2
    sha, dest = sys.argv[1], Path(sys.argv[2]).resolve()
    base = os.environ.get("WAINEMU_SAMPLE_STORE", "").rstrip("/")
    repo = Path(__file__).resolve().parent.parent
    if not base.startswith("https://"):
        print("WAINEMU_SAMPLE_STORE is not set: skipping")
        return 3
    if dest == repo or repo in dest.parents:
        print("the quarantine directory must be outside the repository")
        return 2
    import pyzipper
    import requests
    r = requests.get(f"{base}/s/{sha}.zip", timeout=120)
    if r.status_code != 200 or len(r.content) > LIMIT:
        print(f"not available (HTTP {r.status_code})")
        return 3
    with pyzipper.AESZipFile(io.BytesIO(r.content)) as z:
        z.setpassword(b"infected")
        info = z.infolist()[0]
        data = z.read(info) if info.file_size <= LIMIT else b""
    if hashlib.sha256(data).hexdigest() != sha:
        print("hash mismatch: nothing written")
        return 1
    dest.mkdir(parents=True, exist_ok=True)
    (dest / sha).write_bytes(data)
    print(dest / sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
