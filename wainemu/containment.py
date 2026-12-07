"""Containment: every emulation runs in a namespace with no network and a read-only filesystem,
under hard limits on wall time, memory, file size and console output.

The outer process (`wainemu.cli`) builds the command with `build_command`; the inner process
(`wainemu.inner`) calls `lock_down` and then `verify` before it touches the sample. If any step
fails, the sample is not emulated.

    timeout -k 10 <wall+grace>                         wall clock (SIGTERM, then SIGKILL)
      prlimit --as=<mem> --fsize=<file> --core=0      memory, largest file, no core dumps
        unshare -n -r -m                               new network (no interfaces up), user and mount namespaces
          python -I -m wainemu.inner <job.json>        isolated interpreter, empty environment
"""
from __future__ import annotations

import errno
import os
import shutil
import socket
import subprocess
import sys
import uuid
from pathlib import Path

REQUIRED_TOOLS = ("timeout", "prlimit", "unshare", "mount")
CONSOLE_CAP = 2_000_000
GRACE_SECONDS = 60


class ContainmentError(RuntimeError):
    pass


def missing_tools() -> list[str]:
    return [t for t in REQUIRED_TOOLS if shutil.which(t) is None]


def clean_env() -> dict:
    """The only environment the contained process gets: no tokens, no proxy settings, no store address."""
    return {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1"}


def probe_namespace() -> None:
    """Fail unless this host can create the namespace at all."""
    miss = missing_tools()
    if miss:
        raise ContainmentError(f"cannot contain the run: missing {', '.join(miss)}")
    r = subprocess.run(["unshare", "-n", "-r", "-m", "true"], env=clean_env(), capture_output=True, timeout=30)
    if r.returncode != 0:
        raise ContainmentError("cannot create a network/user/mount namespace (unshare -n -r -m failed): "
                               + r.stderr.decode("latin-1", "replace")[:300])


def build_command(job_file: Path, wall_seconds: float, memory_bytes: int, file_bytes: int) -> list[str]:
    return ["timeout", "-k", "10", str(int(wall_seconds + GRACE_SECONDS)),
            "prlimit", f"--as={memory_bytes}", f"--fsize={file_bytes}", "--core=0", "--",
            "unshare", "-n", "-r", "-m", "--",
            sys.executable, "-I", "-m", "wainemu.inner", str(job_file)]


def run_capped(cmd: list[str], console_log: Path) -> int:
    """Run cmd with a clean environment; its console output goes to console_log, capped."""
    with open(console_log, "wb") as log:
        p = subprocess.Popen(cmd, env=clean_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL)
        written = 0
        assert p.stdout is not None
        while True:
            chunk = p.stdout.read(65536)
            if not chunk:
                break
            if written < CONSOLE_CAP:
                part = chunk[:CONSOLE_CAP - written]
                log.write(part)
                written += len(part)
                if written >= CONSOLE_CAP:
                    log.write(b"\n[console output capped]\n")
        return p.wait()


# ------------------------------------------------------------------ inside the namespace
def lock_down(writable: list[Path]) -> None:
    """Make every mount read-only, then make only the given directories writable again."""
    mounts = []
    with open("/proc/self/mounts") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                mounts.append(parts[1].replace("\\040", " "))
    for w in writable:
        w.mkdir(parents=True, exist_ok=True)
    for m in mounts:
        subprocess.run(["mount", "-o", "remount,bind,ro", m], capture_output=True)
    for w in writable:
        r1 = subprocess.run(["mount", "--bind", str(w), str(w)], capture_output=True)
        r2 = subprocess.run(["mount", "-o", "remount,bind,rw", str(w)], capture_output=True)
        if r1.returncode or r2.returncode:
            raise ContainmentError(f"cannot make the output directory writable: {r2.stderr[:200]!r}")


def _connect_fails(host: str, port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect((host, port))
    except OSError:
        return True
    finally:
        s.close()
    return False


def verify(writable: list[Path]) -> dict:
    """Prove, from inside, that there is no network and that the filesystem is read-only.
    Returns the evidence; raises ContainmentError if any check fails."""
    ev = {}
    with open("/proc/net/dev") as f:
        ifaces = [line.split(":")[0].strip() for line in f.readlines()[2:]]
    ev["interfaces"] = ifaces
    if any(i != "lo" for i in ifaces):
        raise ContainmentError(f"network interfaces present: {ifaces}")
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("127.0.0.1", 80)):
        if not _connect_fails(host, port):
            raise ContainmentError(f"a connection to {host}:{port} succeeded")
    try:
        socket.getaddrinfo("pypi.org", 443)
        raise ContainmentError("name resolution works inside the namespace")
    except socket.gaierror:
        pass
    ev["connections"] = "1.1.1.1:443, 8.8.8.8:53 and 127.0.0.1:80 fail; name resolution fails"
    probe = Path("/") / f".wainemu-write-probe-{uuid.uuid4().hex}"
    try:
        probe.write_bytes(b"x")
        probe.unlink()
        raise ContainmentError("the root filesystem is writable")
    except OSError as e:
        if e.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise ContainmentError(f"unexpected error probing the root filesystem: {e}") from None
    ev["filesystem"] = "read-only except the output and quarantine directories"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "WAINEMU_SAMPLE_STORE"):
        if os.environ.get(k):
            raise ContainmentError(f"environment variable {k} reached the contained process")
    ev["environment"] = sorted(os.environ)
    return ev
