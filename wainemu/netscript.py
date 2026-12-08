"""The scripted network: every DNS, HTTP and socket exchange is answered from a script.

Nothing leaves the machine (the emulator also runs in a namespace with no network at all). The
script is JSON:

    {
      "dns":  {"c2.example.test": "203.0.113.10", "*.example.test": "203.0.113.11"},
      "http": [
        {"host": "c2.example.test", "path": "/gate", "method": "POST",
         "status": 200, "headers": {"Content-Type": "text/plain"}, "body_text": "ok"},
        {"host": "*", "path": "/payload.bin", "body_file": "reply.bin"},
        {"host": "*", "path": "*", "status": 404, "body_text": ""}
      ],
      "tcp": [{"host": "203.0.113.10", "port": 4444, "replies_text": ["hello"]}]
    }

A rule matches when host, path (without the query, unless the pattern has a "?") and method
match; patterns may use * and ?. The first matching rule answers. `body_file` is read relative to
the script's own directory; `body_b64` and `body_text` give the body inline. With no matching rule
an HTTP request gets "404 Not Found" with an empty body, and a socket gets no data.

Replies are invented data. Use documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and reserved names (.test, .invalid, .example) for anything a reply points at.
"""
from __future__ import annotations

import base64
import fnmatch
import json
from pathlib import Path


class NetScript:
    def __init__(self, data: dict | None = None, base_dir: Path | None = None):
        self.data = data or {}
        self.base = base_dir or Path(".")
        self.http_rules = []
        for i, r in enumerate(self.data.get("http", [])):
            self.http_rules.append({**r, "_index": i, "_body": self._body(r)})
        self.tcp_rules = []
        for i, r in enumerate(self.data.get("tcp", [])):
            replies = [s.encode("latin-1") for s in r.get("replies_text", [])]
            replies += [base64.b64decode(s) for s in r.get("replies_b64", [])]
            self.tcp_rules.append({**r, "_index": i, "_replies": replies})

    @classmethod
    def load(cls, path: str | None) -> "NetScript":
        if not path:
            return cls()
        p = Path(path)
        return cls(json.loads(p.read_text()), p.parent)

    def _body(self, r: dict) -> bytes:
        if "body_file" in r:
            return (self.base / r["body_file"]).read_bytes()
        if "body_b64" in r:
            return base64.b64decode(r["body_b64"])
        return r.get("body_text", "").encode("latin-1")

    def dns_names(self) -> dict:
        return {k.lower(): v for k, v in self.data.get("dns", {}).items() if "*" not in k and "?" not in k}

    def resolve(self, host: str) -> str | None:
        for k, v in self.data.get("dns", {}).items():
            if fnmatch.fnmatch(host.lower(), k.lower()):
                return v
        return None

    def http_reply(self, method: str, host: str, port: int, path_and_query: str):
        """Return (rule_index or None, status, headers dict, body bytes)."""
        path = path_and_query.split("?", 1)[0] or "/"
        for r in self.http_rules:
            if not fnmatch.fnmatch((host or "").lower(), r.get("host", "*").lower()):
                continue
            pat = r.get("path", "*")
            target = path_and_query if "?" in pat else path
            if not fnmatch.fnmatch(target, pat):
                continue
            if r.get("method") and r["method"].upper() != (method or "GET").upper():
                continue
            if r.get("port") and int(r["port"]) != int(port or 0):
                continue
            return r["_index"], int(r.get("status", 200)), dict(r.get("headers", {})), r["_body"]
        return None, 404, {}, b""

    def tcp_replies(self, host: str, port: int, names=()):
        """The first rule whose host pattern matches the address (or a name that resolved to it) and port."""
        for r in self.tcp_rules:
            pat = str(r.get("host", "*")).lower()
            if not any(fnmatch.fnmatch(str(h).lower(), pat) for h in (host, *names)):
                continue
            if int(r.get("port", port)) == int(port):
                return r["_index"], list(r["_replies"])
        return None, []

    def describe(self) -> dict:
        return {"http_rules": len(self.http_rules), "tcp_rules": len(self.tcp_rules),
                "dns_rules": len(self.data.get("dns", {}))}
