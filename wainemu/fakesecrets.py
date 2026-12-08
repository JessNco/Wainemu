"""Invented secrets for the fake user profile, consistent the way a real profile is.

A real Chromium profile keeps an AES-256 key in `Local State`, protected with the user's Windows
data protection (DPAPI), and keeps each saved password and cookie as "v10" + 12-byte nonce +
AES-256-GCM ciphertext and tag under that key. Discord desktop stores its token the same way
(`dQw4w9WgXcQ:` + base64 of the v10 value), under the key in Discord's own `Local State`.

Everything here is derived from the profile's random seed and fixed labels, nothing else: no
real machine's secret is used or imitated. The data protection is the engine's own
(`speakeasy...crypt32`, whose blobs carry the DPAPI version and provider id) keyed with an
invented per-profile master secret instead of the engine's built-in one, so that what the
profile protects, the program can unprotect with CryptUnprotectData, and what the program
protects with CryptProtectData it can unprotect again. Nonces are fixed per value, so the planted
files are byte-identical from run to run.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from speakeasy.winenv.api.usermode import crypt32 as _c32

DESCRIPTION = "wainemu invented data protection"


def _h(prof: dict, label: str) -> bytes:
    return hashlib.sha256(f"wainemu-invented|{prof['clock']['random_seed']}|{prof['user']['sid']}|{label}".encode()).digest()


def dpapi_master(prof: dict) -> bytes:
    """The invented per-profile master secret behind the fake data protection."""
    return _h(prof, "dpapi master secret")


def install_dpapi(prof: dict):
    """Key the engine's CryptProtectData/CryptUnprotectData with the profile's invented secret."""
    _c32.DPAPI_KEY = dpapi_master(prof)


def dpapi_protect(prof: dict, data: bytes, entropy: bytes = b"") -> bytes:
    """A blob that the engine's CryptUnprotectData (keyed by `install_dpapi`) turns back into `data`."""
    key = hashlib.sha256(dpapi_master(prof) + entropy).digest()
    enc_key, mac_key = key[:16], key[16:]
    descr = (DESCRIPTION + "\0").encode("utf-16le")
    cipher = AES.new(enc_key, AES.MODE_CBC, iv=b"\0" * 16).encrypt(pad(data, 16))
    blob = _c32.DPAPI_HEADER.pack(_c32.DPAPI_VERSION, _c32.DPAPI_PROVIDER, 1, _c32.DPAPI_MASTER_KEY, 0, len(descr))
    blob += descr + struct.pack("<I", len(cipher)) + cipher
    sign = hmac.new(mac_key, blob, hashlib.sha256).digest()
    return blob + struct.pack("<I", len(sign)) + sign


def app_key(prof: dict, app: str) -> bytes:
    """The AES-256 key an application (chrome, discord) keeps in its Local State."""
    return _h(prof, f"{app} os_crypt key")


def local_state_encrypted_key(prof: dict, app: str) -> str:
    """The `os_crypt.encrypted_key` value: base64 of "DPAPI" + the protected key."""
    return base64.b64encode(b"DPAPI" + dpapi_protect(prof, app_key(prof, app))).decode()


def v10(prof: dict, app: str, label: str, plaintext: bytes) -> bytes:
    """Chromium's "v10" value: prefix, fixed nonce, AES-256-GCM ciphertext and 16-byte tag."""
    nonce = _h(prof, f"nonce|{app}|{label}")[:12]
    c = AES.new(app_key(prof, app), AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(plaintext)
    return b"v10" + nonce + ct + tag


def discord_token(prof: dict, token: str) -> str:
    """The token as Discord desktop stores it in its Local Storage."""
    return "dQw4w9WgXcQ:" + base64.b64encode(v10(prof, "discord", "token", token.encode())).decode()


def sqlite_bytes(statements: list, rows: dict) -> bytes:
    """A real SQLite database file built with Python's sqlite3, as bytes (deterministic)."""
    import sqlite3
    con = sqlite3.connect(":memory:")
    try:
        con.execute("PRAGMA page_size=4096")
        for s in statements:
            con.execute(s)
        for table, (cols, values) in rows.items():
            con.executemany(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", values)
        con.commit()
        if hasattr(con, "serialize"):
            return bytes(con.serialize())
        import os
        import tempfile
        fd, p = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            dst = sqlite3.connect(p)
            con.backup(dst)
            dst.close()
            with open(p, "rb") as f:
                return f.read()
        finally:
            os.unlink(p)
    finally:
        con.close()
