"""The machine profile: the fake computer the sample runs on, and the fake user's files.

`load_profile` reads the default profile (``data/default_profile.json``), applies a profile file
and a second-pass override file if given, and returns a plain dict. `speakeasy_config` turns it
into a Speakeasy configuration. The parts Speakeasy has no setting for (CPUID answers, debugger
answers, UI language, display device, BIOS) are applied by hooks in `wainemu.engine`.

Every name, address and value here is invented. Scripted network answers use only the
documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
"""
from __future__ import annotations

import copy
import hashlib
import json
from importlib import resources
from pathlib import Path

from speakeasy.config import SpeakeasyConfig

from . import fakesecrets

# The address every unknown host name resolves to: TEST-NET-3, never a real host.
DEFAULT_DNS_ADDRESS = "203.0.113.200"


def _default() -> dict:
    return json.loads(resources.files("wainemu").joinpath("data/default_profile.json").read_text())


def deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_profile(profile_path: str | None = None, override: dict | None = None) -> dict:
    prof = _default()
    if profile_path:
        prof = deep_merge(prof, json.loads(Path(profile_path).read_text()))
    if override and override.get("profile"):
        prof = deep_merge(prof, override["profile"])
    return prof


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def _subst(prof: dict, value: str) -> str:
    if not isinstance(value, str) or not value.startswith("$"):
        return value
    if value == "$uac":
        return "0x1" if prof["user"].get("uac_enabled", True) else "0x0"
    sect, _, key = value[1:].partition(".")
    return str(prof[sect][key])


def user_dirs(prof: dict) -> dict:
    u = prof["user"]["name"]
    home = f"C:\\Users\\{u}"
    return {"home": home, "appdata": home + "\\AppData\\Roaming", "localappdata": home + "\\AppData\\Local",
            "temp": home + "\\AppData\\Local\\Temp", "desktop": home + "\\Desktop", "documents": home + "\\Documents"}


# ------------------------------------------------------------------ fake user profile with markers
# Each planted file holds a marker: a unique, recognisable value. If the marker is later seen in a
# file read, or in anything the sample sends, the output says "read marker X" / "sent marker X".
# Plain-text planted files: (role, path template, content template; {m} is the marker).
PLANTED = [
    ("metamask-vault", "{localappdata}\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\"
     "nkbihfbeogaeaoehlefnkodbefgpgknn\\000003.log",
     '{{"vault":"{{\\"data\\":\\"{m}\\",\\"iv\\":\\"aXY=\\",\\"salt\\":\\"c2FsdA==\\"}}"}}'),
    ("exodus-wallet", "{appdata}\\Exodus\\exodus.wallet\\seed.seco", "SECO\x00\x00\x00\x01{m}"),
    ("electrum-wallet", "{appdata}\\Electrum\\wallets\\default_wallet",
     '{{"keystore":{{"type":"bip32","xprv":"xprv{m}"}},"wallet_type":"standard"}}'),
    ("telegram-session", "{appdata}\\Telegram Desktop\\tdata\\key_datas", "TDF$\x00\x00\x00\x01{m}"),
    ("minecraft-accounts", "{appdata}\\.minecraft\\launcher_accounts.json",
     '{{"accounts":{{"a1":{{"accessToken":"{m}","minecraftProfile":{{"name":"dmitch"}}}}}}}}'),
    ("steam-loginusers", "C:\\Program Files (x86)\\Steam\\config\\loginusers.vdf",
     '"users"\n{{\n\t"76561190000000001"\n\t{{\n\t\t"AccountName"\t\t"dmitch"\n\t\t"RememberPassword"\t"1"\n\t\t"Token"\t"{m}"\n\t}}\n}}'),
    ("filezilla-sites", "{appdata}\\FileZilla\\recentservers.xml",
     "<FileZilla3><RecentServers><Server><Host>203.0.113.40</Host><User>daniel</User>"
     "<Pass encoding=\"base64\">{m}</Pass></Server></RecentServers></FileZilla3>"),
    ("documents-passwords", "{documents}\\passwords.txt", "bank: daniel.m / {m}\n"),
]

CHROME = "{localappdata}\\Google\\Chrome\\User Data"
# Fixed times (Chromium counts microseconds since 1601): the profile's data is invented and constant.
CHROME_TIME = 13370000000000000


def marker_for(role: str, seed: int) -> str:
    h = hashlib.sha256(f"wainemu-marker:{seed}:{role}".encode()).hexdigest()[:16].upper()
    return f"WNMK{h}"


def _local_state(prof, app, m):
    return json.dumps({"os_crypt": {"encrypted_key": fakesecrets.local_state_encrypted_key(prof, app)},
                       "profile": {"info_cache": {"Default": {"name": "Person 1", "user_name": f"dmitch.{m}@example.test"}}}},
                      separators=(",", ":")).encode()


def _login_data(prof, m):
    return fakesecrets.sqlite_bytes(
        ["CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, "
         "username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, "
         "signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, "
         "scheme INTEGER NOT NULL, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0, "
         "id INTEGER PRIMARY KEY AUTOINCREMENT)"],
        {"logins": (["origin_url", "action_url", "username_element", "username_value", "password_element",
                     "password_value", "submit_element", "signon_realm", "date_created", "blacklisted_by_user",
                     "scheme", "times_used", "date_last_used"],
                    [("https://accounts.example.test/", "https://accounts.example.test/login", "email",
                      "daniel.m@example.test", "password", fakesecrets.v10(prof, "chrome", "login", m.encode()), "",
                      "https://accounts.example.test/", CHROME_TIME, 0, 0, 3, CHROME_TIME)])})


def _cookies(prof, m):
    return fakesecrets.sqlite_bytes(
        ["CREATE TABLE cookies (creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT "
         "NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, "
         "expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc "
         "INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT "
         "NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, "
         "last_update_utc INTEGER NOT NULL)"],
        {"cookies": (["creation_utc", "host_key", "top_frame_site_key", "name", "value", "encrypted_value", "path",
                      "expires_utc", "is_secure", "is_httponly", "last_access_utc", "has_expires", "is_persistent",
                      "priority", "samesite", "source_scheme", "source_port", "last_update_utc"],
                     [(CHROME_TIME, ".example.test", "", "session_id", "",
                       fakesecrets.v10(prof, "chrome", "cookie", m.encode()), "/", CHROME_TIME + 10 ** 13, 1, 1,
                       CHROME_TIME, 1, 1, 1, 0, 2, 443, CHROME_TIME)])})


def _web_data(prof, m):
    return fakesecrets.sqlite_bytes(
        ["CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, "
         "expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER NOT NULL DEFAULT 0, origin "
         "VARCHAR DEFAULT '', use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, "
         "billing_address_id VARCHAR, nickname VARCHAR)"],
        {"credit_cards": (["guid", "name_on_card", "expiration_month", "expiration_year", "card_number_encrypted",
                           "date_modified", "origin", "use_count", "use_date", "billing_address_id", "nickname"],
                          [("00000000-0000-4000-8000-00000000c0de", "Daniel Mitchell", 8, 2029,
                            fakesecrets.v10(prof, "chrome", "card", m.encode()), 1700000000, "", 2, 1700000000, "", "")])})


def planted_files(prof: dict) -> list[dict]:
    """The fake user's files. Each holds one unique marker; `forms` are other byte strings that, seen
    leaving the program, also mean the marker left (the encrypted form a stealer may send as is)."""
    dirs = user_dirs(prof)
    seed = prof["clock"]["random_seed"]
    out = []

    def add(role, path, content_fn, forms_fn=None):
        m = marker_for(role, seed)
        content = content_fn(m)
        out.append({"role": role, "path": path.format(**dirs), "marker": m, "content": content,
                    "forms": forms_fn(m) if forms_fn else []})

    add("chrome-local-state", CHROME + "\\Local State", lambda m: _local_state(prof, "chrome", m))
    add("chrome-login-data", CHROME + "\\Default\\Login Data", lambda m: _login_data(prof, m),
        lambda m: [fakesecrets.v10(prof, "chrome", "login", m.encode())])
    add("chrome-cookies", CHROME + "\\Default\\Network\\Cookies", lambda m: _cookies(prof, m),
        lambda m: [fakesecrets.v10(prof, "chrome", "cookie", m.encode())])
    add("chrome-web-data", CHROME + "\\Default\\Web Data", lambda m: _web_data(prof, m),
        lambda m: [fakesecrets.v10(prof, "chrome", "card", m.encode())])
    for role, path_t, content_t in PLANTED[:1]:
        add(role, path_t, lambda m, t=content_t: t.format(m=m).encode("latin-1"))
    add("discord-token", "{appdata}\\discord\\Local Storage\\leveldb\\000005.ldb",
        lambda m: b"_https://discord.com\x00\x01token\x00\"" + fakesecrets.discord_token(prof, m).encode() + b"\"",
        lambda m: [fakesecrets.discord_token(prof, m).split(":", 1)[1].encode()])
    for role, path_t, content_t in PLANTED[1:]:
        add(role, path_t, lambda m, t=content_t: t.format(m=m).encode("latin-1"))
    add("discord-local-state", "{appdata}\\discord\\Local State", lambda m: _local_state(prof, "discord", m))
    return out


# ------------------------------------------------------------------ Speakeasy configuration
def speakeasy_config(prof: dict, vfs_dir: Path, netscript=None) -> dict:
    """Build the Speakeasy configuration dict for the profile. Planted files are written to vfs_dir."""
    cfg = SpeakeasyConfig().model_dump(mode="json")
    o = prof["os"]
    cfg["system"]["os_ver"] = {"name": "windows", "major": o["major"], "minor": o["minor"], "build": o["build"]}
    cfg["system"]["hostname"] = prof["computer"]["name"]
    cfg["system"]["domain"] = prof["computer"]["domain"]
    cfg["system"]["start_time"] = prof["clock"]["start_time"]
    cfg["system"]["random_seed"] = prof["clock"]["random_seed"]
    cfg["user"] = {"name": prof["user"]["name"], "admin": bool(prof["user"]["admin"]), "sid": prof["user"]["sid"]}

    dirs = user_dirs(prof)
    env = dict(cfg["process"]["env"])
    env.update({
        "userprofile": dirs["home"], "appdata": dirs["appdata"], "localappdata": dirs["localappdata"],
        "homepath": dirs["home"][2:], "username": prof["user"]["name"], "computername": prof["computer"]["name"],
        "userdomain": prof["computer"]["name"], "temp": dirs["temp"], "tmp": dirs["temp"],
        "number_of_processors": str(prof["cpu"]["cores"]), "onedrive": dirs["home"] + "\\OneDrive",
        "processor_identifier": "Intel64 Family 6 Model 158 Stepping 13, GenuineIntel",
    })
    cfg["process"]["env"] = env
    cfg["process"]["current_dir"] = dirs["desktop"]
    cfg["process"]["command_line"] = None

    # Files: the system files that exist, and the planted user files. No catch-all entries: a probe
    # for a file that does not exist on a real machine must not find it here.
    vfs_dir.mkdir(parents=True, exist_ok=True)
    default_bin = (Path(cfg["filesystem"]["files"][1]["path"].replace(
        "$ROOT$", str(Path(__import__("speakeasy").__file__).parent))))
    files = [{"mode": "full_path", "emu_path": p, "path": str(default_bin)} for p in prof["system_files"]]
    for i, pf in enumerate(planted_files(prof)):
        host = vfs_dir / f"planted_{i:02d}.bin"
        host.write_bytes(pf["content"])
        files.append({"mode": "full_path", "emu_path": pf["path"], "path": str(host)})
    for i, extra in enumerate(prof.get("extra_files", [])):
        host = vfs_dir / f"extra_{i:02d}.bin"
        host.write_bytes(extra.get("content_text", "").encode("latin-1"))
        files.append({"mode": "full_path", "emu_path": extra["path"], "path": str(host)})
    removed = {p.lower() for p in prof.get("remove_files", [])}
    cfg["filesystem"]["files"] = [f for f in files if f["emu_path"].lower() not in removed]

    keys = []
    for k in prof["registry"]:
        keys.append({"path": k["path"], "values": [
            {"name": v["name"], "type": v["type"], "data": _subst(prof, v["data"])} for v in k["values"]]})
    cfg["registry"]["keys"] = keys

    n = prof["network"]
    cfg["network"]["adapters"] = [{"name": "{4D36E972-E325-11CE-BFC1-08002BE10318}", "description": n["adapter_description"],
                                   "mac_address": n["mac_address"], "type": "ethernet", "ip_address": n["ip_address"],
                                   "subnet_mask": n["subnet_mask"], "dhcp_enabled": True}]
    names = {"localhost": "127.0.0.1", prof["computer"]["name"].lower(): n["ip_address"], "default": DEFAULT_DNS_ADDRESS}
    if netscript is not None:
        names.update(netscript.dns_names())
    cfg["network"]["dns"]["names"] = names
    cfg["network"]["dns"]["txt"] = []
    # HTTP and socket replies come from the network script (wainemu.netscript); the engine's
    # canned replies are switched off so that nothing it says is mistaken for a server's answer.
    cfg["network"]["http"]["responses"] = [{"verb": "GET", "files": []}]
    cfg["network"]["winsock"]["responses"] = []

    procs = []
    pid = 400
    for p in prof["processes"]:
        e = {"name": p["name"], "base_addr": 0x7FF600000000 + len(procs) * 0x10000000, "path": p["path"]}
        if "pid" in p:
            e["pid"] = p["pid"]
        else:
            pid += 92
            e["pid"] = pid
        procs.append(e)
    procs.append({"name": "main", "base_addr": 0x400000, "path": dirs["desktop"] + "\\sample.exe", "is_main_exe": True,
                  "session": 1})
    cfg["processes"] = procs
    return cfg
