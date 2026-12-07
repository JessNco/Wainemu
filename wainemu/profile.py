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
PLANTED = [
    # role, path template, content template ({m} is the marker)
    ("chrome-local-state", "{localappdata}\\Google\\Chrome\\User Data\\Local State",
     '{{"os_crypt":{{"encrypted_key":"RFBBUEkB{m}"}},"profile":{{"info_cache":{{"Default":{{"name":"Person 1"}}}}}}}}'),
    ("chrome-login-data", "{localappdata}\\Google\\Chrome\\User Data\\Default\\Login Data",
     "SQLite format 3\x00 logins https://accounts.example.test/ user=daniel.m password_value=v10{m}"),
    ("chrome-cookies", "{localappdata}\\Google\\Chrome\\User Data\\Default\\Network\\Cookies",
     "SQLite format 3\x00 cookies .example.test session_id encrypted_value=v10{m}"),
    ("chrome-web-data", "{localappdata}\\Google\\Chrome\\User Data\\Default\\Web Data",
     "SQLite format 3\x00 credit_cards name_on_card=Daniel Mitchell card_number_encrypted=v10{m}"),
    ("metamask-vault", "{localappdata}\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\"
     "nkbihfbeogaeaoehlefnkodbefgpgknn\\000003.log",
     '{{"vault":"{{\\"data\\":\\"{m}\\",\\"iv\\":\\"aXY=\\",\\"salt\\":\\"c2FsdA==\\"}}"}}'),
    ("discord-token", "{appdata}\\discord\\Local Storage\\leveldb\\000005.ldb",
     "_https://discord.com\x00\x01token\x00\"dQw4w9WgXcQ:{m}\""),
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


def marker_for(role: str, seed: int) -> str:
    h = hashlib.sha256(f"wainemu-marker:{seed}:{role}".encode()).hexdigest()[:16].upper()
    return f"WNMK{h}"


def planted_files(prof: dict) -> list[dict]:
    dirs = user_dirs(prof)
    seed = prof["clock"]["random_seed"]
    out = []
    for role, path_t, content_t in PLANTED:
        m = marker_for(role, seed)
        out.append({"role": role, "path": path_t.format(**dirs), "marker": m,
                    "content": content_t.format(m=m).encode("latin-1")})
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
