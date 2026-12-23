"""Agents: hosts that call Patchwarden themselves instead of being reached over SSH (server side, engine part).

An agent asks for work over HTTPS (long poll) and gets jobs signed with this server's Ed25519 key. A job is one of a few
fixed verbs with checked arguments (agent.py), never a command line. So a stolen token of an agent gives nobody control
over the host, and whoever gets hold of the server can order known things only.
In the config such a host is a normal `unraid` entry with docker "agent", or a `windows` or `linux` entry.
Windows agents (PowerShell 5.1, no Ed25519 in .NET Framework) and Linux agents (plain Python, no crypto library) get
their jobs signed with an ECDSA P-256 key instead.
"""
import base64
import gzip
import hashlib
import json
import os
import re
import secrets
import threading
import time

import patchwarden as pw

FILE, KEY_FILE, EC_KEY_FILE = "agents.json", "agent-sign.key", "agent-sign-ec.key"
OSES = ("unraid", "windows", "linux")
PREFIX = "pwagent_"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")
ONLINE = 90          # seconds without a sign of life
LOCAL = False        # True inside the agent process: then nothing here is forwarded
_cond = threading.Condition()
_jobs = {}           # id -> {agent, data, sent, answer, step}
_seen = {}           # agent -> monotonic time


def _load():
    d = pw.jload(FILE, {})
    return d if isinstance(d, dict) else {}


def _save(d):
    pw.jsave(FILE, d)
    os.chmod(os.path.join(pw.DATA, FILE), 0o600)


def _key():
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = os.path.join(pw.DATA, KEY_FILE)
    try:
        with open(path, "rb") as f:
            return s.load_pem_private_key(f.read(), None)
    except FileNotFoundError:
        k = Ed25519PrivateKey.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
        return k


def _ec_key():
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    path = os.path.join(pw.DATA, EC_KEY_FILE)
    try:
        with open(path, "rb") as f:
            return s.load_pem_private_key(f.read(), None)
    except FileNotFoundError:
        k = ec.generate_private_key(ec.SECP256R1())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
        return k


def public_key_ec():
    """X and Y of the P-256 public key, 32 bytes each, base64: what .NET's ECParameters.Q wants."""
    n = _ec_key().public_key().public_numbers()
    return base64.b64encode(n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")).decode()


def _sign(raw, os_):
    if os_ not in ("windows", "linux"):
        return _key().sign(raw)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s_ = decode_dss_signature(_ec_key().sign(raw, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s_.to_bytes(32, "big")   # IEEE P1363, as ECDsa.VerifyData expects


def public_key():
    from cryptography.hazmat.primitives import serialization as s
    return base64.b64encode(_key().public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()


def create(name, os_="unraid"):
    """New agent, or a new token for a known one (the old installation stops working). Returns the token."""
    tok = PREFIX + secrets.token_urlsafe(32)
    with pw.DB:
        d = _load()
        d[name] = {"token": hashlib.sha256(tok.encode()).hexdigest(), "created": pw.now(), "last_seen": None, "version": None,
                   "os": os_}
        _save(d)
    with _cond:
        _seen.pop(name, None)
    return tok


def delete(name):
    with pw.DB:
        d = _load()
        gone = d.pop(name, None)
        _save(d)
    with _cond:
        _seen.pop(name, None)
    return bool(gone)


def online(name):
    return time.monotonic() - _seen.get(name, -1e9) < ONLINE


def listing():
    return [{"name": n, "created": a["created"], "last_seen": a["last_seen"], "version": a["version"], "online": online(n),
             "os": a.get("os") or "unraid"} for n, a in sorted(_load().items())]


def os_of(name):
    return (_load().get(name) or {}).get("os") or "unraid"


def windows_hosts():
    return [w["name"] for w in pw.conf().get("windows") or []]


def by_token(tok):
    if not tok.startswith(PREFIX):
        return None
    h = hashlib.sha256(tok.encode()).hexdigest()
    return next((n for n, a in _load().items() if secrets.compare_digest(a["token"], h)), None)


def alive(name, version=None):
    """A sign of life. True = the very first one of this installation."""
    first = False
    with _cond:
        new = not online(name)
        _seen[name] = time.monotonic()
    if new or version:
        with pw.DB:
            d = _load()
            a = d.get(name)
            if a and (new or version != a["version"]):
                first = a["last_seen"] is None
                a.update(last_seen=pw.now(), version=version or a["version"])
                _save(d)
    return first


def is_agent(host):
    c = pw.conf()
    return not LOCAL and (any(u["name"] == host and u.get("docker") == "agent" for u in c.get("unraid") or [])
                          or any(w["name"] == host for w in (c.get("windows") or []) + (c.get("linux") or [])))


# ---------------------------------------------------------------- jobs

class AgentError(RuntimeError):
    pass


def call(host, verb, args=None, timeout=120, silence=300):
    """Order one thing and wait for the answer. silence = seconds the agent may be away while it works (it reports every
    30 s; a reboot of the host takes longer). Raises AgentError, or the Refused the agent answered with."""
    if not online(host):
        raise AgentError(f"Agent {host} ass net verbonnen")
    jid = secrets.token_hex(8)
    c = pw.conf()
    data = {"agent": host, "id": jid, "seq": time.time_ns(), "exp": time.time() + 600, "verb": verb, "args": args or {},
            "conf": {k: c[k] for k in ("stable_seconds", "min_free_gb", "rollback_keep_days", "backup_max_bytes") if k in c}
            | {"night_exclude": c.get("night_exclude") or []}}
    job = {"agent": host, "data": data, "sent": False, "answer": None, "at": time.monotonic()}
    end = time.monotonic() + timeout
    with _cond:
        _jobs[jid] = job
        _cond.notify_all()
        try:
            while job["answer"] is None:
                left = end - time.monotonic()
                if left <= 0:
                    raise AgentError(f"Agent {host} huet net geäntwert ({verb})")
                if not job["sent"] and not online(host):
                    raise AgentError(f"Agent {host} ass net verbonnen")
                if job["sent"] and time.monotonic() - _seen.get(host, 0) > silence:
                    raise AgentError(f"Agent {host} huet net geäntwert ({verb})")
                _cond.wait(min(left, 5))
        finally:
            _jobs.pop(jid, None)
    a = job["answer"]
    if a.get("ok"):
        return a.get("result")
    if a.get("refused"):
        import night
        raise night.Refused(_text(a.get("error")))
    raise AgentError(f"Agent {host}: {_text(a.get('error'))}")


def next_job(name):
    """What the agent `name` should do now: (payload, signature), or None. Does not wait."""
    with _cond:
        job = next((j for j in _jobs.values() if j["agent"] == name and not j["sent"]), None)
        if not job:
            return None
        job["sent"] = True
    raw = json.dumps(job["data"], sort_keys=True).encode()
    return base64.b64encode(raw).decode(), base64.b64encode(_sign(raw, os_of(name))).decode()


def expects(name, jid):
    """(most bytes gzipped, most bytes unpacked) of the answer somebody waits for, or None."""
    with _cond:
        job = _jobs.get(jid)
    if not job or job["agent"] != name or not job["sent"] or job["answer"] is not None:
        return None
    if job["data"].get("verb") == "collect" and os_of(name) == "linux":
        return 40 * 2**20, 120 * 2**20   # the rpm database or dpkg status comes along
    return {"sbom": (20 * 2**20, 150 * 2**20), "collect": (2 * 2**20, 10 * 2**20)}.get(job["data"].get("verb"), (2**16, 2**18))


def answer(name, jid, body):
    """False = nobody waits for this any more."""
    with _cond:
        job = _jobs.get(jid)
        if not job or job["agent"] != name:
            return False
        job["answer"] = body
        _cond.notify_all()
    return True


def step(name, jid, text):
    with _cond:
        job = _jobs.get(jid)
        ok = bool(job and job["agent"] == name)
        show = ok and job["data"].get("verb") == "update"   # only its own update may write into the progress line
    if show and text:
        pw.step(_text(text, 120))
    return ok


def unpack(blob, limit):
    """A result comes gzipped; the limit counts what it unpacks to."""
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("too big")
    d = json.loads(raw)
    if not isinstance(d, dict):
        raise ValueError("no object")
    return d


# ---------------------------------------------------------------- what the engine asks for

def _text(v, most=300):
    """Text of an agent on its way into files, the page, chat messages and an AI: one line, bounded."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(v if v is not None else "")).split())[:most]


DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,300}")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+-]{0,30}")


def _container(host, c):
    """One container as the engine expects it, every field checked; None when it makes no sense."""
    if not isinstance(c, dict):
        return None
    name, img, iid = c.get("name"), c.get("image"), c.get("image_id")
    if not (isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)
            and isinstance(img, str) and IMAGE.fullmatch(img) and isinstance(iid, str) and DIGEST.fullmatch(iid)):
        return None
    strings = lambda v: [x for x in v if isinstance(x, str) and len(x) < 1000][:200] if isinstance(v, list) else []  # noqa: E731
    project = c.get("compose_project")
    size = c.get("size")
    return {"id": f"docker:{host}:{name}", "kind": "docker", "host": host, "name": name, "image": img, "image_id": iid,
            "state": _text(c.get("state"), 20), "size": size if type(size) is int and 0 <= size < 2**50 else 0,
            "created": _text(c.get("created"), 40),
            "compose_project": _text(project, 100) if isinstance(project, str) and project else None,
            "local_digests": [d for d in strings(c.get("local_digests")) if DIGEST.fullmatch(d)],
            "locally_built": bool(c.get("locally_built")), "_env": strings(c.get("_env"))}


def collect(host):
    """The Unraid host and its containers, as the local collector would return them. Names and hosts are set here:
    an agent can only speak about its own host, and every field is checked."""
    r = call(host, "collect", timeout=300)
    if not isinstance(r, dict) or not isinstance(r.get("unraid"), dict) or not isinstance(r.get("docker"), list):
        raise AgentError("Agent: onverständlech Äntwert")
    u = r["unraid"]
    ver = lambda v: v if isinstance(v, str) and VERSION.fullmatch(v) else None  # noqa: E731
    log = u.get("changelog")
    out = [pw.unraid_target(host, ver(u.get("version")) or "?", ver(u.get("latest")),
                            bool(u.get("update_available")) and bool(ver(u.get("latest"))),
                            log if isinstance(log, str) and re.fullmatch(r"https://[A-Za-z0-9./_#?=&%-]{1,280}", log) else None,
                            ver(u.get("staged")))]
    return out + [t for t in (_container(host, c) for c in r["docker"][:300]) if t]


_spent = {}   # agent -> [end of its time in this scan, lists left]


def new_scan():
    _spent.clear()


def budget(host, minutes=20, lists=40):
    """A slow or hostile agent must not hold a scan (and with it the updates) for hours: the rest comes next time."""
    s = _spent.setdefault(host, [time.monotonic() + minutes * 60, lists])
    s[1] -= 1
    if s[1] < 0 or time.monotonic() > s[0]:
        raise AgentError(f"Agent {host}: de Rescht beim nächste Scan")


def sbom(host, image_id):
    return call(host, "sbom", {"image": image_id}, timeout=900)


def _item(i):
    d = {k: i.get(k) for k in ("id", "num", "kind", "host", "name", "target", "offer", "action", "stage")}
    if d["action"] == "reboot":   # the agent wants the version that should run after the restart
        d["offer"] = str(d["offer"]).rsplit(":", 1)[-1]
    return d


def preflight(item):
    call(item["host"], "preflight", _item(item), timeout=120)


def update(item, dry=False):
    r = call(item["host"], "dry" if dry else "update", _item(item), timeout=3 * 3600,
             silence=4500 if item["kind"] in ("unraid", "windows", "linux") else 600)
    words = ("dry-run",) if dry else ("done", "failed", "unchanged", "rolledback", "broken")
    if not isinstance(r, dict) or r.get("result") not in words:
        raise AgentError("Agent: onverständlech Äntwert")
    out = {k: _text(r[k]) for k in ("mode", "why", "error", "backup", "rollback_tag", "image", "old_image", "new_image", "from",
                                    "to") if r.get(k)}
    if isinstance(r.get("dependents"), list):
        out["dependents"] = [_text(x, 100) for x in r["dependents"][:20]]
    return {**out, "result": r["result"], "num": item["num"], "name": item["name"]}


# ---------------------------------------------------------------- Windows

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SEVERITY = {"Critical": 4, "Important": 3, "Moderate": 2, "Low": 2}


def collect_windows(host):
    """One Windows computer: its pending Windows updates as package upgrades (pkg = KB number), every field checked."""
    r = call(host, "collect", timeout=1200)
    if not isinstance(r, dict) or not isinstance(r.get("updates"), list):
        raise AgentError("Agent: onverständlech Äntwert")
    ups = []
    for u in r["updates"][:300]:
        if not isinstance(u, dict) or not isinstance(u.get("id"), str) or not GUID.fullmatch(u["id"]):
            continue
        kb = u.get("kb") if isinstance(u.get("kb"), str) and re.fullmatch(r"\d{4,9}", u.get("kb") or "") else None
        sev = u.get("severity") if u.get("severity") in SEVERITY else ""
        ups.append({"pkg": f"KB{kb}" if kb else u["id"][:8], "from": "", "to": _text(u.get("title"), 200), "id": u["id"].lower(),
                    "security": bool(u.get("security")), "severity": sev, "reboot": bool(u.get("reboot")),
                    "size": u["size"] if type(u.get("size")) is int and 0 <= u["size"] < 2**40 else 0})
    ver = r.get("version") if isinstance(r.get("version"), str) and re.fullmatch(r"\d{1,6}\.\d{1,6}", r.get("version") or "") else "?"
    free = r.get("free_gb")
    return {"id": f"windows:{host}", "kind": "windows", "host": host, "name": host, "os": _text(r.get("caption"), 80) or "Windows",
            "version": ver, "display": _text(r.get("display"), 20), "upgradable": ups,
            "reboot_required": bool(r.get("reboot_pending")), "reboot_pending": bool(r.get("reboot_pending")),
            "free_gb": free if type(free) is int and 0 <= free < 10**6 else None}


# ---------------------------------------------------------------- Linux

PKG = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._:~-]{0,127}")
PKG_VERSION = re.compile(r"[A-Za-z0-9.+~:_^-]{0,100}")
KERNEL = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_~-]{0,100}")


def collect_linux(host):
    """One Linux host with the agent: the same package view as over SSH (patchwarden.pkg_target), every field checked.
    Comes with the rpm database on rpm systems, so that trivy finds the CVEs there too."""
    r = call(host, "collect", timeout=1800)
    if not isinstance(r, dict) or not isinstance(r.get("out"), str):
        raise AgentError("Agent: onverständlech Äntwert")
    t = pw.pkg_target(f"linux:{host}", "linux", host, host, r["out"])
    t["upgradable"] = [u for u in t["upgradable"] if PKG.fullmatch(u["pkg"]) and u["to"] and PKG_VERSION.fullmatch(u["to"])
                       and PKG_VERSION.fullmatch(u["from"])][:3000]
    t["os"] = _text(t["os"], 80) or "Linux"
    t["os_id"] = t["os_id"] if re.fullmatch(r"[a-z0-9._-]{1,40}", t["os_id"] or "") else ""
    for k in ("kernel", "kernel_new"):
        t[k] = t[k] if KERNEL.fullmatch(t[k] or "") else ""
    t["reboot_pending"] = bool(t["reboot_required"] or (t["kernel_new"] and t["kernel_new"] != t["kernel"]))
    files = r.get("files") if isinstance(r.get("files"), dict) else {}
    t["_files"] = {k: v[:4096] for k, v in files.items() if k in pw.RELEASE_FILES and isinstance(v, str)}
    db = r.get("rpmdb")
    if isinstance(db, dict) and db.get("path") in pw.RPMDB_PATHS and isinstance(db.get("data"), str):
        import io
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(db["data"], validate=True))) as f:
                raw = f.read(200 * 2**20 + 1)
        except (ValueError, OSError, EOFError):
            raw = b""
        if 0 < len(raw) <= 200 * 2**20:
            t["_rpmdb"] = (db["path"], raw)
    free = r.get("free_gb")
    t["free_gb"] = free if type(free) is int and 0 <= free < 10**6 else None
    t["container"] = bool(r.get("container"))
    return t


def download(item):
    return call(item["host"], "download", _item(item), timeout=3 * 3600, silence=600)


def disk(host):
    return call(host, "disk", timeout=90)
