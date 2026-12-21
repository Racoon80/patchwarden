"""Agents: hosts that call Patchwarden themselves instead of being reached over SSH (server side, engine part).

An agent asks for work over HTTPS (long poll) and gets jobs signed with this server's Ed25519 key. A job is one of a few
fixed verbs with checked arguments (agent.py), never a command line. So a stolen token of an agent gives nobody control
over the host, and whoever gets hold of the server can order known things only.
In the config such a host is a normal `unraid` entry with docker "agent".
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

FILE, KEY_FILE = "agents.json", "agent-sign.key"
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


def public_key():
    from cryptography.hazmat.primitives import serialization as s
    return base64.b64encode(_key().public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()


def create(name):
    """New agent, or a new token for a known one (the old installation stops working). Returns the token."""
    tok = PREFIX + secrets.token_urlsafe(32)
    with pw.DB:
        d = _load()
        d[name] = {"token": hashlib.sha256(tok.encode()).hexdigest(), "created": pw.now(), "last_seen": None, "version": None}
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
    return [{"name": n, "created": a["created"], "last_seen": a["last_seen"], "version": a["version"], "online": online(n)}
            for n, a in sorted(_load().items())]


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
    return not LOCAL and any(u["name"] == host and u.get("docker") == "agent" for u in pw.conf().get("unraid") or [])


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
        raise night.Refused(str(a.get("error"))[:300])
    raise AgentError(f"Agent {host}: {str(a.get('error'))[:300]}")


def next_job(name, wait=25):
    """What the agent `name` should do now: (payload, signature), or None after `wait` seconds."""
    end = time.monotonic() + wait
    with _cond:
        while True:
            job = next((j for j in _jobs.values() if j["agent"] == name and not j["sent"]), None)
            if job:
                job["sent"] = True
                break
            left = end - time.monotonic()
            if left <= 0:
                return None
            _cond.wait(left)
    raw = json.dumps(job["data"], sort_keys=True).encode()
    return base64.b64encode(raw).decode(), base64.b64encode(_key().sign(raw)).decode()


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
    if ok and text:
        pw.step(text)
    return ok


def unpack(blob, limit=400 * 2**20):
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

def collect(host):
    """The Unraid host and its containers, as the local collector would return them. Names and hosts are set here:
    an agent can only speak about its own host."""
    r = call(host, "collect", timeout=300)
    u = r["unraid"]
    out = [{"id": f"unraid:{host}", "kind": "unraid", "host": host, "name": f"Unraid OS ({host})",
            "version": str(u.get("version") or "?")[:40], "latest": u.get("latest"), "update_available": bool(u.get("update_available")),
            "changelog": u.get("changelog")}]
    for c in r["docker"]:
        name = str(c.get("name") or "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(c.get("image_id"))):
            continue
        t = {k: c.get(k) for k in ("image", "image_id", "state", "size", "created", "compose_project", "local_digests",
                                   "locally_built", "_env")}
        out.append({**t, "id": f"docker:{host}:{name}", "kind": "docker", "host": host, "name": name, "image": str(t["image"])})
    return out


def sbom(host, image_id):
    return call(host, "sbom", {"image": image_id}, timeout=2700)


def _item(i):
    return {k: i.get(k) for k in ("id", "num", "kind", "host", "name", "target", "offer")}


def preflight(item):
    call(item["host"], "preflight", _item(item), timeout=120)


def update(item, dry=False):
    r = call(item["host"], "dry" if dry else "update", _item(item), timeout=3 * 3600,
             silence=4500 if item["kind"] == "unraid" else 600)
    if not isinstance(r, dict) or r.get("result") not in ("done", "failed", "unchanged", "rolledback", "broken", "dry-run"):
        raise AgentError("Agent: onverständlech Äntwert")
    return {**r, "num": item["num"], "name": item["name"]}


def disk(host):
    return call(host, "disk", timeout=90)
