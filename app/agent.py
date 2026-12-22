"""Patchwarden agent: runs on a host that Patchwarden should look after without SSH (`patchwarden.py agent`).

It calls the server (HTTPS, long poll), takes signed jobs and does them here with the same code that the server uses
over SSH: backup, update, health check, rollback. It only knows the verbs in VERBS. A job counts when it is signed by the
server this agent was made for, is meant for this host, has not run out and is newer than the last one.

The container needs root on the host (docker socket, --privileged --pid=host): host commands run through nsenter.
Backups stay on this host under /data/backups; the last KEEP per target are kept.
"""
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import agents
import patchwarden as pw

VERSION = "1"
KEEP = 3
CONF = os.environ.get("PW_AGENT_CONF", "/data/agent.json")
HOST_PATH = "/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"
ME = {}
_conf = {}
_current = {"id": None}


# ---------------------------------------------------------------- this host instead of SSH

def host_args(addr, cmd=None, *a, **k):
    return ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "env", "-i", "HOME=/root", "PATH=" + HOST_PATH, "bash", "-c",
            "umask 022; " + (cmd or "true")]   # the umask of this process is stricter; host files keep their usual rights


def host_run(addr, cmd, timeout=300, user=None, jump=None, check=False):
    p = subprocess.run(host_args(addr, cmd), capture_output=True, text=True, timeout=timeout, errors="replace")
    if p.returncode != 0 and (check or not p.stdout):
        raise RuntimeError(f"rc={p.returncode} {p.stderr.strip()[:300]}")
    return p.stdout


def local_backups():
    """The backup module writes to an S3 store; here the same calls write into /data/backups."""
    import backup as bk
    root = os.path.join(pw.DATA, "backups")

    def path(key):
        p = os.path.realpath(os.path.join(root, key))
        if not p.startswith(os.path.realpath(root) + os.sep):
            raise RuntimeError("bad backup path")
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        return p

    def put_text(key, text):
        with open(path(key), "w") as f:
            f.write(text)

    def stream(producer, key, compress=True, timeout=6 * 3600):
        h, n, p = hashlib.sha256(), 0, path(key)
        src = subprocess.Popen(producer, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        mid = subprocess.Popen(["zstd", "-T0", "-3", "-q", "-c"], stdin=src.stdout, stdout=subprocess.PIPE)
        src.stdout.close()
        try:
            with open(p, "wb") as f:
                while b := mid.stdout.read(bk.CHUNK):
                    h.update(b)
                    n += len(b)
                    f.write(b)
                f.flush()
                os.fsync(f.fileno())
            err = src.stderr.read().decode(errors="replace").strip()[-300:]
            rc = src.wait(timeout), mid.wait(timeout)
            if any(rc) or n < 64:
                raise RuntimeError(f"Backup {key} gescheitert (rc={rc}): {err}")
        except BaseException:
            src.kill()
            mid.kill()
            if os.path.exists(p):
                os.remove(p)
            raise
        return n, h.hexdigest()
    bk.put_text, bk.stream = put_text, stream
    real = bk.backup

    def backup(t):
        prefix, man = real(t)
        d = os.path.dirname(path(prefix + "/x"))
        for old in sorted(os.listdir(os.path.dirname(d)))[:-KEEP]:
            shutil.rmtree(os.path.join(os.path.dirname(d), old), ignore_errors=True)
        return f"{ME['name']}:{prefix}", man
    bk.backup = backup


def setup():
    ME.update(json.load(open(CONF)))
    if not ME["server"].startswith("https://") or not agents.NAME.fullmatch(ME["name"]):
        sys.exit("agent.json: server must be https, name must be valid")
    agents.LOCAL = True
    pw.ssh, pw.ssh_args, pw.ssh_close = host_run, host_args, lambda *a, **k: None
    pw.conf = lambda: {**_conf, "scan_host": ME["name"], "unraid": [{"name": ME["name"], "addr": "local", "docker": "local"}]}
    pw.step = say
    local_backups()


# ---------------------------------------------------------------- verbs

def _own(a, kind):
    """An item of this host, or no work at all."""
    name = str(a.get("name") or "")
    if a.get("host") != ME["name"] or a.get("kind") != kind:
        raise ValueError("not for this host")
    if a.get("action") not in (None, "docker-pull", "unraid-os", "reboot") or a.get("stage") not in (None, "install"):
        raise ValueError("bad action")
    if kind == "docker":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) or a.get("target") != f"docker:{ME['name']}:{name}":
            raise ValueError("bad container")
        if name == "patchwarden-agent":
            import night
            raise night.Refused("den Agent aktualiséiert een, andeems een en nei installéiert")
    elif a.get("target") != f"unraid:{ME['name']}" or not re.fullmatch(r"[0-9][0-9A-Za-z.-]{0,30}", str(a.get("offer"))):
        raise ValueError("bad target")
    return {"num": 0, **a}


def v_collect(a):
    u = pw.collect_unraid(ME["name"], "local")
    return {"unraid": u, "docker": pw.collect_docker_local(ME["name"])}


def v_sbom(a):
    img = str(a.get("image"))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", img):
        raise ValueError("bad image")
    return pw.trivy(["image", "--image-src", "docker", "--timeout", "40m", "--format", "cyclonedx", img], 2600)


def v_preflight(a):
    import night
    night.preflight(_own(a, "docker"))


def v_update(a):
    import night
    if a.get("kind") == "unraid":
        return unraid(_own(a, "unraid"))
    night._AIO.clear()
    res = night.run_item(_own(a, "docker"))
    try:
        night.cleanup_rollback_tags("local", int(_conf.get("rollback_keep_days", 7)))
    except Exception as e:
        pw.log("cleanup", e)
    return res


def v_dry(a):
    import night
    import osnight
    if a.get("kind") == "unraid":
        return osnight.run(_own(a, "unraid"), True, {})
    return night.run_item(_own(a, "docker"), True)


def v_disk(a):
    import alerts
    return alerts.check_host("local")


VERBS = {"collect": v_collect, "sbom": v_sbom, "preflight": v_preflight, "update": v_update, "dry": v_dry, "disk": v_disk}


def unraid(item):
    """Update Unraid and reboot. The answer follows after the restart (finish_reboot)."""
    import osnight
    import pkgnight
    rec = {}
    res = osnight.run(item, False, rec)
    if res.get("result") != "rebooting":
        return res
    pw.jsave("reboot.json", {"job": _current["id"], "info": rec["reboot_self"]})
    say("Neistart")
    pkgnight.reboot("local")
    time.sleep(1800)   # the host takes this container down with it
    os.remove(os.path.join(pw.DATA, "reboot.json"))
    return {**res, "result": "broken", "error": "Neistart ass net geschitt", "why": "Update ass um Stick, Neistart mat der Hand"}


def finish_reboot():
    import osnight
    p = pw.jload("reboot.json", None)
    if not p:
        return
    pw.log("agent: checking after the reboot")
    _current["id"] = p["job"]
    try:
        res = {"ok": True, "result": osnight.after_reboot(p["info"], "patchwarden-agent")}
    except Exception as e:
        res = {"ok": False, "error": str(e)[:300]}
    os.remove(os.path.join(pw.DATA, "reboot.json"))
    deliver(p["job"], res)
    _current["id"] = None


# ---------------------------------------------------------------- talking to the server

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None   # the token goes to the configured server only


_open = urllib.request.build_opener(_NoRedirect).open


def post(path, body, timeout=60, raw=False):
    r = urllib.request.Request(ME["server"] + path, method="POST", data=body if raw else json.dumps(body).encode(), headers={
        "Authorization": "Bearer " + ME["token"], "X-Patchwarden": "1", "User-Agent": "patchwarden-agent/" + VERSION,
        "Content-Type": "application/octet-stream" if raw else "application/json"})
    with _open(r, timeout=timeout) as x:
        return json.loads(x.read() or b"{}")


def say(text):
    jid = _current["id"]
    if jid:
        try:
            post("/api/agent/step", {"id": jid, "text": str(text)[:200]}, 20)
        except Exception as e:
            pw.log("step", e)


def deliver(jid, res):
    blob = gzip.compress(json.dumps(res).encode())
    for wait in (2, 5, 15, 30, 60, 120, 300, 600, 0):
        try:
            return post(f"/api/agent/result/{jid}", blob, 300, raw=True)
        except urllib.error.HTTPError as e:
            if e.code in (401, 404, 410, 413):   # nobody waits for it any more: the next scan sees what is here
                return pw.log("result refused", e.code)
            pw.log("result", e.code)
        except Exception as e:
            pw.log("result", e)
        time.sleep(wait)


def check(job):
    """The signed order, or an exception. Everything in it counts only after the signature."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw = base64.b64decode(job["job"], validate=True)
    Ed25519PublicKey.from_public_bytes(base64.b64decode(ME["key"])).verify(base64.b64decode(job["sig"]), raw)
    d = json.loads(raw)
    if d["agent"] != ME["name"] or d["exp"] < time.time() or not re.fullmatch(r"[0-9a-f]{16}", d["id"]):
        raise ValueError("order is not for this host, or too old")
    if d["seq"] <= pw.jload("seq.json", 0):
        raise ValueError("order was here before")
    pw.jsave("seq.json", d["seq"])
    if d["verb"] not in VERBS:
        raise ValueError("unknown verb")
    return d


def refuse(job, why):
    """Tell the server, so that it does not wait for hours (typical: the clock of this host is wrong)."""
    try:
        jid = str(json.loads(base64.b64decode(job["job"]))["id"])
    except Exception:
        return
    if re.fullmatch(r"[0-9a-f]{16}", jid):
        deliver(jid, {"ok": False, "error": f"order refused: {type(why).__name__} {why}"[:200]})


def work(d):
    _conf.clear()
    _conf.update({k: int(v) for k, v in d["conf"].items() if k != "night_exclude"},
                 night_exclude=[str(x) for x in d["conf"].get("night_exclude", [])])
    _current["id"] = d["id"]
    done = threading.Event()

    def beat():   # a long backup is no silence
        while not done.wait(30):
            say("")
    threading.Thread(target=beat, daemon=True).start()
    try:
        pw.log("agent:", d["verb"], d["args"].get("name") or "")
        res = {"ok": True, "result": VERBS[d["verb"]](d["args"])}
    except Exception as e:
        res = {"ok": False, "refused": type(e).__name__ == "Refused", "error": str(e)[:300]}
        if not res["refused"]:
            pw.log("agent:", d["verb"], type(e).__name__, e)
    done.set()
    _current["id"] = None
    deliver(d["id"], res)


def main():
    setup()
    pw.log("agent", ME["name"], "->", ME["server"])
    threading.Thread(target=finish_reboot, daemon=True).start()
    wait = 5
    while True:
        try:
            job = post("/api/agent/poll", {"version": VERSION}, 60)
            wait = 5
            if job.get("job"):
                try:
                    d = check(job)
                except Exception as e:
                    pw.log("agent: order refused:", type(e).__name__, e)
                    refuse(job, e)
                    continue
                work(d)
        except Exception as e:
            pw.log("agent: no connection:", e)
            time.sleep(wait)
            wait = min(wait * 2, 120)
