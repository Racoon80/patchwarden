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
    item = _own(a, "docker")
    if item["name"] == SELF:
        return self_info()   # renewed by the swap below, not from a template or compose file
    night.preflight(item)


def v_update(a):
    import night
    if a.get("kind") == "unraid":
        return unraid(_own(a, "unraid"))
    night._AIO.clear()
    item = _own(a, "docker")
    if item["name"] == SELF:
        return renew_self(False)
    res = night.run_item(item)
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
    item = _own(a, "docker")
    if item["name"] == SELF:
        return renew_self(True)
    return night.run_item(item, True)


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


# ---------------------------------------------------------------- renewing this container

SELF = "patchwarden-agent"
SWAP = "patchwarden-agent-swap"
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,250}")
_PATH = re.compile(r"/[A-Za-z0-9_./-]{1,250}")

# Runs on the host, in a container of its own (this one is stopped by it). The old container is only renamed and stopped:
# if the new one does not stay up, it gets its name back and starts again. Same options as the installer.
SWAP_SCRIPT = r"""set -u
sleep 5
docker rm -f %(old)s >/dev/null 2>&1
docker rename %(self)s %(old)s || exit 1
docker stop -t 30 %(old)s >/dev/null
if docker run -d --name %(self)s --restart unless-stopped --privileged --pid=host --no-healthcheck \
    --log-opt max-size=5m --log-opt max-file=2 -e TZ=%(tz)s \
    -v /var/run/docker.sock:/var/run/docker.sock -v %(data)s:/data %(ref)s agent >/dev/null; then
  sleep 90
  if [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' %(self)s 2>/dev/null)" = "true 0" ]; then
    docker rm %(old)s >/dev/null
    exit 0
  fi
  docker rm -f %(self)s >/dev/null 2>&1
fi
docker rename %(old)s %(self)s
docker start %(self)s >/dev/null
"""


def self_info():
    info = json.loads(host_run("local", f"docker inspect {SELF}", 60, check=True))[0]
    ref = info["Config"]["Image"]
    data = next((m.get("Source") for m in info.get("Mounts") or [] if m.get("Destination") == "/data"), None)
    if not _REF.fullmatch(ref) or not data or not _PATH.fullmatch(data) or ".." in data:
        import night
        raise night.Refused("den Agent aktualiséiert een, andeems een en nei installéiert")
    tz = next((e[3:] for e in info["Config"].get("Env") or [] if e.startswith("TZ=")), "")
    return {"ref": ref, "data": data, "tz": tz if re.fullmatch(r"[A-Za-z0-9_/+-]{0,60}", tz) else "", "image": info["Image"]}


def renew_self(dry):
    """Pull the new image and let a helper container swap this one. The answer comes from the new agent
    (finish_self), or from this one again if the helper had to put it back."""
    import shlex
    me = self_info()
    res = {"num": 0, "name": SELF, "mode": "agent", "image": me["ref"], "old_image": me["image"]}
    if dry:
        return {**res, "result": "dry-run"}
    q = shlex.quote
    say("Update")
    host_run("local", f"docker pull -q {q(me['ref'])}", 1800, check=True)
    new = host_run("local", f"docker image inspect -f '{{{{.Id}}}}' {q(me['ref'])}", 60, check=True).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", new):
        raise RuntimeError("neit Image net fonnt")
    if new == me["image"]:
        return {**res, "result": "unchanged", "why": "leeft schonn op där neier Versioun"}
    keep = f"pw-rollback/{SELF}:{time.strftime('%Y%m%d')}"
    host_run("local", f"docker tag {me['image']} {q(keep)}", 60, check=True)
    res.update(new_image=new, rollback_tag=keep)
    pw.jsave("selfupdate.json", {"job": _current["id"], "res": res, "old": me["image"], "new": new, "at": time.time()})
    script = SWAP_SCRIPT % {"self": SELF, "old": SELF + "-old", "tz": q(me["tz"]), "data": q(me["data"]), "ref": q(me["ref"])}
    say("Agent gëtt nei gestart")
    host_run("local", f"docker rm -f {SWAP} >/dev/null 2>&1; docker run -d --rm --name {SWAP} --privileged --pid=host "
             f"--entrypoint nsenter {new} -t 1 -m -u -i -n -- env -i PATH={HOST_PATH} sh -c {q(script)} >/dev/null",
             120, check=True)
    time.sleep(900)   # the helper stops this container long before
    try:
        os.remove(os.path.join(pw.DATA, "selfupdate.json"))
    except OSError:
        pass
    return {**res, "result": "unchanged", "why": "Agent gouf net nei gestart, al Versioun leeft weider"}


def finish_self():
    """After the swap: tell the server how it went. Runs in the new container, or in the old one put back."""
    p = pw.jload("selfupdate.json", None)
    if not p:
        return
    if time.time() - p.get("at", 0) > 3 * 3600:   # nobody waits for it any more
        os.remove(os.path.join(pw.DATA, "selfupdate.json"))
        return
    try:
        mine = self_info()["image"]
    except Exception as e:
        mine = None
        pw.log("agent: renewal check", e)
    if mine == p["new"]:
        for _ in range(60):   # the helper still watches the new container for 90 s
            if host_run("local", f"docker inspect -f ok {SELF}-old 2>/dev/null || true", 30).strip() != "ok":
                break
            time.sleep(5)
        res = {**p["res"], "result": "done", "why": "neien Agent leeft"}
    elif mine == p["old"]:
        res = {**p["res"], "result": "rolledback", "why": "neien Agent ass net stabil gelaf, alen leeft erëm"}
    else:
        res = {**p["res"], "result": "broken", "error": "Agent-Container onbekannt no dem Update"}
    try:
        os.remove(os.path.join(pw.DATA, "selfupdate.json"))
    except OSError:
        pass
    pw.log("agent: renewal", res["result"])
    deliver(p["job"], {"ok": True, "result": res})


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
    threading.Thread(target=finish_self, daemon=True).start()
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
