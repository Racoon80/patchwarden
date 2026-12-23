#!/usr/bin/env python3
"""Patchwarden agent for Linux. Runs as root (systemd or OpenRC service "patchwarden-agent").

It calls the Patchwarden server (HTTPS, long poll), takes jobs signed with the server's ECDSA P-256 key and does them
here with the package manager of this system: apt (Debian, Ubuntu), dnf/yum (Fedora, RHEL, Rocky, Alma), zypper (SUSE)
or apk (Alpine). It only knows the verbs in VERBS: a stolen token gives nobody control over this host, and a job counts
only when it is signed, meant for this host, not expired and newer than the last one.
Needs Python 3.6 or newer and nothing else: the signature is checked by the few lines of P-256 below.
"""
import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request

VERSION = "l1"
CONF = os.environ.get("PW_AGENT_CONF", "/etc/patchwarden-agent/agent.json")
STATE = os.environ.get("PW_AGENT_STATE", "/var/lib/patchwarden-agent")
KEEP = 3
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C", "HOME": "/root",
       "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a", "NEEDRESTART_SUSPEND": "1"}
APT_OPTS = ["-o", "DPkg::Lock::Timeout=900", "-y", "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold"]
# services that come and go on their own: never count them as "lost" after the update
TRANSIENT = re.compile(r"^(apt|unattended|packagekit|fwupd|man-db|systemd-tmpfiles|e2scrub|logrotate|motd-news|"
                       r"user@|session-|getty@|serial-getty@|systemd-fsck|plymouth|cloud-|snapd\.|dpkg-db-backup|"
                       r"update-notifier|ua-|apport|dnf-|dnf5-|zypper|snapper|btrfs|mlocate|plocate|rpm-|"
                       r"needrestart|sssd-kcm|fprintd|polkit|udisks2|packagekit)")
RPMDB = ("usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages.db",
         "var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages", "var/lib/rpm/Packages")
RELEASE = ("etc/lsb-release", "etc/redhat-release", "etc/centos-release", "etc/fedora-release", "etc/rocky-release",
           "etc/almalinux-release", "etc/oracle-release", "etc/alpine-release", "etc/system-release")
ME = {}
_current = {"id": None}


class Refused(Exception):
    """Not done on purpose (the server shows the reason, nothing went wrong)."""


def log(*a):
    f = os.path.join(STATE, "agent.log")
    try:
        if os.path.exists(f) and os.path.getsize(f) > 2 * 2**20:
            os.replace(f, f + ".1")
        with open(f, "a") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(str(x) for x in a) + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- P-256 signature check (verify only, public data)

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0]:
        if (p1[1] + p2[1]) % P == 0:
            return None
        lam = (3 * p1[0] * p1[0] - 3) * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return x, (lam * (p1[0] - x) - p1[1]) % P


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def verify(key, msg, sig):
    """ECDSA P-256 with SHA-256; key = X||Y (64 bytes), sig = r||s (64 bytes, IEEE P1363)."""
    if len(key) != 64 or len(sig) != 64:
        return False
    q = (int.from_bytes(key[:32], "big"), int.from_bytes(key[32:], "big"))
    if not (0 < q[0] < P and 0 < q[1] < P) or (q[1] * q[1] - q[0] ** 3 + 3 * q[0] - B) % P:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, N - 2, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    return pt is not None and pt[0] % N == r


# ---------------------------------------------------------------- talking to the server

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):   # the token goes to the configured server only
        raise urllib.error.HTTPError(a[0].full_url, a[2], "redirect refused", a[4], None)


_open = urllib.request.build_opener(_NoRedirect).open


def send(path, data, ctype, timeout=60):
    req = urllib.request.Request(ME["server"] + path, data=data, method="POST", headers={
        "Content-Type": ctype, "Authorization": "Bearer " + ME["token"], "X-Patchwarden": "1",
        "User-Agent": "patchwarden-agent/" + VERSION})
    with _open(req, timeout=timeout) as r:
        body = r.read(2**20)
    return json.loads(body.decode()) if body else {}


def post(path, body, timeout=60):
    return send(path, json.dumps(body).encode(), "application/json", timeout)


def say(text):
    if _current["id"]:
        try:
            post("/api/agent/step", {"id": _current["id"], "text": str(text)[:200]}, 20)
        except Exception as e:
            log("step:", e)


def deliver(jid, res):
    blob = gzip.compress(json.dumps(res).encode())
    for wait in (2, 5, 15, 30, 60, 120, 300, 600, 0):
        try:
            send("/api/agent/result/" + jid, blob, "application/octet-stream", 300)
            return
        except urllib.error.HTTPError as e:
            if e.code in (401, 404, 410, 413):
                log("result refused:", e.code)   # nobody waits for it any more
                return
            log("result:", e)
        except Exception as e:
            log("result:", e)
        time.sleep(wait)


# ---------------------------------------------------------------- the signed order

def check(job):
    raw, sig = base64.b64decode(job["job"]), base64.b64decode(job["sig"])
    if not verify(base64.b64decode(ME["key"]), raw, sig):
        raise ValueError("bad signature")
    d = json.loads(raw.decode())
    if d.get("agent") != ME["name"] or float(d.get("exp", 0)) < time.time() or not re.fullmatch(r"[0-9a-f]{16}", str(d.get("id"))):
        raise ValueError("order is not for this host, or too old")
    seq_file = os.path.join(STATE, "seq.txt")
    try:
        last = int(open(seq_file).read().strip() or 0)
    except (OSError, ValueError):
        last = 0
    if int(d.get("seq", 0)) <= last:
        raise ValueError("order was here before")
    with open(seq_file + ".tmp", "w") as f:
        f.write(str(int(d["seq"])))
    os.replace(seq_file + ".tmp", seq_file)
    if d.get("verb") not in VERBS:
        raise ValueError("unknown verb")
    return d


def refuse(job, why):
    try:
        jid = json.loads(base64.b64decode(job["job"]).decode())["id"]
    except Exception:
        return
    if re.fullmatch(r"[0-9a-f]{16}", str(jid)):
        deliver(jid, {"ok": False, "error": ("order refused: %s" % why)[:200]})


def own(a):
    """An item of this host, or no work at all."""
    if a.get("host") != ME["name"] or a.get("kind") != "linux" or a.get("target") != "linux:" + ME["name"]:
        raise ValueError("not for this host")
    if a.get("action") not in ("pkg-upgrade", "reboot") or a.get("stage") not in (None, "install"):
        raise ValueError("bad action")
    return a


# ---------------------------------------------------------------- this system

def run(cmd, timeout=600):
    """(exit code, stdout+stderr) of a command (a list, never a shell line built from job data)."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=ENV,
                           timeout=timeout)
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    return p.returncode, p.stdout.decode("utf-8", "replace")


def has(prog):
    return any(os.access(os.path.join(d, prog), os.X_OK) for d in ENV["PATH"].split(":"))


def read(path, most=2**26):
    try:
        with open(path, "rb") as f:
            return f.read(most).decode("utf-8", "replace")
    except OSError:
        return ""


def manager():
    for m in ("apt-get", "dnf", "zypper", "apk", "yum"):
        if has(m):
            return {"apt-get": "apt"}.get(m, m)
    raise Refused("kee bekannte Paketmanager (apt, dnf, yum, zypper, apk)")


def os_release():
    d = {}
    for line in (read("/etc/os-release") or read("/usr/lib/os-release")).splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip().strip('"')
    return d


def in_container():
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    rc, out = run(["systemd-detect-virt", "-c"], 20)
    if rc == 0 and out.strip() not in ("", "none"):
        return True
    return "container=" in read("/proc/1/environ").replace("\0", "\n")


def _vkey(s):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"(\d+)", s)]


def newest_kernel():
    try:
        names = [f[8:] for f in os.listdir("/boot") if f.startswith("vmlinuz-") and "rescue" not in f]
    except OSError:
        return ""
    names = [n for n in names if re.match(r"\d", n)]   # Alpine names its kernels vmlinuz-lts, -virt: no version
    return sorted(names, key=_vkey)[-1] if names else ""


def reboot_pending(mgr=None):
    """Does this system want a restart (new kernel or libraries installed, not running yet)?"""
    if os.path.exists("/var/run/reboot-required") or os.path.exists("/run/reboot-needed"):
        return True
    mgr = mgr or manager()
    if mgr in ("dnf", "yum"):
        for cmd in (["needs-restarting", "-r"], ["dnf", "needs-restarting", "-r"]):
            rc, _ = run(cmd, 120)
            if rc in (0, 1):
                return rc == 1
    if mgr == "zypper":
        rc, _ = run(["zypper", "-n", "needs-rebooting"], 120)
        if rc == 102:
            return True
    if in_container():
        return False
    kern = os.uname().release
    if mgr == "apk" and not os.path.isdir("/lib/modules/" + kern):
        return True   # apk removes the modules of the running kernel when it installs the new one
    new = newest_kernel()
    return bool(new) and new != kern


def boot_id():
    return read("/proc/sys/kernel/random/boot_id").strip()


def free_gb(path="/var/cache"):
    try:
        st = os.statvfs(path)
        return st.f_bavail * st.f_frsize // 2**30
    except OSError:
        return None


# ---------------------------------------------------------------- what can be updated

def refresh(mgr):
    if mgr == "apt":
        run(["apt-get", "-o", "DPkg::Lock::Timeout=900", "update", "-qq"], 900)
    elif mgr == "apk":
        run(["apk", "update", "-q"], 600)
    elif mgr == "zypper":
        run(["zypper", "-n", "-q", "refresh"], 900)


def upgradable(mgr):
    """The raw list of the package manager; the server reads it (patchwarden.parse_upgradable)."""
    refresh(mgr)
    if mgr == "apt":
        return run(["apt", "list", "--upgradable"], 600)[1]
    if mgr == "apk":
        return "\n".join(run(["apk", "version", "-l", "<"], 600)[1].splitlines()[1:])
    if mgr in ("dnf", "yum"):
        rc, out = run([mgr, "-q", "check-update"], 1200)   # 100 = there are updates
        if rc not in (0, 100):
            raise RuntimeError("%s check-update: %s" % (mgr, out.strip()[-300:]))
        sec = run([mgr, "-q", "updateinfo", "list", "--security", "--updates"], 600)[1]
        return out + "\n@@SEC\n" + sec
    if mgr == "zypper":
        rc, out = run(["zypper", "-n", "-q", "--xmlout", "list-updates"], 1200)
        if rc != 0:
            raise RuntimeError("zypper list-updates: " + out.strip()[-300:])
        return out
    return ""


def rpm_installed():
    if not has("rpm"):
        return ""
    return run(["rpm", "-qa", "--qf", "%{NAME}.%{ARCH}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n"], 300)[1]


def rpmdb():
    """The rpm database file as it is (the server reads it with trivy, like the dpkg status of Debian)."""
    for rel in RPMDB:
        p = "/" + rel
        if os.path.isfile(p) and os.path.getsize(p) < 200 * 2**20:
            with open(p, "rb") as f:
                return {"path": rel, "data": base64.b64encode(gzip.compress(f.read(), 6)).decode()}
    return None


def v_collect(a):
    mgr = manager()
    ups = upgradable(mgr)
    kern = os.uname().release
    out = "\n".join([
        read("/etc/os-release") or read("/usr/lib/os-release"),
        "@@DEBV", read("/etc/debian_version").strip(),
        "@@DPKG", read("/var/lib/dpkg/status"),
        "@@APK", read("/lib/apk/db/installed"),
        "@@FMT", mgr,
        "@@UPG", ups,
        "@@RPMQA", rpm_installed(),
        "@@REBOOT", "yes" if reboot_pending(mgr) else "",
        "@@KERNEL", kern,
        "@@KNEW", "" if (mgr == "apk" or in_container()) else newest_kernel(),
        "@@END", ""])
    files = {}
    for rel in RELEASE:
        t = read("/" + rel, 4096)
        if t:
            files[rel] = t
    return {"out": out, "files": files, "rpmdb": rpmdb(), "free_gb": free_gb(), "container": in_container()}


# ---------------------------------------------------------------- doing it

def simulate(mgr):
    """Number of packages the upgrade touches; Refused when it would remove any."""
    if mgr == "apt":
        run(["apt-get", "-o", "DPkg::Lock::Timeout=900", "update", "-qq"], 900)
        rc, out = run(["apt-get", "-s", "upgrade", "--with-new-pkgs"], 900)
        rem = [l.split()[1] for l in out.splitlines() if l.startswith("Remv ")]
        n = sum(1 for l in out.splitlines() if l.startswith("Inst "))
    elif mgr in ("dnf", "yum"):
        rc, out = run([mgr, "upgrade", "--assumeno"], 1800)
        rem, n, sect = [], 0, None
        for l in out.splitlines():
            if re.match(r"^(Removing|Erasing)\b.*:\s*$", l):
                sect = "rem"
            elif re.match(r"^(Installing|Upgrading|Downgrading|Reinstalling)\b.*:\s*$", l):
                sect = "inst"
            elif re.match(r"^\S", l) or not l.strip():
                sect = None
            elif sect and l.startswith(" ") and len(l.split()) >= 3:
                if sect == "rem":
                    rem.append(l.split()[0])
                elif not l.strip().startswith("replacing"):
                    n += 1
    elif mgr == "zypper":
        refresh(mgr)
        rc, out = run(upgrade_cmd(mgr) + ["--dry-run"], 1800)
        rem, n, sect = [], 0, None
        for l in out.splitlines():
            m = re.match(r"^The following (\d+ )?(\w+ )*packages? (is|are) going to be (\w+)", l)
            if m:
                sect = m.group(4)
                continue
            if not l.strip():
                sect = None
            elif sect == "REMOVED":
                rem += l.split()
            elif sect in ("upgraded", "installed", "UPGRADED", "INSTALLED"):
                n += len(l.split())
    elif mgr == "apk":
        rc, out = run(["apk", "upgrade", "-U", "-s"], 900)
        rem = [l.split()[2] for l in out.splitlines() if re.match(r"^\(\d+/\d+\) Purging ", l)]
        n = sum(1 for l in out.splitlines() if re.match(r"^\(\d+/\d+\) (Upgrading|Installing|Replacing) ", l))
    else:
        raise Refused("onbekannte Paketmanager")
    if rem:
        raise Refused("den Update géif Paketer ewechhuelen (" + ", ".join(rem[:5]) + ") – mat der Hand")
    return n


def upgrade_cmd(mgr, download_only=False):
    osr = os_release()
    if mgr == "apt":
        return ["apt-get"] + APT_OPTS + (["-d"] if download_only else []) + ["upgrade", "--with-new-pkgs"]
    if mgr in ("dnf", "yum"):
        return [mgr, "-y", "upgrade"] + (["--downloadonly"] if download_only else [])
    if mgr == "zypper":
        verb = "dist-upgrade" if "tumbleweed" in osr.get("ID", "") or "slowroll" in osr.get("ID", "") else "update"
        return ["zypper", "-n", verb, "-l"] + (["-d"] if download_only else [])
    if mgr == "apk":
        if download_only:
            raise Refused("Alpine: eroflueden ouni installéieren geet net")
        return ["apk", "upgrade", "-U"]
    raise Refused("onbekannte Paketmanager")


def services():
    """What runs now: services (systemd or OpenRC) and Docker containers."""
    out = []
    if os.path.isdir("/run/systemd/system"):
        rc, txt = run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"], 60)
        out += [l.split()[0] for l in txt.splitlines() if l.split() and not TRANSIENT.match(l.split()[0])]
    elif has("rc-status"):
        rc, txt = run(["rc-status", "-a", "-C"], 60)
        out += [l.split()[0] for l in txt.splitlines() if "started" in l and l.split()]
    if has("docker"):
        rc, txt = run(["docker", "ps", "--format", "{{.Names}}"], 60)
        if rc == 0:
            out += ["docker:" + x for x in txt.split()]
    return sorted(set(out))


def lost(before):
    now = set(services())
    return [x for x in before if x not in now]


def settle(before, seconds):
    end = time.time() + seconds
    while True:
        gone = lost(before)
        if not gone or time.time() > end:
            return gone
        time.sleep(15)


def backup():
    """/etc as it was, kept on this host (the last KEEP)."""
    d = os.path.join(STATE, "backups")
    os.makedirs(d, mode=0o700, exist_ok=True)
    name = os.path.join(d, "etc-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S"))
    with tarfile.open(name, "w:gz") as t:
        t.add("/etc", arcname="etc", filter=lambda i: None if i.isdev() else i)
    for old in sorted(f for f in os.listdir(d) if f.startswith("etc-"))[:-KEEP]:
        os.remove(os.path.join(d, old))
    return name


def restart_now(res, before):
    info = {"job": _current["id"], "res": res, "before": before, "boot": boot_id()}
    with open(os.path.join(STATE, "reboot.json"), "w") as f:
        json.dump(info, f)
    say("Neistart")
    log("restarting")
    run(["sync"], 60)
    if run(["systemctl", "reboot"], 60)[0] != 0:
        run(["reboot"], 60)
    time.sleep(1800)   # the system takes this process down with it
    try:
        os.remove(os.path.join(STATE, "reboot.json"))
    except OSError:
        pass
    return dict(res, result="broken", error="Neistart ass net geschitt", why="Updates installéiert, Neistart mat der Hand")


def finish_reboot():
    f = os.path.join(STATE, "reboot.json")
    if not os.path.exists(f):
        return
    p = json.load(open(f))
    os.remove(f)
    _current["id"] = p["job"]
    res = p["res"]
    if boot_id() == p["boot"]:
        res.update(result="broken", error="Neistart ass net geschitt")
    else:
        say("Gesondheets-Check")
        gone = settle(p["before"], 600)
        if gone:
            res.update(result="broken", error="Servicer net méi um Lafen: " + ", ".join(gone[:8]))
        else:
            res.update(result="done", why=", ".join(x for x in (res.get("why"), "nei gestart", "Servicer ok") if x))
    deliver(p["job"], {"ok": True, "result": res})
    _current["id"] = None


def v_download(a):
    own(a)
    mgr = manager()
    g = free_gb()
    if g is not None and g < 1:
        raise Refused("manner wéi 1 GB fräi")
    refresh(mgr)
    rc, out = run(upgrade_cmd(mgr, True), 3600)
    if rc != 0:
        raise RuntimeError("Download: " + out.strip()[-300:])
    return {"downloaded": True}


def v_update(a):
    own(a)
    mgr = manager()
    res = {"mode": "linux"}
    before = services()
    if a.get("action") == "reboot":
        if not reboot_pending(mgr):
            return dict(res, mode="none", result="done", why="Neistart net méi néideg")
        return restart_now(res, before)
    say("Simulatioun")
    n = simulate(mgr)
    if n == 0:
        return dict(res, result="done", why="näischt méi ze maachen")
    say("Backup")
    try:
        res["backup"] = backup()
    except Exception as e:
        res["backup"] = "keen Backup vun /etc (%s)" % str(e)[:100]
    say("Update")
    rc, out = run(upgrade_cmd(mgr), 3600)
    if rc != 0:
        return dict(res, result="broken", error="%s: %s" % (mgr, out.strip()[-400:]))
    res["why"] = "%d Paketer" % n
    if reboot_pending(mgr):
        if a.get("stage") == "install":
            res["why"] += ", Neistart ausstoend"
        else:
            return restart_now(res, before)
    say("Gesondheets-Check")
    gone = settle(before, 180)
    if gone:
        return dict(res, result="broken", error="Servicer net méi um Lafen: " + ", ".join(gone[:8]))
    res.update(result="done", why=res["why"] + ", Servicer ok")
    return res


def v_dry(a):
    own(a)
    if a.get("action") == "reboot":
        return {"result": "dry-run", "mode": "linux"}
    return {"result": "dry-run", "mode": "linux", "packages": simulate(manager())}


VERBS = {"collect": v_collect, "download": v_download, "update": v_update, "dry": v_dry}


def work(d):
    _current["id"] = d["id"]
    stop = threading.Event()

    def beat():   # a long download or install is no silence
        while not stop.wait(30):
            try:
                post("/api/agent/step", {"id": d["id"], "text": ""}, 20)
            except Exception:
                pass
    threading.Thread(target=beat, daemon=True).start()
    log("job:", d["verb"], (d.get("args") or {}).get("name", ""))
    try:
        res = {"ok": True, "result": VERBS[d["verb"]](d.get("args") or {})}
    except Refused as e:
        res = {"ok": False, "refused": True, "error": str(e)[:300]}
    except Exception as e:
        log("job failed:", repr(e))
        res = {"ok": False, "error": str(e)[:300] or type(e).__name__}
    finally:
        stop.set()
    _current["id"] = None
    deliver(d["id"], res)


def main():
    os.umask(0o077)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    ME.update(json.load(open(CONF)))
    if not ME["server"].startswith("https://") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}", ME["name"]):
        sys.exit("agent.json: server must be https, name must be valid")
    log("agent", ME["name"], "->", ME["server"])
    try:
        finish_reboot()
    except Exception as e:
        log("after restart:", repr(e))
    wait = 5
    while True:
        try:
            job = post("/api/agent/poll", {"version": VERSION}, 60)
            wait = 5
            if job.get("job"):
                try:
                    d = check(job)
                except Exception as e:
                    log("order refused:", e)
                    refuse(job, e)
                    continue
                work(d)
        except Exception as e:
            log("no connection:", e)
            time.sleep(wait)
            wait = min(wait * 2, 120)


if __name__ == "__main__":
    main()
