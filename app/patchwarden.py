#!/usr/bin/env python3
"""Patchwarden: knows every container, LXC, VM, PVE node, VPS and Unraid box, matches CVEs against what really
runs, and offers updates to the admin on its web page and as a short chat text (through an agent such as Hermes).
Nothing is ever updated without an explicit yes.

Stage 1 (this file): inventory + CVE scan + list of items + approve/reject queue. The night run is stage 3.

  patchwarden.py serve      HTTP API + daily schedule (container entrypoint)
  patchwarden.py collect    inventory only, writes /data/inventory.json
  patchwarden.py scan       collect + CVE scan + items, writes /data/items.json
  patchwarden.py report     print the daily chat text (new items only)
  patchwarden.py night [--dry] [N ...]   run the approved queue now (stage 3, night.py); N = only these item numbers

HTTP (Bearer token, allowed client IPs only):
  GET  /health                 {"ok": true, "last_scan": ...}
  GET  /report?new=1           chat text; new=1 marks new items as reported (empty text = nothing to say)
  GET  /items                  open + queued items as JSON
  GET  /list                   all open items as chat text
  POST /decide {"approve":[2,4],"reject":[3]} or {"approve":"all"}   -> text answer for the chat
  GET  /queue                  approved items waiting for the night
Web page (v2): server/ (FastAPI) + web/ (React). Users: patchwarden.py user <name> <role>
"""
import datetime as dt
import hashlib
import http.client
import http.server
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request

DATA = os.environ.get("PW_DATA", "/data")
CONF = os.environ.get("PW_CONF", "/app/targets.json")
SECRETS = os.environ.get("PW_SECRETS", "/secrets")
TOKEN_FILE = os.path.join(SECRETS, "api.token")
SSH_KEY = os.path.join(SECRETS, "id_ed25519")
KNOWN_HOSTS = os.path.join(SECRETS, "known_hosts")
DOCKER_SOCK = "/var/run/docker.sock"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = "patchwarden/1.0 (private homelab patch report)"
TZ_OFFSET_FALLBACK = 1
LOCK = threading.Lock()   # a scan or an update run is active
DB = threading.RLock()    # every read-change-write of items.json / state.json (web page, Hermes, night run)
PROGRESS = {}             # what the update run does right now (shown on the web page)
SCANNING = threading.Event()  # set while a scan runs (LOCK alone does not tell scan from update run)


def step(text):
    if PROGRESS:
        PROGRESS.update(step=text, step_at=now())
        emit("progress")


LOGBUF = __import__("collections").deque(maxlen=2000)   # last log lines for the web page (System)
LISTENERS = []            # callables(event, data): the web server forwards them to the browsers (SSE)


def emit(event, data=None):
    for f in list(LISTENERS):
        try:
            f(event, data)
        except Exception:
            pass


def log(*a):
    line = " ".join(str(x) for x in (dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),) + a)
    LOGBUF.append(line)
    print(line, file=sys.stderr, flush=True)


def now():
    return dt.datetime.now().isoformat(timespec="seconds")


def jload(name, default):
    try:
        with open(os.path.join(DATA, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def jsave(name, obj):
    path = os.path.join(DATA, name)
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)


CONFIG_FILE = "config.json"   # in DATA: written by the web page (Astellungen); targets.json is only the first seed


def conf():
    """targets.json (image / first install) overlaid with /data/config.json (what the web page saved)."""
    try:
        with open(CONF) as f:
            base = json.load(f)
    except (OSError, ValueError):
        base = {}
    over = jload(CONFIG_FILE, None)
    if isinstance(over, dict):
        base.update(over)
    return base


def scan_host():
    """The Unraid box patchwarden runs on (it scans the local Docker there). Config key `scan_host`, else the first
    `unraid` entry with docker "local", else the first `unraid` entry."""
    c = conf()
    if c.get("scan_host"):
        return c["scan_host"]
    un = c.get("unraid") or []
    for u in un:
        if u.get("docker") == "local":
            return u["name"]
    return un[0]["name"] if un else ""


def api_token():
    """The Hermes token: a new one made on the web page (/data/api.token) wins over the mounted secret."""
    for path in (os.path.join(DATA, "api.token"), TOKEN_FILE):
        try:
            with open(path) as f:
                t = f.read().strip()
            if t:
                return t
        except OSError:
            continue
    return None


# ---------------------------------------------------------------- ssh

# Managed from the web page (Settings -> SSH): keys in /data/ssh/keys/<name>, trusted host keys in
# /data/ssh/known_hosts. The mounted /secrets/id_ed25519 is the key "default" and /secrets/known_hosts is
# always read too, so an install that only uses /secrets behaves exactly as before.
SSH_DIR = os.path.join(DATA, "ssh")
SSH_KEYS_DIR = os.path.join(SSH_DIR, "keys")
MANAGED_KNOWN_HOSTS = os.path.join(SSH_DIR, "known_hosts")
KEY_NAME = re.compile(r"^[a-z0-9_-]{1,40}$")


def key_path(name):
    if not name or name == "default":
        return SSH_KEY
    if not KEY_NAME.match(name):
        raise ValueError(f"bad key name {name!r}")
    return os.path.join(SSH_KEYS_DIR, name)


def ssh_hosts_index(c=None):
    """Name and address -> SSH settings (name, addr, user, port, jump, key) of every configured host."""
    c = c or conf()
    idx = {}

    def add(name, addr, h):
        if not addr:
            return
        s = {k: h.get(k) for k in ("user", "port", "jump", "key") if h.get(k) not in (None, "")}
        s.update(name=name or addr, addr=addr)
        for k in (addr, name):
            if k and k not in idx:
                idx[k] = s

    pve = c.get("pve") or {}
    for n, a in (pve.get("nodes") or {}).items():
        add(n, a, (pve.get("ssh") or {}).get(n) or {})
    for h in c.get("ssh_hosts", []):
        add(h.get("name"), h.get("addr"), h)
    for h in c.get("unraid", []):
        add(h.get("name"), h.get("addr"), h)
    lv = c.get("libvirt") or {}
    add(lv.get("host"), lv.get("addr"), lv)
    return idx


def _ssh_base(key):
    return ["ssh", "-i", key_path(key), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", f"UserKnownHostsFile={MANAGED_KNOWN_HOSTS} {KNOWN_HOSTS}", "-o", "StrictHostKeyChecking=yes",
            "-o", "LogLevel=ERROR"]


def _jump_opts(jump, idx, depth):
    """A jump that names a configured host goes through ProxyCommand with that host's own key, user and port
    (-J would use the destination's options). Anything else (user@addr[:port]) is passed to -J as before."""
    j = idx.get(jump)
    if not j or depth > 3:
        return ["-J", jump]
    port = int(j.get("port") or 22)
    inner = _ssh_base(j.get("key")) + ["-p", str(port)]
    if j.get("jump"):
        inner += _jump_opts(j["jump"], idx, depth + 1)
    inner += ["-W", "%h:%p", f"{j.get('user') or 'root'}@{j['addr']}"]
    return ["-o", "ProxyCommand=" + " ".join(shlex.quote(a) for a in inner)]


def ssh_args(addr, cmd, user=None, jump=None, port=None, key=None, shared=True):
    """ssh command line for a host. User, port, jump host and key come from the host's settings (looked up by
    address or name) unless given. Host keys must be known already (no TOFU)."""
    idx = ssh_hosts_index()
    h = idx.get(addr, {})
    user = user or h.get("user") or "root"
    port = int(port or h.get("port") or 22)
    key = key or h.get("key") or "default"
    jump = jump if jump is not None else h.get("jump")
    target = h.get("addr") or addr
    args = _ssh_base(key) + ["-o", "ServerAliveInterval=15"]
    if shared:
        # one TCP connection per host: many short SSH connections can trip an IPS (port-scan rules)
        args += ["-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/pw-ssh-%r@%h:%p", "-o", "ControlPersist=300"]
    if port != 22:
        args += ["-p", str(port)]
    if jump:
        args += _jump_opts(jump, idx, 0)
    return args + [f"{user}@{target}"] + ([cmd] if cmd is not None else [])


def ssh(addr, cmd, timeout=300, user=None, jump=None, check=False):
    for wait in (5, 10, None):
        p = subprocess.run(ssh_args(addr, cmd, user, jump), capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        # only when the connection itself failed: the command has certainly not run, so a retry is safe
        if p.returncode != 255 or p.stdout or "connect to host" not in p.stderr or wait is None:
            break
        time.sleep(wait)
    if p.returncode != 0 and (check or not p.stdout):
        raise RuntimeError(f"ssh {addr}: rc={p.returncode} {p.stderr.strip()[:300]}")
    return p.stdout


def ssh_close(addr, user=None):
    """Drop the shared connection to a host (before a reboot, so the next call opens a fresh one)."""
    h = ssh_hosts_index().get(addr, {})
    port = int(h.get("port") or 22)
    subprocess.run(["ssh", "-o", "ControlPath=/tmp/pw-ssh-%r@%h:%p", "-p", str(port), "-O", "exit",
                    f"{user or h.get('user') or 'root'}@{h.get('addr') or addr}"], capture_output=True, timeout=10)


HOSTKEY_ERR = re.compile(r"Host key verification failed|No [A-Z0-9-]+ host key is known|"
                         r"REMOTE HOST IDENTIFICATION HAS CHANGED", re.I)


def ssh_probe(addr, cmd="hostname; uptime", timeout=25, **opts):
    """One try without retry and without a shared connection, for the test button: (rc, stdout, stderr)."""
    args = ssh_args(addr, cmd, opts.get("user"), opts.get("jump"), opts.get("port"), opts.get("key"), shared=False)
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    return p.returncode, p.stdout, p.stderr


# One snippet for every Linux system with packages. Output sections are split on @@ markers.
PKG_SNIPPET = r"""
cat /etc/os-release 2>/dev/null
echo '@@DEBV'; cat /etc/debian_version 2>/dev/null
echo '@@DPKG'; cat /var/lib/dpkg/status 2>/dev/null
echo '@@APK'; cat /lib/apk/db/installed 2>/dev/null
echo '@@UPG'
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq >/dev/null 2>&1
  apt list --upgradable 2>/dev/null | grep -v '^Listing'
elif command -v apk >/dev/null 2>&1; then
  apk update -q >/dev/null 2>&1; apk version -l '<' 2>/dev/null | tail -n +2
fi
echo '@@REBOOT'; [ -f /var/run/reboot-required ] && echo yes
echo '@@KERNEL'; uname -r
echo '@@KNEW'; ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1
echo '@@END'
"""


def split_sections(out):
    sec, cur = {"OS": []}, "OS"
    for line in out.splitlines():
        m = re.fullmatch(r"@@([A-Z]+)", line.strip())
        if m:
            cur = m.group(1)
            sec[cur] = []
        else:
            sec.setdefault(cur, []).append(line)
    return {k: "\n".join(v) for k, v in sec.items()}


def parse_os(text):
    d = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip().strip('"')
    return d


def parse_upgradable(text, apk=False):
    ups = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if apk:  # "busybox-1.36.1-r28 < 1.36.1-r29"
            m = re.match(r"(\S+?)-(\d\S*)\s+<\s+(\S+)", line)
            if m:
                ups.append({"pkg": m.group(1), "from": m.group(2), "to": m.group(3), "security": False})
            continue
        # "openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]"
        m = re.match(r"([^/\s]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]", line)
        if m:
            ups.append({"pkg": m.group(1), "from": m.group(4), "to": m.group(3),
                        "security": "security" in m.group(2)})
    return ups


# rpm based systems (only through the Linux agent so far): the files trivy reads, and the lists of dnf and zypper
RPMDB_PATHS = ("usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages.db",
               "var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages", "var/lib/rpm/Packages")
RELEASE_FILES = ("etc/lsb-release", "etc/redhat-release", "etc/centos-release", "etc/fedora-release", "etc/rocky-release",
                 "etc/almalinux-release", "etc/oracle-release", "etc/alpine-release", "etc/system-release")
NEVRA = re.compile(r"(?P<name>.+)-(?:\d+:)?[^-:]+-[^-]+\.(?P<arch>x86_64|aarch64|noarch|i686|i586|armv7hl|ppc64le|s390x|src)")


def parse_rpm_installed(text):
    """`rpm -qa` as name.arch -> [epoch:]version-release."""
    out = {}
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) == 2:
            out[p[0]] = p[1].strip()
    return out


def parse_dnf(text, sec_text, installed):
    """`dnf check-update`: "openssl.x86_64  1:3.0.7-27.el9  baseos"; long names wrap onto the next line."""
    sec = set()
    for line in sec_text.splitlines():
        for tok in line.split():
            m = NEVRA.fullmatch(tok)
            if m and "sec" in line.lower():
                sec.add(m.group("name"))
    ups, carry = [], None
    for line in text.splitlines():
        if line.startswith(("Obsoleting", "Security:")):
            break
        p = line.split()
        if carry:
            p, carry = [carry] + p, None
        if len(p) == 1 and "." in p[0]:
            carry = p[0]
            continue
        if len(p) < 3 or "." not in p[0] or not re.match(r"(\d+:)?\d", p[1]):
            continue
        name = p[0].rsplit(".", 1)[0]
        ups.append({"pkg": name, "from": installed.get(p[0], "").removeprefix("0:"), "to": p[1].removeprefix("0:"),
                    "security": name in sec})
    return ups


def parse_zypper(text, installed):
    """`zypper --xmlout list-updates`: <update kind="package" name=".." edition=".." arch=".." edition-old="..">."""
    import html
    ups = []
    for m in re.finditer(r"<update\s([^>]*)>", text):
        a = {k: html.unescape(v) for k, v in re.findall(r'([\w-]+)="([^"]*)"', m.group(1))}
        if a.get("kind", "package") != "package" or not a.get("name") or not a.get("edition"):
            continue
        old = a.get("edition-old") or installed.get(f"{a['name']}.{a.get('arch', '')}", "")
        ups.append({"pkg": a["name"], "from": old.removeprefix("0:"), "to": a["edition"], "security": False})
    return ups


def pkg_target(tid, kind, host, name, out, extra=None):
    s = split_sections(out)
    if "END" not in s:
        raise RuntimeError("output cut off")
    os_ = parse_os(s.get("OS", ""))
    apk = bool(s.get("APK", "").strip())
    fmt = s.get("FMT", "").strip()
    if fmt in ("dnf", "yum"):
        ups = parse_dnf(s.get("UPG", ""), s.get("SEC", ""), parse_rpm_installed(s.get("RPMQA", "")))
    elif fmt == "zypper":
        ups = parse_zypper(s.get("UPG", ""), parse_rpm_installed(s.get("RPMQA", "")))
    else:
        ups = parse_upgradable(s.get("UPG", ""), apk=apk)
    t = {"id": tid, "kind": kind, "host": host, "name": name,
         "os": os_.get("PRETTY_NAME", "?"), "os_id": os_.get("ID", ""),
         "upgradable": ups,
         "reboot_required": s.get("REBOOT", "").strip() == "yes", "kernel": s.get("KERNEL", "").strip(),
         "kernel_new": s.get("KNEW", "").strip(),
         "_osrelease": s.get("OS", ""), "_debv": s.get("DEBV", "").strip(), "_dpkg": s.get("DPKG", ""), "_apk": s.get("APK", "")}
    t.update(extra or {})
    # installed but not running yet: a newer kernel (not in containers: they have no /boot) or the distribution's flag
    t["reboot_pending"] = bool(t["reboot_required"] or (t["kernel_new"] and t["kind"] != "lxc"
                                                         and t["kernel_new"] != t["kernel"]))
    return t


# ---------------------------------------------------------------- docker (local socket)

class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=60)
        self.path_ = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(60)
        self.sock.connect(self.path_)


def docker_api(path):
    c = UnixHTTP(DOCKER_SOCK)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    c.close()
    if r.status != 200:
        raise RuntimeError(f"docker {path}: {r.status}")
    return json.loads(body)


def parse_ref(ref):
    """image ref -> (registry, repo, tag) ; None tag if pinned by digest."""
    if "@" in ref:
        return None
    name, tag = ref, "latest"
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        reg, repo = parts[0], "/".join(parts[1:])
    else:
        reg, repo = "registry-1.docker.io", name if len(parts) > 1 else "library/" + name
    if reg in ("docker.io", "index.docker.io"):
        reg = "registry-1.docker.io"
    if reg == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo  # docker.io/nginx -> library/nginx
    return reg, repo, tag


_tokens = {}


def registry_digest(ref):
    """Digest of the tag in the registry right now (HEAD, does not count against Docker Hub pull limits)."""
    p = parse_ref(ref)
    if not p:
        return None
    reg, repo, tag = p
    url = f"https://{reg}/v2/{repo}/manifests/{tag}"
    accept = ", ".join(["application/vnd.oci.image.index.v1+json",
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                        "application/vnd.docker.distribution.manifest.v2+json",
                        "application/vnd.oci.image.manifest.v1+json"])
    for attempt in range(2):
        hdr = {"Accept": accept, "User-Agent": UA}
        if (reg, repo) in _tokens:
            hdr["Authorization"] = "Bearer " + _tokens[(reg, repo)]
        req = urllib.request.Request(url, method="HEAD", headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.headers.get("Docker-Content-Digest")
        except urllib.error.HTTPError as e:
            wa = e.headers.get("WWW-Authenticate", "")
            if e.code == 401 and attempt == 0 and wa.lower().startswith("bearer"):
                f = dict(re.findall(r'(\w+)="([^"]*)"', wa))
                if urllib.parse.urlparse(f.get("realm", "")).scheme != urllib.parse.urlparse(url).scheme:
                    raise RuntimeError("registry: token address with another scheme")
                q = urllib.parse.urlencode({k: v for k, v in (("service", f.get("service")),
                                                              ("scope", f.get("scope") or f"repository:{repo}:pull")) if v})
                with urllib.request.urlopen(urllib.request.Request(f["realm"] + "?" + q, headers={"User-Agent": UA}),
                                            timeout=20) as r:
                    j = json.load(r)
                _tokens[(reg, repo)] = j.get("token") or j.get("access_token")
                continue
            raise
    return None


def collect_docker_local(host):
    out = []
    for c in docker_api("/containers/json?all=1"):
        name = c["Names"][0].lstrip("/")
        ref = c["Image"]
        img = docker_api(f"/images/{c['ImageID']}/json")
        labels = c.get("Labels") or {}
        repo_digests = img.get("RepoDigests") or []
        t = {"id": f"docker:{host}:{name}", "kind": "docker", "host": host, "name": name,
             "image": ref, "image_id": c["ImageID"], "state": c["State"],
             "size": img.get("Size", 0), "created": img.get("Created"),
             "compose_project": labels.get("com.docker.compose.project"),
             "local_digests": [d.split("@", 1)[1] for d in repo_digests],
             "locally_built": not repo_digests,
             "_env": (img.get("Config") or {}).get("Env") or []}
        if ref.startswith("sha256:"):
            t["image"] = (img.get("RepoTags") or [ref])[0]
        out.append(t)
    return out


def check_image_updates(targets):
    cache = {}
    for t in targets:
        if t["kind"] != "docker" or t.get("locally_built") or not isinstance(t.get("local_digests"), list):
            continue  # remote Unraid boxes bring Unraid's own update status
        ref = t["image"]
        if ref.startswith("sha256:"):
            t["update_available"] = False
            t["registry_error"] = "Container mat enger Image-ID gestart, keen Tag"
            continue
        if ref not in cache:
            try:
                cache[ref] = registry_digest(ref)
            except Exception as e:  # registry down, private image, rate limit
                cache[ref] = None
                t["registry_error"] = str(e)[:120]
                log("registry", ref, e)
        rd = cache[ref]
        t["remote_digest"] = rd
        t["update_available"] = bool(rd) and rd not in t["local_digests"]


def collect_docker_unraid_remote(host, addr):
    """Docker on another Unraid box (docker "ssh"): names, images and Unraid's own update status. No CVE scan there.
    Unraid rewrites its status file only when it checks itself, so after an update by the night run it still says
    "update": the digest the container really runs decides."""
    out = ssh(addr, "docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}'; echo '@@UPD'; "
                    "cat /var/lib/docker/unraid-update-status.json 2>/dev/null; echo; echo '@@CID'; "
                    "docker ps -aq | xargs -r docker inspect --format '{{.Name}}|{{.Image}}'; echo '@@DIG'; "
                    "docker images -q --no-trunc | sort -u | xargs -r docker image inspect "
                    "--format '{{.Id}}|{{join .RepoDigests \" \"}}'")
    s = split_sections(out)
    try:
        status = json.loads(s.get("UPD") or "{}")
    except ValueError:
        status = {}
    image_of = dict(l.lstrip("/").split("|", 1) for l in s.get("CID", "").splitlines() if "|" in l)
    digests = {i: [d.split("@", 1)[1] for d in ds.split() if "@" in d]
               for i, ds in (l.split("|", 1) for l in s.get("DIG", "").splitlines() if "|" in l)}
    res = []
    for line in s["OS"].splitlines():
        if line.count("|") != 2:
            continue
        name, image, state = line.split("|")
        key = image if ":" in image.rsplit("/", 1)[-1] else image + ":latest"
        st = status.get(key, {})
        has = st.get("remote") in digests.get(image_of.get(name), [])
        res.append({"id": f"docker:{host}:{name}", "kind": "docker", "host": host, "name": name, "image": image,
                    "state": state, "update_available": st.get("status") == "false" and not has,
                    "remote_digest": st.get("remote"), "no_status": not st, "no_scan": True})
    return res


# ---------------------------------------------------------------- collectors

def collect_unraid(name, addr):
    out = ssh(addr, "cat /etc/unraid-version; echo '@@CHK'; cat /tmp/unraidcheck/result.json 2>/dev/null; "
                    "echo '@@STAGED'; head -1 /boot/changes.txt 2>/dev/null")
    s = split_sections(out)
    ver = re.search(r'version="([^"]+)"', s["OS"])
    try:
        chk = json.loads(s.get("CHK") or "{}")
    except ValueError:
        chk = {}
    st = re.match(r"#\s*Version\s+(\S+)", s.get("STAGED", "").strip())
    return unraid_target(name, ver.group(1) if ver else "?", chk.get("version"), bool(chk.get("isNewer")),
                         chk.get("changelogPretty"), st.group(1) if st else None)


def unraid_target(name, version, latest, newer, changelog, staged):
    """staged = the version written to the flash drive (/boot/changes.txt): after an update it runs after a restart."""
    pending = bool(staged and version != "?" and staged != version)
    return {"id": f"unraid:{name}", "kind": "unraid", "host": name, "name": f"Unraid OS ({name})",
            "version": version, "latest": latest, "staged": staged, "reboot_pending": pending,
            "update_available": newer and not (pending and staged == latest), "changelog": changelog}


def collect_pve(c, only=None):
    nodes = c["pve"]["nodes"]
    first = next(iter(nodes.values()))
    res = json.loads(ssh(first, "pvesh get /cluster/resources --type vm --output-format json"))
    targets, skipped = [], []
    for node, addr in nodes.items():
        if only is not None and f"pve:{node}" not in only:
            continue
        try:
            targets.append(pkg_target(f"pve:{node}", "pve-node", node, node, ssh(addr, PKG_SNIPPET, 600)))
        except Exception as e:
            skipped.append({"id": f"pve:{node}", "why": str(e)[:200]})
    for r in sorted(res, key=lambda r: r["vmid"]):
        if r.get("template"):
            continue
        tid, name, node = f"{r['type']}:{r['vmid']}", r.get("name", ""), r["node"]
        if only is not None and tid not in only:
            continue
        if r["status"] != "running":
            skipped.append({"id": tid, "name": name, "why": "net am Gaang"})
            continue
        try:
            if r["type"] == "lxc":
                cmd = f"pct exec {r['vmid']} -- sh -c {shlex.quote(PKG_SNIPPET)}"
                targets.append(pkg_target(tid, "lxc", node, f"CT{r['vmid']} {name}", ssh(nodes[node], cmd, 600),
                                          {"vmid": r["vmid"]}))
            else:
                cmd = f"qm guest exec {r['vmid']} --timeout 300 -- sh -c {shlex.quote(PKG_SNIPPET)}"
                j = json.loads(ssh(nodes[node], cmd, 600))
                targets.append(pkg_target(tid, "vm", node, f"VM{r['vmid']} {name}", j.get("out-data", ""),
                                          {"vmid": r["vmid"]}))
        except Exception as e:
            skipped.append({"id": tid, "name": name, "why": str(e)[:200]})
    return targets, skipped


def collect_ssh_hosts(c, only=None):
    targets, skipped = [], []
    for h in c.get("ssh_hosts", []):
        if only is not None and f"{h['kind']}:{h['name']}" not in only:
            continue
        try:
            out = ssh(h["addr"], PKG_SNIPPET, 600)
            targets.append(pkg_target(f"{h['kind']}:{h['name']}", h["kind"], h["name"], h["name"], out))
        except Exception as e:
            skipped.append({"id": f"{h['kind']}:{h['name']}", "name": h["name"], "why": str(e)[:200]})
    return targets, skipped


def collect_libvirt(c):
    """VMs on the libvirt host (config `libvirt`). Each one is matched with an ssh_hosts entry or reported as not reachable."""
    lv = c.get("libvirt")
    if not lv:
        return [], []
    out = ssh(lv["addr"], "virsh list --all --name; echo '@@STATE'; virsh list --all | tail -n +3")
    covered = {v: k for k, v in lv.get("map", {}).items()}
    skipped = []
    for line in split_sections(out).get("STATE", "").splitlines():
        m = re.match(r"\s*(\S+)\s+(.+?)\s{2,}(\S.*)$", line)
        if not m:
            continue
        name, state = m.group(2).strip(), m.group(3).strip()
        if name in lv.get("map", {}).values() or name in covered:
            continue
        why = lv.get("note", {}).get(name) or ("kee Zougang" if state == "running" else state)
        skipped.append({"id": f"vm:{lv['host']}:{name}", "name": f"VM {name} ({lv['host']})", "why": why})
    return [], skipped


def collect():
    c = conf()
    targets, skipped = [], []
    for fn in (lambda: collect_pve(c), lambda: collect_ssh_hosts(c), lambda: collect_libvirt(c)):
        try:
            t, s = fn()
            targets += t
            skipped += s
        except Exception as e:
            log("collect", e, traceback.format_exc())
            skipped.append({"id": "collector", "why": str(e)[:200]})
    for u in c.get("unraid", []):
        try:
            if u.get("docker") == "agent":
                import agents
                targets += agents.collect(u["name"])
                continue
            targets.append(collect_unraid(u["name"], u["addr"]))
            if u.get("docker") == "local":
                targets += collect_docker_local(u["name"])
            elif u.get("docker") == "ssh":
                targets += collect_docker_unraid_remote(u["name"], u["addr"])
        except Exception as e:
            skipped.append({"id": f"unraid:{u['name']}", "why": str(e)[:200]})
    for w in c.get("windows") or []:
        try:
            import agents
            targets.append(agents.collect_windows(w["name"]))
        except Exception as e:
            skipped.append({"id": f"windows:{w['name']}", "name": w["name"], "why": str(e)[:200]})
    for x in c.get("linux") or []:
        try:
            import agents
            targets.append(agents.collect_linux(x["name"]))
        except Exception as e:
            skipped.append({"id": f"linux:{x['name']}", "name": x["name"], "why": str(e)[:200]})
    check_image_updates(targets)
    return targets, skipped


# ---------------------------------------------------------------- CVE scan (trivy + CISA KEV)

def trivy(args, timeout):
    os.makedirs(os.path.join(DATA, "tmp"), exist_ok=True)
    env = dict(os.environ, TMPDIR=os.path.join(DATA, "tmp"))
    p = subprocess.run(["trivy", "--cache-dir", os.path.join(DATA, "trivy-cache"), "--quiet"] + args,
                       capture_output=True, text=True, timeout=timeout, env=env, errors="replace")
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[-300:])
    return json.loads(p.stdout or "{}")


def trivy_db_update():
    subprocess.run(["trivy", "--cache-dir", os.path.join(DATA, "trivy-cache"), "--quiet", "image",
                    "--download-db-only"], capture_output=True, timeout=900)
    try:
        meta = json.load(open(os.path.join(DATA, "trivy-cache", "db", "metadata.json")))
        return meta.get("UpdatedAt", "")
    except (OSError, ValueError):
        return ""


def vulns_of(report):
    out = []
    for r in report.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            score = 0.0
            for src in (v.get("CVSS") or {}).values():
                score = max(score, src.get("V3Score") or 0, src.get("V40Score") or 0)
            out.append({"cve": v["VulnerabilityID"], "pkg": v.get("PkgName"), "installed": v.get("InstalledVersion"),
                        "fixed": v.get("FixedVersion") or "", "severity": v.get("Severity", "UNKNOWN"),
                        "score": score, "title": (v.get("Title") or "")[:120]})
    return out


def write_rootfs(t):
    """The package list of a server as a small root directory that trivy can read."""
    root = os.path.join(DATA, "rootfs", re.sub(r"[^A-Za-z0-9_.-]", "_", t["id"]))
    for sub in ("etc", "var/lib/dpkg", "lib/apk/db"):
        os.makedirs(os.path.join(root, sub), exist_ok=True)
    open(os.path.join(root, "etc/os-release"), "w").write(t["_osrelease"])
    debv = os.path.join(root, "etc/debian_version")
    if t.get("_debv"):  # trivy detects Debian only from this file
        open(debv, "w").write(t["_debv"] + "\n")
    elif os.path.exists(debv):
        os.remove(debv)
    open(os.path.join(root, "var/lib/dpkg/status"), "w").write(t["_dpkg"])
    open(os.path.join(root, "lib/apk/db/installed"), "w").write(t["_apk"])
    files, db = t.get("_files") or {}, t.get("_rpmdb")   # from the Linux agent only; paths are checked there
    for rel in RELEASE_FILES + RPMDB_PATHS:
        p = os.path.join(root, rel)
        if rel in files or (db and db[0] == rel):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(files[rel].encode() if rel in files else db[1])
        elif os.path.exists(p):
            os.remove(p)
    return root


def add_vulns(targets, dbver, max_size, quick=False):
    """Software list (stored, see software.py) and CVEs of freshly collected targets. quick = download only the CVE
    lists of programs that are new here."""
    import agents
    import software as sw
    import feeds
    agents.new_scan()

    def each(fn):
        for t in targets:
            if t["kind"] == "unraid" or t.get("no_scan") or t.get("scan_error"):
                continue
            try:
                fn(t)
            except Exception as e:
                t["scan_error"] = str(e)[:200]
                log("scan", t["id"], e)
    each(lambda t: t.update(sbom=sw.record(t, max_size)))
    feeds.update(only_missing=quick)
    each(lambda t: t.update(vulns=sw.match(t["sbom"], dbver) + feeds.of(t["sbom"])))
    feeds.add_epss(targets)


def load_kev():
    """CVEs that are known to be exploited: CISA (USA) and EUVD (EU). A source that does not answer keeps its last
    entries."""
    old = jload("kev.json", {})
    kev = {}

    def get(src, url, rows):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=60) as r:
                new = rows(json.load(r))
            if not new:
                raise RuntimeError("empty list")
        except Exception as e:
            log("KEV", src, e)
            new = {c: v for c, v in old.items() if v.get("src", "cisa") == src}
        for c, v in new.items():
            kev.setdefault(c, {**v, "src": src})
    get("cisa", KEV_URL, lambda j: {v["cveID"]: {"added": v.get("dateAdded"), "name": v.get("vulnerabilityName")}
                                    for v in j.get("vulnerabilities", [])})
    get("euvd", EUVD_URL, lambda j: {v["cveId"]: {"added": v.get("dateAdded"), "name": None}
                                     for v in j if (v.get("cveId") or "").startswith("CVE-")})
    jsave("kev.json", kev)
    return kev


REBOOT_PKGS = re.compile(r"^(linux-image|pve-kernel|proxmox-kernel|linux-modules|systemd$|libc6$|libssl3|dbus$|"
                         r"kernel(-core|-default)?$|glibc$|linux-(lts|virt)$)")


def level(fixable, kev):
    if any(v["cve"] in kev for v in fixable):
        return 4
    if any(v["severity"] == "CRITICAL" for v in fixable):
        return 4
    if any(v["severity"] == "HIGH" for v in fixable):
        return 3
    if fixable:
        return 2
    return 1


def dedupe(vulns):
    seen, out = set(), []
    for v in vulns:
        if v["cve"] not in seen:
            seen.add(v["cve"])
            out.append(v)
    return out


RESTARTABLE = ("pve-node", "vps", "lxc", "unraid", "windows", "linux")   # a restart on its own is offered for these (stage "install", then "reboot")


def slot(i):
    """An update and a restart of the same target are two separate decisions."""
    return i["target"], i.get("action") == "reboot"


def make_items(targets, kev):
    """One item = one thing the admin can say yes or no to (update one target). ID changes when the offer changes."""
    items = []
    for t in targets:
        vulns = t.get("vulns") or []
        fixable = [v for v in vulns if v["fixed"]]
        item = None
        if t["kind"] == "docker":
            if t.get("update_available"):
                item = {"action": "docker-pull", "what": f"neit Image ({t['image']})",
                        "offer": t.get("remote_digest") or ""}
        elif t["kind"] == "unraid":
            if t.get("update_available"):
                item = {"action": "unraid-os", "what": f"{t['version']} → {t['latest']}", "offer": t["latest"],
                        "reboot": True}
        elif t["kind"] == "windows":
            if t.get("upgradable"):
                ups = t["upgradable"]
                sec = sum(1 for u in ups if u["security"])
                item = {"action": "pkg-upgrade", "what": f"{len(ups)} Windows-Updates" + (f" ({sec} Sécherheet)" if sec else ""),
                        "offer": ",".join(sorted(u["id"] for u in ups)), "reboot": any(u.get("reboot") for u in ups),
                        "packages": [{k: u[k] for k in ("pkg", "from", "to", "security")} for u in ups]}
        elif t.get("upgradable"):
            ups = t["upgradable"]
            sec = sum(1 for u in ups if u["security"])
            reboot = t["kind"] in ("pve-node", "vps", "vm", "linux") and any(REBOOT_PKGS.match(u["pkg"]) for u in ups)
            item = {"action": "pkg-upgrade", "what": f"{len(ups)} Paketer" + (f" ({sec} Sécherheet)" if sec else ""),
                    "offer": ",".join(sorted(f"{u['pkg']}={u['to']}" for u in ups)), "reboot": reboot,
                    "packages": ups}
        if t["kind"] in RESTARTABLE and t.get("reboot_pending"):
            if t["kind"] == "unraid":
                old, new, word = t.get("version"), t.get("staged"), "Unraid"
            elif t["kind"] == "windows":
                old, new, word = t.get("version"), None, "Windows"
            else:
                old, word = t.get("kernel"), "Kernel"
                new = t.get("kernel_new") if t.get("kernel_new") not in (None, "", old) else None
            items.append({"action": "reboot", "what": "Neistart" + (f" ({word} {old} → {new})" if new else ""),
                          "offer": f"reboot:{old}:{new or 'required'}", "reboot": True,
                          "id": hashlib.sha1(f"{t['id']}|reboot|{old}|{new}".encode()).hexdigest()[:12],
                          "target": t["id"], "kind": t["kind"], "host": t["host"], "name": t["name"], "level": 1,
                          "kev": [], "top": [], "n_crit": 0, "n_high": 0, "n_fix": 0, "epss": 0})
        if not item:
            continue
        upkgs = {u["pkg"] for u in t.get("upgradable", [])}
        if t["kind"] not in ("docker", "unraid"):
            fixable = [v for v in fixable if v["pkg"] in upkgs]  # only what this upgrade really fixes
        if t["kind"] == "docker":  # containers use the host kernel: kernel headers in an image are no risk
            fixable = [v for v in fixable if not (v["pkg"] or "").startswith(("linux-libc-dev", "linux-headers"))]
        if t["kind"] == "windows":   # no CVE list from Windows Update: Microsoft's own rating decides the level
            sev = [u["severity"] for u in t["upgradable"] if u["security"]]
            item.update({"id": hashlib.sha1(f"{t['id']}|{item['offer']}".encode()).hexdigest()[:12],
                         "target": t["id"], "kind": "windows", "host": t["host"], "name": t["name"],
                         "level": max([{"Critical": 4, "Important": 3}.get(s_, 2) for s_ in sev] or [1]),
                         "kev": [], "top": [], "n_crit": sev.count("Critical"), "n_high": sev.count("Important"),
                         "n_fix": len(sev), "epss": 0})
            items.append(item)
            continue
        item.update({"id": hashlib.sha1(f"{t['id']}|{item['offer']}".encode()).hexdigest()[:12],
                     "target": t["id"], "kind": t["kind"], "host": t["host"], "name": t["name"],
                     "level": level(fixable, kev),
                     "kev": sorted({v["cve"] for v in fixable if v["cve"] in kev}),
                     "top": dedupe(sorted(fixable, key=lambda v: (-(v["cve"] in kev), -v["score"], -(v.get("epss") or 0))))[:3],
                     "n_crit": sum(1 for v in fixable if v["severity"] == "CRITICAL"),
                     "n_high": sum(1 for v in fixable if v["severity"] == "HIGH"), "n_fix": len(fixable),
                     "epss": max((v.get("epss") or 0 for v in fixable), default=0)})
        items.append(item)
    return items


def mark_manual(items):
    """Why the night run would refuse an item (None = it can do it), so that it is not offered."""
    import night as nt
    for i in items:
        i["manual"] = None
        if i["kind"] == "docker":
            try:
                nt.preflight(i)
            except Exception as e:
                if type(e).__name__ == "Refused":
                    i["manual"] = str(e)
                else:
                    log("preflight", i["name"], e)


def recheck_manual(ids=None):
    """Ask again for items marked "by hand": the container may have moved to Compose or got a template since the
    last scan. Only clears or rewords a mark, never sets a new one. ids = only these items. Returns how many changed."""
    import night as nt
    items = jload("items.json", {"items": {}})["items"]
    changed = {}
    for k, i in items.items():
        if not i.get("manual") or i["kind"] != "docker" or i["status"] not in ("open", "queued", "snoozed", "failed") \
                or (ids is not None and k not in ids):
            continue
        try:
            nt.preflight(i)
            why = None
        except Exception as e:
            if type(e).__name__ != "Refused":  # host not reachable: the old mark stays
                log("recheck", i["name"], e)
                continue
            why = str(e)
        if why != i["manual"]:
            changed[k] = why
    if not changed:
        return 0
    with DB:  # the checks above ran without the lock: change only this field in the current file
        db = jload("items.json", {"items": {}, "next": 1})
        for k, why in changed.items():
            if k in db["items"]:
                db["items"][k]["manual"] = why
        jsave("items.json", db)
    emit("changed", {"what": "items"})
    return len(changed)


def scan():
    if not LOCK.acquire(blocking=False):
        log("scan already running")
        return False
    SCANNING.set()
    emit("state")
    try:
        with DB:
            st = jload("state.json", {})
            st["scan_started"] = now()
            jsave("state.json", st)
        os.makedirs(os.path.join(DATA, "tmp"), exist_ok=True)
        c = conf()
        targets, skipped = collect()
        dbver = trivy_db_update()
        before = (jload("inventory.json", {}).get("targets") or [], jload("kev.json", {}))
        kev = load_kev()
        add_vulns(targets, dbver, c.get("max_image_bytes", 20 * 2**30))
        items = make_items(targets, kev)
        mark_manual(items)
        save_inventory(targets, skipped, dbver, kev, scanned=True)
        _alert_cves(before[0], targets, before[1], kev)
        with DB:
            merge_items(items, _unsure(targets), {t["id"] for t in targets})
        try:
            import software as sw
            if not any(s_.get("id", "").startswith(("collector", "unraid:")) for s_ in skipped):
                sw.prune({t["id"] for t in targets} | {s_.get("id") for s_ in skipped})
            old = os.path.join(DATA, "image-scans.json")   # the cache before software.db
            if os.path.exists(old):
                os.remove(old)
        except Exception as e:
            log("software prune", e)
        emit("changed", {"what": "inventory"})
        if c.get("predownload", True) and not os.environ.get("PW_READONLY"):
            import pkgnight
            threading.Thread(target=pkgnight.predownload, name="predownload", daemon=True).start()
        return True
    finally:
        SCANNING.clear()
        LOCK.release()
        emit("state")


def _alert_cves(*a):
    import alerts
    try:
        alerts.new_cves(*a)
    except Exception as e:   # never lose a scan because of its message
        log("alert cves", traceback.format_exc(), e)


def _unsure(targets):
    """Targets whose update status is not known right now: their items stay as they are."""
    return {t["id"] for t in targets if t.get("registry_error") or t.get("no_status")}


def save_inventory(targets, skipped, dbver, kev, scanned=False):
    inv = [{k: v for k, v in t.items() if not k.startswith("_")} for t in targets]
    jsave("inventory.json", {"at": now(), "db": dbver, "targets": inv, "skipped": skipped})
    stuck = sorted({t["name"] for t in targets if t["kind"] == "docker" and not t.get("update_available")
                    and any(v["fixed"] and (v["severity"] == "CRITICAL" or v["cve"] in kev)
                            for v in t.get("vulns") or [])})
    with DB:
        st = jload("state.json", {})
        st.update({"last_match": now(), "db": dbver, "targets": len(targets), "skipped": len(skipped), "stuck": stuck})
        if scanned:
            st["last_scan"] = now()
        jsave("state.json", st)


def rematch():
    """New CVE database or KEV list: match the stored software lists again. Asks no server and opens no image.
    None = busy, False = nothing new, True = matched again."""
    import software as sw
    import feeds
    if LOCK.locked():
        return None
    new_feeds = feeds.update()   # up to two minutes of downloads: without the lock
    if not LOCK.acquire(blocking=False):
        return None
    try:
        with DB:
            st = jload("state.json", {})
            st["last_match"] = now()   # also when it fails: the next try is in some hours, not in a minute
            jsave("state.json", st)
        old_kev = jload("kev.json", {})
        dbver, kev = trivy_db_update(), load_kev()
        inv = jload("inventory.json", {})
        targets = inv.get("targets") or []
        if not targets or (not new_feeds and dbver == inv.get("db") and set(kev) == set(old_kev)):
            return False
        before = [dict(t) for t in targets]
        for t in targets:
            if not t.get("sbom"):
                continue
            try:
                t["vulns"] = sw.match(t["sbom"], dbver) + feeds.of(t["sbom"])
            except Exception as e:   # the old answer stays
                log("rematch", t["id"], e)
        feeds.add_epss(targets)
        items = make_items(targets, kev)
        save_inventory(targets, inv.get("skipped", []), dbver, kev)
        _alert_cves(before, targets, old_kev, kev)
        with DB:   # same targets, same offers: only the urgency of the items can change
            merge_items(items, {t["id"] for t in targets})
        emit("changed", {"what": "inventory"})
        return True
    finally:
        LOCK.release()
        emit("state")


def refresh(ids):
    """After an update: collect just these targets again (plus every local container whose image changed) and store
    their new versions. Called by the night run, which holds LOCK."""
    inv = jload("inventory.json", {})
    old = {t["id"]: t for t in inv.get("targets") or []}
    if not old:
        return 0
    c = conf()
    fresh = []

    def tried(fn):
        try:
            return fn()
        except Exception as e:
            log("refresh", e)
            return []
    for u in c.get("unraid", []):
        name, addr = u["name"], u["addr"]
        if u.get("docker") == "agent":
            if any(i == f"unraid:{name}" or i.startswith(f"docker:{name}:") for i in ids):
                import agents
                fresh += [t for t in tried(lambda: agents.collect(name)) if t["id"] in ids or t["kind"] == "docker"
                          and t["image_id"] != (old.get(t["id"]) or {}).get("image_id")]
            continue
        if f"unraid:{name}" in ids:
            fresh += tried(lambda: [collect_unraid(name, addr)])
        if any(i.startswith(f"docker:{name}:") for i in ids):
            if u.get("docker") == "local":
                fresh += [t for t in tried(lambda: collect_docker_local(name))
                          if t["id"] in ids or t["image_id"] != (old.get(t["id"]) or {}).get("image_id")]
            elif u.get("docker") == "ssh":
                fresh += [t for t in tried(lambda: collect_docker_unraid_remote(name, addr)) if t["id"] in ids]
    if any(i.startswith(("pve:", "lxc:", "qemu:")) for i in ids):
        fresh += tried(lambda: collect_pve(c, ids)[0])
    fresh += tried(lambda: collect_ssh_hosts(c, ids)[0])
    for w in c.get("windows") or []:
        if f"windows:{w['name']}" in ids:
            import agents
            fresh += tried(lambda: [agents.collect_windows(w["name"])])
    for x in c.get("linux") or []:
        if f"linux:{x['name']}" in ids:
            import agents
            fresh += tried(lambda: [agents.collect_linux(x["name"])])
    if not fresh:
        return 0
    check_image_updates(fresh)
    add_vulns(fresh, inv.get("db"), c.get("max_image_bytes", 20 * 2**30), quick=True)
    kev = jload("kev.json", {})
    items = make_items(fresh, kev)
    mark_manual(items)
    old.update({t["id"]: t for t in fresh})
    save_inventory(list(old.values()), inv.get("skipped", []), inv.get("db"), kev)
    got = {t["id"] for t in fresh}
    with DB:
        merge_items(items, (set(old) - got) | _unsure(fresh), got)
    emit("changed", {"what": "inventory"})
    return len(fresh)


# ---------------------------------------------------------------- items, decisions, queue

def superseded(item, items):
    """Is there a newer item for the same target, waiting or done?"""
    return any(slot(i) == slot(item) and i["id"] != item["id"] and i["status"] in ("open", "queued", "snoozed", "done")
               and i.get("created", "") > item.get("created", "") for i in items.values())


def settled(failed, items, targets):
    """IDs of the failed items that have nothing left to do: replaced by a newer item, or their target is up to date."""
    out = set()
    for i in failed:
        t = targets.get(i["target"])
        known = t and i["kind"] != "unraid" and not t.get("registry_error") and not t.get("no_status")
        need = t and t.get("reboot_pending" if i.get("action") == "reboot" else
                            "update_available" if i["kind"] == "docker" else "upgradable")
        if superseded(i, items) or (known and not need):
            out.add(i["id"])
    return out


def merge_items(new, unsure=(), collected=()):
    """Keep decisions. An open item whose offer changed is replaced (new ID, keeps its number).
    unsure = targets whose registry did not answer: their open item stays.
    collected = targets that were really looked at: an approved item without an offer any more is closed
    (a failed one stays for a day, so that a person sees it, unless a newer item took its place).
    A server that did not answer is not in there, so its approval stays.
    Rejected IDs are never offered again; a new version gives a new ID and is offered again."""
    db = jload("items.json", {"items": {}, "next": 1})
    items = db["items"]
    open_by_target = {slot(i): k for k, i in items.items() if i["status"] in ("open", "snoozed")}
    seen_targets = set()
    for it in new:
        seen_targets.add(slot(it))
        if it["id"] in items:
            old = items[it["id"]]
            if old["status"] == "gone":  # the offer is back (the registry or host did not answer last time)
                old.update(status="open", num=db["next"])
                db["next"] += 1
            if old["status"] in ("open", "queued", "snoozed"):
                for k in ("level", "epss", "kev", "top", "n_crit", "n_high", "n_fix", "what", "reboot", "packages", "manual"):
                    if k in it:
                        old[k] = it[k]
            continue
        num = None
        if slot(it) in open_by_target:
            prev = items.pop(open_by_target[slot(it)])
            num = prev["num"]
            if prev["status"] == "snoozed":   # a new version during the snooze stays snoozed
                it["snooze_until"] = prev.get("snooze_until")
        if num is None:
            num = db["next"]
            db["next"] += 1
        it.update({"num": num, "status": "snoozed" if it.get("snooze_until") else "open", "created": now(),
                   "reported": False})
        items[it["id"]] = it
    # open items that are no longer on offer (updated by hand, container gone) disappear
    for k in [k for k, i in items.items() if i["status"] in ("open", "snoozed") and slot(i) not in seen_targets
              and i["target"] not in unsure]:
        items[k]["status"] = "gone"
    for i in items.values():
        if i["status"] == "queued" and i["target"] in collected and slot(i) not in seen_targets \
                and i["target"] not in unsure:
            log("not on offer any more", i["num"], i["name"])
            i["status"] = "gone"
            i.pop("night_note", None)
    offered = {it["id"] for it in new}
    day_ago = (dt.datetime.now() - dt.timedelta(days=1)).isoformat()
    for k, i in items.items():
        if i["status"] == "failed" and k not in offered and i["target"] in collected and i["target"] not in unsure \
                and ((i.get("decided_run") or "") < day_ago or superseded(i, items)):
            log("failed one is settled", i["num"], i["name"])
            i["status"] = "gone"
    if not any(i["status"] in ("open", "queued", "snoozed") for i in items.values()):
        db["next"] = 1
    # forget closed items after 60 days, but keep rejected IDs so they are not offered again
    cutoff = (dt.datetime.now() - dt.timedelta(days=60)).isoformat()
    for k in [k for k, i in items.items() if i["status"] in ("gone", "done", "failed") and i.get("created", "") < cutoff]:
        items.pop(k)
    jsave("items.json", db)
    emit("changed", {"what": "items"})


def wake_snoozed():
    """Snoozed items whose date has come are open again."""
    today = dt.date.today().isoformat()
    with DB:
        db = jload("items.json", {"items": {}, "next": 1})
        hit = [i for i in db["items"].values() if i["status"] == "snoozed" and (i.get("snooze_until") or "") <= today]
        for i in hit:
            i["status"] = "open"
            i.pop("snooze_until", None)
        if hit:
            jsave("items.json", db)
    if hit:
        emit("changed", {"what": "items"})
    return len(hit)


def status_text():
    st = jload("state.json", {})
    inv = jload("inventory.json", {})
    lines = [f"Leschte Scan: {st.get('last_scan', 'nach keen')} · {st.get('targets', 0)} Ziler · Trivy-DB {st.get('db', '?')[:10]}"]
    for s in inv.get("skipped", []):
        lines.append(f"• net gepréift: {s.get('name') or s['id']} – {s['why']}")
    errs = [t for t in inv.get("targets", []) if t.get("scan_error")]
    for t in errs[:15]:
        lines.append(f"• Scan-Feeler: {t['name']} – {t['scan_error']}")
    return "\n".join(lines)


# ---------------------------------------------------------------- HTTP + schedule

def _next(hhmm):
    hh, mm = map(int, hhmm.split(":"))
    nowt = dt.datetime.now()
    nxt = nowt.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return nxt + dt.timedelta(days=1) if nxt <= nowt else nxt


def _rematch_at(c, other):
    """Some hours after the last match, but never shortly before the scan or the night run: they start on time."""
    nowt = dt.datetime.now()
    try:
        last = dt.datetime.fromisoformat(jload("state.json", {}).get("last_match") or "")
    except ValueError:
        last = nowt
    at = max(nowt, last + dt.timedelta(hours=float(c.get("rematch_hours", 6))))
    return other + dt.timedelta(minutes=1) if at > other - dt.timedelta(minutes=30) else at


def scheduler():
    """New CVEs every rematch_hours, daily scan at scan_time and, when night_run_enabled, the night run at night_time
    (local time, container TZ=Europe/Luxembourg). The config is re-read every time."""
    while True:
        c = conf()
        jobs = {"scan": _next(c.get("scan_time", "05:30")), "night": _next(c.get("night_time", "02:30"))}
        jobs["rematch"] = _rematch_at(c, min(jobs.values()))
        job, when = min(jobs.items(), key=lambda kv: kv[1])
        time.sleep(max(0, (when - dt.datetime.now()).total_seconds()))
        try:
            if job == "scan":
                scan()
            elif job == "rematch":
                r = rematch()
                if r is not None:   # None = busy, asked again in a minute
                    log("rematch", "matched again" if r else "nothing new")
            elif conf().get("night_run_enabled"):
                import night
                while LOCK.locked() and night.window_open(conf(), when):
                    time.sleep(20)  # an update started on the web page is still running
                log("night", night.night())
        except Exception as e:
            log(job + " failed", traceback.format_exc())
            import alerts
            what = {"scan": "De Scan", "night": "Den Nuetslaf", "rematch": "D'Sich no neie Lücken"}[job]
            alerts.add("job:" + job, f"🆘 *Patchwarden*: {what} ass ofgebrach: {str(e)[:200]}")
        time.sleep(61)  # never twice in the same minute


def _verify_pending():
    try:
        import osnight
        osnight.verify_pending()
    except Exception:
        log("verify_pending failed", traceback.format_exc())


def serve():
    """Web page + API (FastAPI/uvicorn). The scheduler and the pending-reboot check start with the web server."""
    import uvicorn
    from server.app import app
    port = int(os.environ.get("PW_PORT", "8080"))
    from server import mobile
    if port == mobile.PORT:
        sys.exit("PW_PORT and PW_APP_PORT must be different: the second one is the door to the outside")
    ports = [port] + ([mobile.PORT] if mobile.public_url() else [])
    socks = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        socks.append(s)
    log("listening on", *ports)
    uvicorn.Server(uvicorn.Config(app, log_level="warning", proxy_headers=True, access_log=False, server_header=False,
                                  forwarded_allow_ips=os.environ.get("PW_TRUSTED_PROXIES", "127.0.0.1"))).run(sockets=socks)


import urllib.parse  # noqa: E402

if __name__ == "__main__":
    sys.modules["patchwarden"] = sys.modules["__main__"]  # one LOCK/DB/PROGRESS for night.py, web.py …
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    os.umask(0o077)   # database, settings and tokens are for this process only
    if cmd == "serve":
        serve()
    elif cmd == "agent":
        import agent
        agent.main()
    elif cmd == "collect":
        t, s = collect()
        jsave("inventory.json", {"at": now(), "targets": [{k: v for k, v in x.items() if not k.startswith("_")}
                                                          for x in t], "skipped": s})
        print(f"{len(t)} targets, {len(s)} skipped")
    elif cmd == "scan":
        scan()
        print(status_text())
    elif cmd in ("set-password", "user"):
        # patchwarden.py user <name> [admin|approver|viewer]   (set-password = user admin admin, like v1)
        from server import auth as _auth, db as _db
        _db.conn()
        name = sys.argv[2] if cmd == "user" and len(sys.argv) > 2 else "admin"
        role = sys.argv[3] if cmd == "user" and len(sys.argv) > 3 else "admin"
        if role not in _auth.ROLES:
            sys.exit("Roll: admin, approver oder viewer")
        _auth.create_user_cli(name, role)
    elif cmd == "report":
        import overview
        print(overview.overview(mark=False))
    elif cmd == "night":
        import night
        dry = "--dry" in sys.argv
        nums = [int(a) for a in sys.argv[2:] if a.isdigit()] or None
        rec = night.night(dry=dry, only=nums)
        print(json.dumps(rec, indent=1, ensure_ascii=False))
        print(night.night_text(rec))
    elif cmd in ("backup", "verify", "restore-test-lxc"):
        import backup as bk
        tid = sys.argv[2]
        if cmd == "backup":
            tg = [x for x in jload("inventory.json", {}).get("targets", []) if x["id"] == tid]
            if not tg:
                sys.exit(f"onbekannt: {tid}")
            prefix, man = bk.backup(tg[0])
            print(prefix, json.dumps(man["files"], indent=1))
        elif cmd == "verify":
            prefix, man = bk.latest(tid)
            for name, f in man["files"].items():
                if f and name.endswith(".tar.zst"):
                    print(prefix, name, f["bytes"], "bytes,", bk.verify_tar(f"{prefix}/{name}", f["sha256"]), "entries ok")
        else:
            prefix, man = bk.latest(tid)
            print(prefix, bk.restore_test_lxc(prefix, man, int(sys.argv[3]), sys.argv[4]))
    else:
        sys.exit(__doc__)
