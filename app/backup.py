"""Patchwarden stage 2: backup of one target to RustFS (bucket `hermes`) before it gets updated, and restore tests.

Everything is streamed: source (ssh) -> zstd (here) -> sha256 -> rclone rcat -> RustFS. Nothing lands on a local disk.
Key layout: hermes/<target>/<YYYYMMDD-HHMMSS>/<files> + manifest.json. The bucket deletes objects after 14 days.

  docker    appdata binds + compose dir / Unraid template + `docker inspect`; container stopped during the tar
  lxc       vzdump --stdout --mode snapshot (restore: pct restore)
  vps       /etc /root /opt /srv /home /usr/local + package list
  pve-node  /etc (incl. /etc/pve) /root /var/lib/pve-cluster + package list
  unraid    the flash drive (/boot)
"""
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile

import patchwarden as pw

RUSTFS_ENV = os.path.join(pw.SECRETS, "rustfs.env")
APPDATA = re.compile(r"^/mnt/[^/]+/appdata/")
CHUNK = 1 << 20


def _rustfs():
    cfg = {}
    for line in open(RUSTFS_ENV):
        if "=" in line:
            k, v = line.strip().split("=", 1)
            cfg[k] = v
    env = dict(os.environ, RCLONE_CONFIG_RFS_TYPE="s3", RCLONE_CONFIG_RFS_PROVIDER="Other",
               RCLONE_CONFIG_RFS_ENDPOINT=cfg["RUSTFS_ENDPOINT"], RCLONE_CONFIG_RFS_ACCESS_KEY_ID=cfg["RUSTFS_ACCESS_KEY"],
               RCLONE_CONFIG_RFS_SECRET_ACCESS_KEY=cfg["RUSTFS_SECRET_KEY"], RCLONE_CONFIG_RFS_FORCE_PATH_STYLE="true",
               RCLONE_CONFIG_RFS_REGION="us-east-1", RCLONE_CONFIG_RFS_NO_CHECK_BUCKET="true")
    return env, cfg.get("RUSTFS_BUCKET", "hermes")


def rclone(args, input_=None, timeout=600):
    env, _ = _rustfs()
    p = subprocess.run(["rclone"] + args, input=input_, capture_output=True, timeout=timeout, env=env)
    if p.returncode != 0:
        raise RuntimeError("rclone " + args[0] + ": " + p.stderr.decode(errors="replace").strip()[-300:])
    return p.stdout


def remote(key):
    return f"rfs:{_rustfs()[1]}/{key}"


def stream(producer, key, compress=True, timeout=6 * 3600):
    """Run producer (argv), pipe its stdout (zstd-compressed) into RustFS. Returns (bytes, sha256)."""
    env, _ = _rustfs()
    src = subprocess.Popen(producer, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    mid = src
    if compress:
        mid = subprocess.Popen(["zstd", "-T0", "-3", "-q", "-c"], stdin=src.stdout, stdout=subprocess.PIPE)
        src.stdout.close()
    up = subprocess.Popen(["rclone", "rcat", "--s3-chunk-size", "64M", remote(key)], stdin=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env)
    h, n = hashlib.sha256(), 0
    try:
        while True:
            b = mid.stdout.read(CHUNK)
            if not b:
                break
            h.update(b)
            n += len(b)
            up.stdin.write(b)
        up.stdin.close()
        rc_up = up.wait(timeout)
        rc_src = src.wait(timeout)
        rc_mid = mid.wait(timeout) if mid is not src else 0
    except Exception:
        for p in (src, mid, up):
            p.kill()
        raise
    err = src.stderr.read().decode(errors="replace").strip()[-300:]
    if rc_src or rc_mid or rc_up:
        try:
            rclone(["deletefile", remote(key)])
        except Exception:
            pass
        raise RuntimeError(f"Backup {key} gescheitert (Quell rc={rc_src}, zstd rc={rc_mid}, upload rc={rc_up}): "
                           + (err or up.stderr.read().decode(errors="replace").strip()[-300:]))
    if n < 64:
        raise RuntimeError(f"Backup {key} ass eidel")
    return n, h.hexdigest()


def put_text(key, text):
    rclone(["rcat", remote(key)], input_=text.encode())


def _prefix(t):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", t["id"]) + "/" + dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _host_addr(name):
    c = pw.conf()
    for u in c.get("unraid", []):
        if u["name"] == name:
            return u["addr"]
    for h in c.get("ssh_hosts", []):
        if h["name"] == name:
            return h["addr"]
    nodes = c["pve"]["nodes"]
    if name in nodes:
        return nodes[name]
    raise KeyError(f"onbekannten Host {name}")


def _tar_paths(addr, paths, excludes=()):
    ex = " ".join(f"--exclude={shlex.quote(e)}" for e in excludes)
    q = " ".join(shlex.quote(p) for p in paths)
    # existing paths only; --ignore-failed-read: a socket or a file that vanishes must not kill the backup
    cmd = (f"set --; for p in {q}; do [ -e \"$p\" ] && set -- \"$@\" \"$p\"; done; "   # stays quoted: names come from labels
           f"[ $# -gt 0 ] || {{ echo 'keng Pfade' >&2; exit 3; }}; "
           f"tar --ignore-failed-read --warning=no-file-changed --warning=no-file-removed {ex} -cf - -- \"$@\"; "
           f"r=$?; [ $r -le 1 ] && exit 0 || exit $r")
    return pw.ssh_args(addr, cmd)


def _size(addr, paths):
    q = " ".join(shlex.quote(p) for p in paths)
    out = pw.ssh(addr, f"du -scb -- {q} 2>/dev/null | tail -1", 1800)
    return int(out.split()[0]) if out.strip() else 0


def backup_docker(t, prefix):
    addr = _host_addr(t["host"])
    info = json.loads(pw.ssh(addr, f"docker inspect {shlex.quote(t['name'])}", check=True))[0]
    labels = info["Config"].get("Labels") or {}
    paths = sorted({m["Source"] for m in info.get("Mounts", []) if m["Type"] == "bind" and APPDATA.match(m["Source"])})
    wd = labels.get("com.docker.compose.project.working_dir")
    import night
    if wd and (night.mode_of(info)[0] != "compose" or night.labels_from_image(addr, info)):
        wd = None   # the image says so, not the admin: it could name any folder of the host
    if wd:
        old, new = night.MOVED_COMPOSE
        if wd.startswith(old) and "yes" not in pw.ssh(addr, f"[ -d {shlex.quote(wd)} ] && echo yes || true"):
            wd = new + wd[len(old):]
        paths.append(wd)
    if t["host"] in {u["name"] for u in pw.conf().get("unraid", [])}:
        paths.append(f"/boot/config/plugins/dockerMan/templates-user/my-{t['name']}.xml")
    files = {"inspect.json": None}
    put_text(f"{prefix}/inspect.json", json.dumps(info, indent=1))
    if not [p for p in paths if APPDATA.match(p)]:
        # no appdata (stateless container): config + inspect are the backup, the old image is kept as rollback
        pass
    size = _size(addr, paths)
    limit = pw.conf().get("backup_max_bytes", 60 * 2**30)
    if size > limit:
        raise RuntimeError(f"Appdata ze grouss fir de Backup ({size // 2**30} GB > {limit // 2**30} GB)")
    excludes = pw.conf().get("backup_excludes", {}).get(t["name"], [])
    running = info["State"]["Running"]
    if running:
        pw.ssh(addr, f"docker stop -t 60 {shlex.quote(t['name'])}", 180, check=True)
    try:
        n, sha = stream(_tar_paths(addr, paths, excludes), f"{prefix}/data.tar.zst")
    finally:
        if running:
            pw.ssh(addr, f"docker start {shlex.quote(t['name'])}", 180, check=True)
    files["data.tar.zst"] = {"bytes": n, "sha256": sha, "paths": paths, "raw_bytes": size}
    return files


def backup_lxc(t, prefix):
    addr = pw.conf()["pve"]["nodes"][t["host"]]
    vmid = int(t["vmid"])
    put_text(f"{prefix}/pct-config.txt", pw.ssh(addr, f"pct config {vmid}", check=True))
    cmd = f"set -o pipefail; vzdump {vmid} --stdout --mode snapshot --quiet 1"
    n, sha = stream(pw.ssh_args(addr, f"bash -c {shlex.quote(cmd)}"), f"{prefix}/vzdump.tar.zst")
    return {"vzdump.tar.zst": {"bytes": n, "sha256": sha, "vmid": vmid, "node": t["host"]}}


VPS_PATHS = ["/etc", "/root", "/opt", "/srv", "/home", "/usr/local"]
PVE_PATHS = ["/etc", "/root", "/var/lib/pve-cluster"]
PKG_LIST = "dpkg --get-selections 2>/dev/null; apt-mark showmanual 2>/dev/null | sed 's/^/manual: /'"


def backup_files(t, prefix, paths):
    addr = _host_addr(t["host"])
    put_text(f"{prefix}/packages.txt", pw.ssh(addr, PKG_LIST))
    excludes = ["/root/.cache", "/opt/containerd", "/var/lib/docker"]
    n, sha = stream(_tar_paths(addr, paths, excludes), f"{prefix}/files.tar.zst")
    return {"files.tar.zst": {"bytes": n, "sha256": sha, "paths": paths}}


def backup_unraid(t, prefix):
    addr = _host_addr(t["host"])
    n, sha = stream(_tar_paths(addr, ["/boot"]), f"{prefix}/flash.tar.zst")
    return {"flash.tar.zst": {"bytes": n, "sha256": sha}}


def _not_via_store():
    """Containers the backup itself depends on (patchwarden, the S3 store): stopping them would kill the backup.
    Config key `backup_store_containers`."""
    return {"patchwarden", *(pw.conf().get("backup_store_containers") or [])}


def backup(t):
    """Back up one inventory target. Raises on any failure: no backup -> no update."""
    if t["kind"] == "docker" and t["name"] in _not_via_store():
        raise RuntimeError(f"{t['name']} kann net an de RustFS geséchert ginn (et hänkt selwer drun)")
    prefix = _prefix(t)
    started = pw.now()
    kind = t["kind"]
    if kind == "docker":
        files = backup_docker(t, prefix)
    elif kind == "lxc":
        files = backup_lxc(t, prefix)
    elif kind == "vps":
        files = backup_files(t, prefix, VPS_PATHS)
    elif kind == "pve-node":
        files = backup_files(t, prefix, PVE_PATHS)
    elif kind == "unraid":
        files = backup_unraid(t, prefix)
    else:
        raise RuntimeError(f"keen Backup fir {kind}")
    man = {"target": t["id"], "name": t["name"], "kind": kind, "host": t["host"], "started": started,
           "finished": pw.now(), "files": files}
    put_text(f"{prefix}/manifest.json", json.dumps(man, indent=1))
    pw.log("backup ok", t["id"], prefix, {k: (v or {}).get("bytes") for k, v in files.items()})
    return prefix, man


# ---------------------------------------------------------------- restore tests

def verify_tar(key, sha):
    """Download, check sha256, decompress and list the whole tar. Returns number of entries."""
    env, _ = _rustfs()
    cat = subprocess.Popen(["rclone", "cat", remote(key)], stdout=subprocess.PIPE, env=env)
    dec = subprocess.Popen(["zstd", "-d", "-q", "-c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    lst = subprocess.Popen(["tar", "-tf", "-"], stdin=dec.stdout, stdout=subprocess.PIPE)
    dec.stdout.close()
    h = hashlib.sha256()
    import threading
    count = {"n": 0}

    def counter():
        for _ in lst.stdout:
            count["n"] += 1
    th = threading.Thread(target=counter)
    th.start()
    while True:
        b = cat.stdout.read(CHUNK)
        if not b:
            break
        h.update(b)
        dec.stdin.write(b)
    dec.stdin.close()
    rcs = (cat.wait(), dec.wait(), lst.wait())
    th.join()
    if any(rcs):
        raise RuntimeError(f"Restore-Test {key}: rc={rcs}")
    if h.hexdigest() != sha:
        raise RuntimeError(f"Restore-Test {key}: sha256 stëmmt net")
    return count["n"]


def restore_test_lxc(prefix, man, test_vmid, storage):
    """Real restore of a vzdump into a NEW, stopped CT (test_vmid), check its config, then destroy it."""
    f = man["files"]["vzdump.tar.zst"]
    node = f["node"]
    addr = pw.conf()["pve"]["nodes"][node]
    if pw.ssh(addr, f"pct status {test_vmid} 2>/dev/null || true").strip():
        raise RuntimeError(f"CT {test_vmid} gëtt et schonn")
    tmp = f"/var/tmp/pw-restore-{test_vmid}.tar"
    env, _ = _rustfs()
    cat = subprocess.Popen(["rclone", "cat", remote(f"{prefix}/vzdump.tar.zst")], stdout=subprocess.PIPE, env=env)
    dec = subprocess.Popen(["zstd", "-d", "-q", "-c"], stdin=cat.stdout, stdout=subprocess.PIPE)
    cat.stdout.close()
    put = subprocess.run(pw.ssh_args(addr, f"cat > {tmp}"), stdin=dec.stdout, capture_output=True, timeout=7200)
    if cat.wait() or dec.wait() or put.returncode:
        raise RuntimeError(f"Restore-Test: Download gescheitert {put.stderr[-200:]!r}")
    try:
        out = pw.ssh(addr, f"pct restore {test_vmid} {tmp} --storage {shlex.quote(storage)} --unique 1 "
                           f"--start 0 2>&1; echo RC=$?", 3600)
        if "RC=0" not in out:
            raise RuntimeError("pct restore: " + out.strip()[-300:])
        cfg = pw.ssh(addr, f"pct config {test_vmid}", check=True)
        orig = {l.split(":", 1)[0] for l in pw.ssh(addr, f"pct config {f['vmid']}").splitlines() if ":" in l}
        new = {l.split(":", 1)[0] for l in cfg.splitlines() if ":" in l}
        missing = sorted(orig - new - {"lock", "parent"})
        return {"restored_as": test_vmid, "config_keys_missing": missing}
    finally:
        pw.ssh(addr, f"pct destroy {test_vmid} --purge 1 >/dev/null 2>&1; rm -f {tmp}", 600)


def latest(target_id):
    """Newest backup prefix of a target in RustFS."""
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", target_id)
    out = rclone(["lsf", "--dirs-only", remote(base + "/")]).decode().split()
    if not out:
        raise RuntimeError(f"keen Backup fir {target_id}")
    prefix = base + "/" + sorted(out)[-1].rstrip("/")
    man = json.loads(rclone(["cat", remote(prefix + "/manifest.json")]))
    return prefix, man
