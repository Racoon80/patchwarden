"""Patchwarden stage 4: package updates in the night run (called from night.run_item).
VPS reboot themselves when needed, PVE nodes go fully automatic (HA maintenance, reboot, back), one node per night.

  lxc       backup (vzdump -> RustFS) + ZFS snapshot pw<date> -> apt upgrade inside (pct exec) -> services check
            failure -> `pct rollback` to the snapshot (seconds), start, check again
  vps       backup (files -> RustFS) -> apt upgrade -> reboot if /var/run/reboot-required -> services + containers check
            no automatic rollback (no snapshot API key in patchwarden): failure = 🆘 with the backup path
  pve-node  cluster must be healthy (quorum, all nodes online, no node in maintenance, HA without errors)
            -> backup (/etc incl. /etc/pve, /root, /var/lib/pve-cluster) -> apt full-upgrade
            -> new kernel? stop the HA services that may run on no other node (strict node-affinity rule, see
               conf pve.pinned), HA node-maintenance on, wait until every other HA service left the node, reboot,
               wait for the node to rejoin, maintenance off, start the pinned ones, wait until all are started
            -> PVE services + cluster check. No rollback (a kernel cannot be un-installed safely at night).
Refused (stays queued with a note): an upgrade that would REMOVE a package (apt simulation shows Remv), VMs (no
access yet), another PVE node already done this night.
"""
import datetime as dt
import json
import re
import shlex
import time

import patchwarden as pw

APT_ENV = "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1; "
APT_OPTS = ("-o DPkg::Lock::Timeout=900 -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold")
VERB = {"lxc": "upgrade --with-new-pkgs", "vps": "upgrade --with-new-pkgs", "pve-node": "full-upgrade"}
# services that come and go on their own: never count them as "lost" after the update
TRANSIENT = re.compile(r"^(apt|unattended|packagekit|fwupd|man-db|systemd-tmpfiles|e2scrub|logrotate|motd-news|"
                       r"user@|session-|getty@|serial-getty@|systemd-fsck|plymouth|cloud-|snapd\.|"
                       r"pve-daily-update|pvesr|dpkg-db-backup|update-notifier|ua-|apport)")
BASELINE = (r"systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}'; "
            r"echo @@FAILED; systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'; "
            # started by D-Bus when a program asks for them, and wanted by nothing at boot (polkit): idle = fine
            r"echo @@ONDEMAND; for u in $(sed -n 's/^SystemdService=//p' /usr/share/dbus-1/system-services/*.service "
            r'2>/dev/null | sort -u); do [ "$(systemctl show -p ActiveState,UnitFileState,WantedBy,RequiredBy $u '
            r"2>/dev/null | sort | tr '\n' ' ')"
            r'''" = 'ActiveState=inactive RequiredBy= UnitFileState=static WantedBy= ' ] '''
            r"&& systemctl show -p Id --value $u; done; "   # Id: the D-Bus file often names an alias
            r"echo @@DOCKER; command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null; "
            r"echo @@BOOT; cat /proc/sys/kernel/random/boot_id; echo @@END")
PVE_UNITS = ["pve-cluster", "corosync", "pvedaemon", "pveproxy", "pve-ha-lrm", "pve-ha-crm", "pvestatd"]


class Refused(Exception):
    pass


def _c():
    return pw.conf()


def nodes():
    return _c()["pve"]["nodes"]


def peer(exclude=None):
    """A PVE node that answers, other than `exclude` (cluster questions while a node reboots)."""
    for n, a in nodes().items():
        if n == exclude:
            continue
        try:
            pw.ssh(a, "true", 20, check=True)
            return a
        except Exception:
            continue
    raise RuntimeError("keen PVE-Node äntwert")


def ssh_close(addr, user=None):
    """Drop the shared SSH connection (before a reboot, so the next call opens a fresh one)."""
    pw.ssh_close(addr, user)


# ---------------------------------------------------------------- generic: run where, baseline, apt

class Where:
    """How to run a shell command on the target: on a host over SSH, or inside an LXC via pct exec."""

    def __init__(self, addr, vmid=None, user=None):
        self.addr, self.vmid, self.user = addr, vmid, user

    def run(self, cmd, timeout=900, check=False):
        if self.vmid is not None:
            cmd = f"pct exec {self.vmid} -- bash -c {shlex.quote(cmd)}"
        return pw.ssh(self.addr, cmd, timeout, user=self.user, check=check)


def baseline(w):
    s = pw.split_sections(w.run(BASELINE, 120))
    if "END" not in s:
        raise RuntimeError("Zoustand net liesbar")
    run = {x for x in s["OS"].split() if x and not TRANSIENT.match(x)}
    return {"services": run, "failed": set(s.get("FAILED", "").split()),
            "ondemand": set(s.get("ONDEMAND", "").split()),
            "docker": set(s.get("DOCKER", "").split()), "boot": s.get("BOOT", "").strip()}


def compare(before, after):
    """List of problems; empty = fine."""
    probs = []
    lost = sorted(before["services"] - after["services"] - after["ondemand"])
    if lost:
        probs.append("Servicer net méi um Lafen: " + ", ".join(lost[:8]))
    newfail = sorted(after["failed"] - before["failed"])
    if newfail:
        probs.append("nei gescheitert: " + ", ".join(newfail[:8]))
    gone = sorted(before["docker"] - after["docker"])
    if gone:
        probs.append("Container net méi um Lafen: " + ", ".join(gone[:8]))
    return probs


def settle(w, before, wait=180):
    """Compare repeatedly for up to `wait` seconds (services need a moment after a restart or reboot)."""
    deadline = time.time() + wait
    probs = ["?"]
    while time.time() < deadline:
        try:
            probs = compare(before, baseline(w))
        except Exception as e:
            probs = [str(e)[:200]]
        if not probs:
            return []
        time.sleep(15)
    return probs


def simulate(w, kind):
    out = w.run(APT_ENV + f"apt-get -o DPkg::Lock::Timeout=900 update -qq >/dev/null 2>&1; apt-get -s {VERB[kind]} 2>&1",
                900)
    rem = [l.split()[1] for l in out.splitlines() if l.startswith("Remv ")]
    inst = [l.split()[1] for l in out.splitlines() if l.startswith("Inst ")]
    if rem:
        raise Refused("den Update géif Paketer ewechhuelen (" + ", ".join(rem[:5]) + ") – mat der Hand")
    return inst


def apt_upgrade(w, kind):
    out = w.run(APT_ENV + f"apt-get {APT_OPTS} {VERB[kind]} 2>&1; echo RC=$?", 3600)
    if "RC=0" not in out:
        raise RuntimeError("apt: " + out.strip()[-400:])
    return out


def still_pending(w, item):
    """Does the target still want the restart this item offers (a restart in between makes it moot)?"""
    out = w.run("uname -r; [ -f /var/run/reboot-required ] && echo REQ; "
                "ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1", 30)
    lines = out.split()
    if "REQ" in lines:
        return True
    kern = [x for x in lines if x != "REQ"]
    return item["kind"] != "lxc" and len(kern) == 2 and kern[0] != kern[1]


DOWNLOADS = "downloads.json"
_DL = __import__("threading").Lock()


def predownload(budget=3600):
    """After the scan: fetch the packages of every waiting package update into the target's apt cache, so that the
    update itself is quicker. Nothing is installed. Runs beside everything else: apt's own lock keeps it apart."""
    if not _DL.acquire(blocking=False):
        return
    try:
        t0 = time.time()
        items = [i for i in pw.jload("items.json", {"items": {}})["items"].values()
                 if i["status"] in ("open", "queued", "snoozed") and i.get("action") == "pkg-upgrade"
                 and i["kind"] in (*VERB, "windows", "linux")]
        done = {k: v for k, v in pw.jload(DOWNLOADS, {}).items() if k in {i["id"] for i in items}}
        for i in items:
            if time.time() - t0 > budget:
                break
            if (done.get(i["id"]) or {}).get("ok"):
                continue
            try:
                if i["kind"] in ("windows", "linux"):
                    import agents
                    agents.download(i)
                    done[i["id"]] = {"at": pw.now(), "ok": True, "why": None}
                    pw.jsave(DOWNLOADS, done)
                    continue
                w = where_of(i)
                out = w.run("df -Pk /var/cache/apt/archives | awk 'NR==2{print $4}'", 30).strip()
                if not out.isdigit() or int(out) < 1024 * 1024:
                    done[i["id"]] = {"at": pw.now(), "ok": False, "why": "manner wéi 1 GB fräi"}
                    continue
                r = w.run(APT_ENV + f"apt-get -o DPkg::Lock::Timeout=60 -d -y -q {VERB[i['kind']]} 2>&1 | tail -3; "
                          "echo RC=${PIPESTATUS[0]}", 1800)
                done[i["id"]] = {"at": pw.now(), "ok": "RC=0" in r, "why": None if "RC=0" in r else r.strip()[-200:]}
            except Refused as e:
                done[i["id"]] = {"at": pw.now(), "ok": False, "why": str(e)}
            except Exception as e:
                pw.log("predownload", i["name"], e)
                done[i["id"]] = {"at": pw.now(), "ok": False, "why": str(e)[:200]}
            pw.jsave(DOWNLOADS, done)
            pw.emit("changed", {"what": "items"})
        pw.jsave(DOWNLOADS, done)
    finally:
        _DL.release()


def where_of(item):
    """Where an item's commands run."""
    kind = item["kind"]
    if kind == "pve-node":
        return Where(nodes()[item["target"].split(":", 1)[1]])
    if kind == "lxc":
        vmid = int(item["target"].split(":")[1])
        node, status = locate_ct(vmid)
        if status != "running":
            raise Refused(f"CT {vmid} leeft net")
        return Where(nodes()[node], vmid)
    h = next((x for x in _c().get("ssh_hosts", []) if f"{x['kind']}:{x['name']}" == item["target"]), None)
    if not h:
        raise Refused("onbekannte VPS")
    return Where(h["addr"], user=h.get("user", "root"))


def wait_ssh(addr, old_boot, timeout=900, user=None):
    """Wait until the host answers with a NEW boot id."""
    deadline = time.time() + timeout
    time.sleep(20)
    while time.time() < deadline:
        ssh_close(addr, user)
        try:
            b = pw.ssh(addr, "cat /proc/sys/kernel/random/boot_id", 20, user=user, check=True).strip()
            if b and b != old_boot:
                return True
        except Exception:
            pass
        time.sleep(15)
    return False


def reboot(addr, user=None):
    pw.ssh(addr, "systemd-run --on-active=3 --unit=pw-reboot systemctl reboot >/dev/null 2>&1 || "
                 "(sleep 3; reboot) >/dev/null 2>&1 &", 30, user=user)
    ssh_close(addr, user)


# ---------------------------------------------------------------- LXC

def locate_ct(vmid):
    res = json.loads(pw.ssh(peer(), "pvesh get /cluster/resources --type vm --output-format json", 60, check=True))
    for r in res:
        if r["vmid"] == vmid and r["type"] == "lxc":
            return r["node"], r["status"]
    raise Refused(f"CT {vmid} gëtt et net méi")


def snapshots_db():
    return pw.jload("snapshots.json", [])


def run_lxc(item, dry):
    vmid = int(item["target"].split(":")[1])
    node, status = locate_ct(vmid)
    if status != "running":
        raise Refused(f"CT {vmid} leeft net")
    addr = nodes()[node]
    w = Where(addr, vmid)
    if item.get("action") == "reboot":
        res = {"num": item["num"], "name": item["name"], "mode": "lxc", "node": node}
        if dry or not still_pending(w, item):
            return dict(res, result="dry-run" if dry else "done", why="Neistart net méi néideg")
        before = baseline(w)
        pw.step("Neistart")
        out = pw.ssh(addr, f"pct reboot {vmid} --timeout 120 2>&1; echo RC=$?", 300)
        if "RC=0" not in out:
            return dict(res, result="broken", why="pct reboot: " + out.strip()[-200:])
        pw.step("Gesondheets-Check")
        probs = settle(w, before, 300)
        return dict(res, result="broken" if probs else "done", why="; ".join(probs) or "nei gestart, Servicer ok")
    inst = simulate(w, "lxc")
    res = {"num": item["num"], "name": item["name"], "mode": "lxc", "node": node, "packages": len(inst)}
    if dry:
        res["result"] = "dry-run"
        return res
    import backup as bk
    pw.step("Backup")
    prefix, _ = bk.backup({"id": item["target"], "kind": "lxc", "host": node, "name": item["name"], "vmid": vmid})
    res["backup"] = prefix
    snap = "pw" + dt.datetime.now().strftime("%Y%m%d%H%M")
    out = pw.ssh(addr, f"pct snapshot {vmid} {snap} --description 'patchwarden before update' 2>&1; echo RC=$?", 600)
    if "RC=0" not in out:
        raise RuntimeError("Snapshot: " + out.strip()[-200:])
    db = snapshots_db()
    db.append({"vmid": vmid, "snap": snap, "at": pw.now()})
    pw.jsave("snapshots.json", db)
    res["snapshot"] = snap
    before = baseline(w)
    try:
        pw.step("Update")
        apt_upgrade(w, "lxc")
        pw.step("Gesondheets-Check")
        probs = settle(w, before)
    except Exception as e:
        probs = [str(e)[:300]]
    if not probs:
        res.update(result="done", why=f"{len(inst)} Paketer, Servicer ok")
        return res
    res["error"] = "; ".join(probs)
    pw.step("Zréckrollen")
    out = pw.ssh(addr, f"pct rollback {vmid} {snap} --start 1 2>&1; echo RC=$?", 900)
    if "RC=0" not in out:
        res.update(result="broken", why="Rollback: " + out.strip()[-200:])
        return res
    time.sleep(20)
    probs2 = settle(w, before)
    res.update(result="rolledback" if not probs2 else "broken", why="; ".join(probs2) or "Snapshot zréck, leeft")
    return res


def cleanup_snapshots(days):
    db, keep, removed = snapshots_db(), [], 0
    cutoff = (dt.datetime.now() - dt.timedelta(days=days)).isoformat()
    for s in db:
        if s["at"] >= cutoff:
            keep.append(s)
            continue
        try:
            node, _ = locate_ct(s["vmid"])
            pw.ssh(nodes()[node], f"pct delsnapshot {s['vmid']} {s['snap']} 2>&1", 600)
            removed += 1
        except Refused:
            pass  # CT gone: forget the entry
        except Exception as e:
            pw.log("snapshot cleanup", s, e)
            keep.append(s)
    pw.jsave("snapshots.json", keep)
    return removed


# ---------------------------------------------------------------- VPS

def run_vps(item, dry):
    h = next((x for x in _c().get("ssh_hosts", []) if f"{x['kind']}:{x['name']}" == item["target"]), None)
    if not h:
        raise Refused("onbekannte VPS")
    user = h.get("user", "root")
    w = Where(h["addr"], user=user)
    if item.get("action") == "reboot":
        res = {"num": item["num"], "name": item["name"], "mode": "vps"}
        if dry or not still_pending(w, item):
            return dict(res, result="dry-run" if dry else "done", why="Neistart net méi néideg")
        before = baseline(w)
        pw.step("Neistart")
        reboot(h["addr"], user)
        if not wait_ssh(h["addr"], before["boot"], 900, user):
            return dict(res, result="broken", why="no dem Neistart net erëm do (15 Min.)", error="kee SSH")
        pw.step("Gesondheets-Check")
        probs = settle(w, before, 300)
        return dict(res, result="broken" if probs else "done", error="; ".join(probs) or None,
                    why="nei gestart" + (", Servicer ok" if not probs else ""))
    inst = simulate(w, "vps")
    res = {"num": item["num"], "name": item["name"], "mode": "vps", "packages": len(inst)}
    if dry:
        res["result"] = "dry-run"
        return res
    import backup as bk
    pw.step("Backup")
    prefix, _ = bk.backup({"id": item["target"], "kind": "vps", "host": h["name"], "name": h["name"]})
    res["backup"] = prefix
    before = baseline(w)
    try:
        pw.step("Update")
        apt_upgrade(w, "vps")
        need = "yes" in w.run("[ -f /var/run/reboot-required ] && echo yes || true", 30)
        if need and item.get("stage") == "install":
            res["restart_pending"] = True
            need = False
        if need:
            pw.step("Neistart")
            reboot(h["addr"], user)
            if not wait_ssh(h["addr"], before["boot"], 900, user):
                res.update(result="broken", why="no dem Neistart net erëm do (15 Min.)", error="kee SSH")
                return res
            res["rebooted"] = True
        pw.step("Gesondheets-Check")
        probs = settle(w, before, 300 if need else 180)
    except Exception as e:
        probs = [str(e)[:300]]
    if not probs:
        res.update(result="done", why=f"{len(inst)} Paketer" + (", nei gestart" if res.get("rebooted") else "")
                   + ", Servicer ok" + (", Neistart ausstoend" if res.get("restart_pending") else ""))
    else:
        res.update(result="broken", error="; ".join(probs), why=f"Backup: {prefix}")
    return res


# ---------------------------------------------------------------- PVE node

def cluster_state(addr):
    st = json.loads(pw.ssh(addr, "pvesh get /cluster/status --output-format json", 60, check=True))
    ha = json.loads(pw.ssh(addr, "pvesh get /cluster/ha/status/manager_status --output-format json", 60, check=True))
    return st, ha


def cluster_ok(addr, allow_maint=None):
    """None = healthy, else the reason."""
    st, ha = cluster_state(addr)
    cl = next((x for x in st if x["type"] == "cluster"), {})
    if not cl.get("quorate"):
        return "Cluster ouni Quorum"
    off = [x["name"] for x in st if x["type"] == "node" and not x.get("online")]
    if off:
        return "Node offline: " + ", ".join(off)
    ms = ha.get("manager_status", {})
    maint = [n for n, s in (ms.get("node_status") or {}).items() if s == "maintenance" and n != allow_maint]
    if maint:
        return "Node am Maintenance: " + ", ".join(maint)
    bad = [sid for sid, s in (ms.get("service_status") or {}).items() if s.get("state") in ("error", "fence", "recovery")]
    if bad:
        return "HA-Servicer am Feeler: " + ", ".join(bad[:6])
    return None


def ha_services(addr):
    ms = cluster_state(addr)[1].get("manager_status", {})
    return ms.get("service_status") or {}


def ha_quiet(addr):
    """Cluster healthy and no HA service on the move: twice in a row, a move back starts with a delay."""
    for n in (1, 2):
        if cluster_ok(addr) or any(v.get("state") not in ("started", "stopped") for v in ha_services(addr).values()):
            return False
        if n == 1:
            time.sleep(20)
    return True


def kernel_pending(addr):
    """True when a newer PVE kernel than the running one is installed."""
    out = pw.ssh(addr, "uname -r; ls /boot/vmlinuz-*-pve 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1", 30)
    lines = out.split()
    return len(lines) == 2 and lines[0] != lines[1], lines


def wait_until(fn, timeout, step=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = fn()
        if r is True:
            return True
        time.sleep(step)
    return False


def units_ok(addr):
    out = pw.ssh(addr, "systemctl is-active " + " ".join(PVE_UNITS) + " 2>/dev/null; true", 30)
    states = out.split()
    return len(states) == len(PVE_UNITS) and all(s == "active" for s in states)


def pinned_services(addr, node):
    """Started HA services on `node` that a strict node-affinity rule allows on no other node: maintenance never
    moves them, so they have to be stopped for a reboot."""
    rules = json.loads(pw.ssh(addr, "pvesh get /cluster/ha/rules --output-format json", 60, check=True))
    only = set()
    for r in rules:
        if r.get("type") != "node-affinity" or not r.get("strict") or r.get("disable"):
            continue
        if {n.split(":")[0].strip() for n in r.get("nodes", "").split(",")} == {node}:
            only |= {x.strip() for x in r.get("resources", "").split(",")}
    return sorted(sid for sid, v in ha_services(addr).items()
                  if sid in only and v.get("node") == node and v.get("state") == "started")


def ha_state(addr, sid, state, timeout=600):
    pw.ssh(addr, f"ha-manager set {shlex.quote(sid)} --state {state}", 60, check=True)
    if not wait_until(lambda: (ha_services(addr).get(sid) or {}).get("state") == state, timeout, 5):
        raise RuntimeError(f"{sid}: HA-Status net „{state}“")


def pause_units(conf, paused):
    """Stop the configured units (failover watchdogs) on every node where they are active; each stop is recorded in
    `paused` right away, so that a failure half way can be undone. An unreachable node is an error: its watchdog
    could promote a standby while the primary is stopped."""
    for unit in conf.get("pause_units", []):
        u = shlex.quote(unit)
        for name, a in nodes().items():
            if pw.ssh(a, f"systemctl is-active {u}; true", 30, check=True).strip() != "active":
                continue
            paused.append((name, unit))
            pw.ssh(a, f"systemctl stop {u}", 60, check=True)


def start_pinned(addr, pins, paused):
    """Start the pinned services again; the paused units only once every health URL answers. Both lists shrink as
    things come back, so they always name what is still stopped."""
    cfg = _c()["pve"].get("pinned") or {}
    sids = list(pins)
    for sid in sids:
        ha_state(addr, sid, "started")
        pins.remove(sid)
    for sid in sids:
        url = cfg[sid].get("health")
        if url and not wait_until(lambda: "ok" in pw.ssh(
                addr, f"curl -sf --max-time 10 {shlex.quote(url)} >/dev/null && echo ok || echo no", 30).split(), 600):
            raise RuntimeError(f"{sid}: net gesond no 10 Min.")
    while paused:
        name, unit = paused[0]
        pw.ssh(nodes()[name], f"systemctl start {shlex.quote(unit)}", 60, check=True)
        paused.pop(0)


def left_stopped(pins, paused):
    """What a person has to start again after a failure."""
    return "".join([f"; gestoppt: {', '.join(pins)}" if pins else "",
                    f"; pauséiert: {', '.join(f'{u} ({n})' for n, u in paused)}" if paused else ""])


def pve_restart(addr, node, other, pins, res, before):
    """HA maintenance on, every service off the node, reboot, back, maintenance off, pinned services started.
    Returns res when it ended badly (result set), None when the node is back and every HA service runs."""
    res["ha_moved"] = [sid for sid, s in ha_services(other).items() if s.get("node") == node and sid not in pins]
    res["ha_stopped"] = list(pins)
    paused, maint, rebooting = [], False, False
    try:
        if pins:
            pw.step("Gebonne Servicer stoppen")
            for sid in pins:
                pause_units(_c()["pve"]["pinned"][sid], paused)
            for sid in pins:
                ha_state(other, sid, "stopped")
        pw.step("Servicer op aner Node réckelen")
        maint = True
        pw.ssh(other, f"ha-manager crm-command node-maintenance enable {node}", 60, check=True)
        if not wait_until(lambda: not [s for s, v in ha_services(other).items()
                                       if v.get("node") == node and v.get("state") != "stopped"] or None, 1800):
            raise RuntimeError("HA-Servicer verloossen den Node net (30 Min.)")
        pw.step("Neistart")
        rebooting = True
        reboot(addr)
        if not wait_ssh(addr, before["boot"], 1200):
            res.update(result="broken", error="kee SSH",
                       why="Node no dem Neistart net erëm do – bleift am Maintenance" + left_stopped(pins, paused))
            return res
        if not wait_until(lambda: (units_ok(addr) and cluster_ok(other, allow_maint=node) is None) or None, 900):
            res.update(result="broken", error=cluster_ok(other, allow_maint=node) or "PVE-Servicer",
                       why="Node erëm do, mee Cluster/PVE-Servicer net ok – bleift am Maintenance"
                           + left_stopped(pins, paused))
            return res
    except Exception as e:
        res.update(result="broken", error=str(e)[:300])
        if rebooting:
            res["why"] = ("Node bleift am Maintenance, Servicer sinn op aneren Noden" + left_stopped(pins, paused))
            return res
        # not rebooted: the node still works, so put everything back
        try:
            if maint:
                pw.ssh(other, f"ha-manager crm-command node-maintenance disable {node}", 60, check=True)
            start_pinned(other, pins, paused)
            res["why"] = "keen Neistart, alles zréckgesat"
        except Exception as e2:
            pw.log("pve undo", node, e2)
            res["why"] = "keen Neistart, Zrécksetzen gescheitert" + left_stopped(pins, paused)
        return res
    try:
        pw.ssh(other, f"ha-manager crm-command node-maintenance disable {node}", 60, check=True)
        if pins or paused:
            pw.step("Gebonne Servicer starten")
            start_pinned(other, pins, paused)
    except Exception as e:
        res.update(result="broken", error=str(e)[:300],
                   why="Node nei gestart, mee gebonne Servicer net ok" + left_stopped(pins, paused))
        return res
    if not wait_until(lambda: all(v.get("state") == "started" for v in ha_services(other).values()
                                  if v.get("state") != "stopped") or None, 1200):
        res.update(result="broken", why="Maintenance aus, mee net all HA-Servicer erëm gestart",
                   error=", ".join(s for s, v in ha_services(other).items() if v.get("state") != "started")[:200])
        return res
    return None


def run_pve(item, dry, night_rec):
    node = item["target"].split(":", 1)[1]
    earlier = [r for r in night_rec.get("results", []) if r.get("mode") == "pve-node" and r.get("result") != "dry-run"]
    if earlier and night_rec.get("origin") != "web":
        raise Refused("nëmmen ee PVE-Node pro Nuecht – déi nächst Nuecht")
    if any(r.get("result") != "done" for r in earlier):
        raise Refused("de PVE-Node virdrun huet net geklappt – als éischt deen nokucken")
    addr = nodes()[node]
    other = peer(exclude=node)
    if earlier:   # started by a person: one after the other, the next one only when the services have settled again
        pw.step("Waarden, bis de Cluster roueg ass")
        if not wait_until(lambda: ha_quiet(other) or None, 900):
            raise Refused("HA-Servicer sinn nach um Réckelen – méi spéit nach eng Kéier")
    why = cluster_ok(other)
    if why:
        raise Refused("Cluster net gesond: " + why)
    pins = pinned_services(other, node)
    unknown = [p for p in pins if p not in (_c()["pve"].get("pinned") or {})]
    if unknown:
        # stopping one can trigger a failover elsewhere, so every pinned service needs a decision in the config
        raise Refused("HA-Servicer däerf op keen anere Node, pve.pinned feelt: " + ", ".join(unknown))
    w = Where(addr)
    if item.get("action") == "reboot":
        res = {"num": item["num"], "name": item["name"], "mode": "pve-node"}
        pending, kern = kernel_pending(addr)
        if dry or not (pending or still_pending(w, item)):   # mode "none": no restart, so no node used up
            return dict(res, mode="none" if not dry else "pve-node", result="dry-run" if dry else "done",
                        why="Neistart net méi néideg")
        if pending:
            res["kernel"] = f"{kern[0]} → {kern[1]}"
        before = baseline(w)
        bad = pve_restart(addr, node, other, pins, res, before)
        if bad:
            return bad
        pw.step("Gesondheets-Check")
        probs = settle(w, before, 300)
        if not units_ok(addr):
            probs.append("PVE-Servicer net all aktiv")
        why2 = cluster_ok(other)
        if why2:
            probs.append(why2)
        if probs:
            return dict(res, result="broken", error="; ".join(probs), why="nom Neistart")
        return dict(res, result="done", why="nei gestart" + (f", Kernel {res['kernel']}" if pending else "") + ", Cluster ok")
    inst = simulate(w, "pve-node")
    res = {"num": item["num"], "name": item["name"], "mode": "pve-node", "packages": len(inst)}
    if dry:
        res["result"] = "dry-run"
        return res
    import backup as bk
    pw.step("Backup")
    prefix, _ = bk.backup({"id": item["target"], "kind": "pve-node", "host": node, "name": node})
    res["backup"] = prefix
    before = baseline(w)
    try:
        pw.step("Update")
        apt_upgrade(w, "pve-node")
    except Exception as e:
        res.update(result="broken", error=str(e)[:300], why=f"apt gescheitert, Backup {prefix}")
        return res
    pending, kern = kernel_pending(addr)
    if pending and item.get("stage") == "install":
        res["kernel"] = f"{kern[0]} → {kern[1]}"
        res["restart_pending"] = True
    elif pending:
        res["kernel"] = f"{kern[0]} → {kern[1]}"
        bad = pve_restart(addr, node, other, pins, res, before)
        if bad:
            return bad
    pw.step("Gesondheets-Check")
    probs = settle(w, before, 300)
    if not units_ok(addr):
        probs.append("PVE-Servicer net all aktiv")
    why2 = cluster_ok(other)
    if why2:
        probs.append(why2)
    if probs:
        res.update(result="broken", error="; ".join(probs), why=f"Backup {prefix}")
    else:
        res.update(result="done", why=f"{len(inst)} Paketer" + (
            f", Kernel {res['kernel']} installéiert, Neistart ausstoend" if res.get("restart_pending") else
            f", Kernel {res['kernel']}, nei gestart" if pending else "") + ", Cluster ok")
    return res


def run(item, dry, night_rec):
    kind = item["kind"]
    if kind == "lxc":
        return run_lxc(item, dry)
    if kind == "vps":
        return run_vps(item, dry)
    if kind == "pve-node":
        return run_pve(item, dry, night_rec)
    if kind == "vm":
        raise Refused("VMs: nach net automatesch")
    raise Refused("nach net automatesch (Etapp 5)")
