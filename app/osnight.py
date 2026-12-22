"""Patchwarden stage 5: Unraid OS updates (other Unraid hosts, and the scan host that patchwarden itself runs on). Only
approved items. Unraid keeps the old version in /boot/previous (manual downgrade possible from the web UI).

  checks     array started, no parity check / rebuild running, flash backup to RustFS (backup.py "unraid")
  update     `plugin update unRAIDServer.plg` ("Update successful"), then wait for plugin_update_helper
             (it fetches the matching Nvidia driver for the new kernel before the reboot)
  other host reboot, wait for a new boot id, array started, the containers and VMs that ran before run again,
             version = the offered one
  scan host  it reboots patchwarden too. The night finishes and saves everything first, then the host reboots
             (night.night calls reboot_self). After the restart `serve` calls verify_pending(), which does the same
             checks and writes the result into the next chat report.
The scan host is refused in a night where a PVE node was patched (a node may run as a VM on it) and after
`night_unraid_last_start` (03:30). No automatic downgrade: a failure is 🆘 for the admin.
"""
import datetime as dt
import json
import os
import re
import time

import patchwarden as pw

PENDING = "pending_reboot.json"
STATE_CMD = (r"cat /etc/unraid-version; echo @@VAR; grep -E '^(mdState|mdResync|fsState)=' /var/local/emhttp/var.ini; "
             # only what comes back by itself: Unraid autostart or a restart policy / VMs with libvirt autostart
             r"echo @@DOCKER; AS=$(cut -d' ' -f1 /var/lib/docker/unraid-autostart 2>/dev/null); "
             r"for id in $(docker ps -q 2>/dev/null); do docker inspect -f '{{.Name}} {{.HostConfig.RestartPolicy.Name}}' $id; done "
             r"| sed 's#^/##' | while read n p; do case $p in always|unless-stopped|on-failure) echo $n;; *) "
             r"echo \"$AS\" | grep -qx \"$n\" && echo $n;; esac; done; "
             r"echo @@VMS; comm -12 <(virsh list --name 2>/dev/null | sed '/^$/d' | sort) "
             r"<(virsh list --autostart --name 2>/dev/null | sed '/^$/d' | sort); "
             r"echo @@BOOT; cat /proc/sys/kernel/random/boot_id; echo @@END")


class Refused(Exception):
    pass


def _c():
    return pw.conf()


def addr_of(host):
    for u in _c().get("unraid", []):
        if u["name"] == host:
            return u["addr"]
    raise Refused(f"onbekannten Unraid {host}")


def state(addr):
    s = pw.split_sections(pw.ssh(addr, STATE_CMD, 60, check=True))
    if "END" not in s:
        raise RuntimeError("Zoustand net liesbar")
    var = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', s.get("VAR", ""), re.M))
    ver = re.search(r'version="([^"]+)"', s["OS"])
    return {"version": ver.group(1) if ver else "?", "md": var.get("mdState"), "resync": var.get("mdResync", "0"),
            "docker": set(s.get("DOCKER", "").split()), "vms": {v for v in s.get("VMS", "").splitlines() if v.strip()},
            "boot": s.get("BOOT", "").strip()}


def problems(before, after, want_version):
    p = []
    if after["md"] != "STARTED":
        p.append(f"Array net gestart ({after['md']})")
    if want_version and after["version"] != want_version:
        p.append(f"Versioun {after['version']} amplaz {want_version}")
    lost = sorted(before["docker"] - after["docker"])
    if lost:
        p.append("Container net erëm do: " + ", ".join(lost[:8]) + (" …" if len(lost) > 8 else ""))
    vms = sorted(before["vms"] - after["vms"])
    if vms:
        p.append("VMs net erëm do: " + ", ".join(vms))
    return p


def settle(addr, before, want, timeout):
    """After the reboot: wait until nothing is missing any more, or timeout. Returns (problems, state)."""
    deadline = time.time() + timeout
    probs, st = ["?"], None
    while time.time() < deadline:
        try:
            st = state(addr)
            probs = problems(before, st, want)
        except Exception as e:
            probs = [str(e)[:200]]
        if not probs:
            return [], st
        time.sleep(30)
    return probs, st


def staged_version(addr):
    """The version on the flash drive, that runs after the next restart."""
    m = re.match(r"#\s*Version\s+(\S+)", pw.ssh(addr, "head -1 /boot/changes.txt 2>/dev/null || true", 30).strip())
    return m.group(1) if m else None


def update_os(addr):
    out = pw.ssh(addr, "plugin update unRAIDServer.plg 2>&1; echo RC=$?", 2400)
    if "Update successful" not in out:
        raise RuntimeError("Unraid-Update: " + out.strip()[-400:])
    deadline = time.time() + 900  # nvidia driver download for the new kernel
    while time.time() < deadline:
        if not pw.ssh(addr, "pgrep -f plugin_update_helper || true", 30).strip():
            break
        time.sleep(15)
    else:
        raise RuntimeError("plugin_update_helper (Nvidia-Driver) ass no 15 Min. nach net fäerdeg – keen Neistart")


def run(item, dry, night_rec):
    import agents
    import pkgnight
    if agents.is_agent(item["host"]):
        return agents.update(item, dry)
    c = _c()
    host = item["host"]
    addr = addr_of(host)
    self_host = host == pw.scan_host()
    if self_host and (c.get("pve") or {}).get("nodes"):
        # a PVE node may run as a VM on this box: never reboot it in the same night as a node update
        if any(r.get("mode") == "pve-node" and r.get("result") != "dry-run" for r in night_rec.get("results", [])):
            raise Refused("dës Nuecht gouf schonn e PVE-Node gemaach – déi nächst Nuecht")
        why = pkgnight.cluster_ok(pkgnight.peer())
        if why:
            raise Refused("PVE-Cluster net gesond: " + why)
    before = state(addr)
    if before["md"] != "STARTED":
        raise Refused(f"Array net gestart ({before['md']})")
    if before["resync"] not in ("", "0"):
        raise Refused("Parity-Check / Rebuild leeft")
    restart = item.get("action") == "reboot"
    want = str(item.get("offer") or "").rsplit(":", 1)[-1] if restart else item.get("offer")
    if restart and want == "required":
        want = None
    res = {"num": item["num"], "name": item["name"], "mode": "unraid", "from": before["version"], "to": want,
           "containers": len(before["docker"]), "vms": len(before["vms"])}
    if dry:
        res["result"] = "dry-run"
        return res
    if restart:
        staged = staged_version(addr)
        if not staged or staged == before["version"]:
            return dict(res, mode="none", result="done", why="Neistart net méi néideg")
        want = res["to"] = staged
        prefix = "–"
    else:
        import backup as bk
        pw.step("Backup")
        prefix, _ = bk.backup({"id": item["target"], "kind": "unraid", "host": host, "name": item["name"]})
        res["backup"] = prefix
        pw.step("Update")
        update_os(addr)
        if item.get("stage") == "install":
            return dict(res, result="done", why=f"{before['version']} → {want} um Stick, Neistart ausstoend")
    if self_host:
        res.update(result="rebooting", why="Neistart um Enn vun der Nuecht")
        night_rec["reboot_self"] = {"item": item["id"], "num": item["num"], "name": item["name"], "host": host,
                                    "want": want, "backup": prefix, "before": {**before, "docker": sorted(before["docker"]),
                                                                              "vms": sorted(before["vms"])}}
        return res
    pw.step("Neistart")
    pkgnight.reboot(addr)
    if not pkgnight.wait_ssh(addr, before["boot"], 1800):
        res.update(result="broken", error="no 30 Min. nach net erëm do", why=f"Flash-Backup {prefix}")
        return res
    pw.step("Gesondheets-Check")
    probs, _ = settle(addr, before, want, 1200)
    if probs:
        res.update(result="broken", error="; ".join(probs), why=f"al Versioun läit op /boot/previous, Backup {prefix}")
    else:
        res.update(result="done", why=f"{before['version']} → {want}, {len(before['docker'])} Container + "
                                      f"{len(before['vms'])} VMs erëm do")
    return res


def reboot_self(rec):
    """Called by night() after everything is saved. Writes the pending check, then reboots the scan host."""
    info = rec.get("reboot_self")
    if not info:
        return
    info["at"] = pw.now()
    info["night_file"] = rec.get("file")
    pw.jsave(PENDING, info)
    pw.log("night: rebooting", info["host"])
    import pkgnight
    pkgnight.reboot(addr_of(info["host"]))


def after_reboot(info, myself):
    """Result of a reboot that this process ordered before it went down with the host (info = night_rec["reboot_self"]).
    myself = the container that asks: it need not be listed as back."""
    before = {**info["before"], "docker": set(info["before"]["docker"]) - {myself}, "vms": set(info["before"]["vms"])}
    addr = addr_of(info["host"])
    base = {"num": info["num"], "name": info["name"], "mode": "unraid"}
    try:
        rebooted = state(addr)["boot"] != before["boot"]
    except Exception:
        rebooted = False
    if not rebooted:   # container restart without a reboot (e.g. a redeploy)
        return {**base, "result": "broken", "error": "Neistart ass net geschitt", "why": "Update ass um Stick, Neistart mat der Hand"}
    probs, _ = settle(addr, before, info.get("want"), 1800)
    if probs:
        return {**base, "result": "broken", "error": "; ".join(probs),
                "why": f"al Versioun läit op /boot/previous, Backup {info.get('backup')}"}
    return {**base, "result": "done", "why": f"{before['version']} → {info.get('want')}, {len(before['docker'])} Container + "
                                             f"{len(before['vms'])} VMs erëm do"}


def verify_pending():
    """Run once when the container starts. Checks a scan host reboot that patchwarden started itself."""
    info = pw.jload(PENDING, None)
    if not info:
        return
    pw.log("verify after reboot", info["name"])
    res = after_reboot(info, "patchwarden")
    with pw.DB:
        db = pw.jload("items.json", {"items": {}})
        it = db["items"].get(info["item"])
        if it:
            it["status"] = "done" if res["result"] == "done" else "failed"
            it["night"] = {k: res.get(k) for k in ("result", "why", "error")}
            pw.jsave("items.json", db)
        st_ = pw.jload("state.json", {})
        ln = st_.get("last_night") or {"results": []}
        ln["results"] = [r for r in ln.get("results", []) if r.get("num") != info["num"]] + [res]
        ln["reported"] = False
        st_["last_night"] = ln
        pw.jsave("state.json", st_)
    if info.get("night_file"):  # the history on the web page
        nf = pw.jload(info["night_file"], None)
        if nf:
            nf["results"] = [r for r in nf["results"] if r.get("num") != info["num"]] + [res]
            pw.jsave(info["night_file"], nf)
    os.remove(os.path.join(pw.DATA, PENDING))
    pw.log("verify after reboot", res)
