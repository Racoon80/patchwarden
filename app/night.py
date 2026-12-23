"""Patchwarden stage 3: the night run (Docker on the scan host first). Only approved items ("queued") are touched.

Per item, one after the other, inside the night window (default 02:30, no new item after 04:30):
  1. backup to RustFS (backup.py). No backup -> no update.
  2. keep the running image: tag it pw-rollback/<name>:<date> (old images are otherwise deleted or pruned)
  3. update:
       compose container  -> docker compose pull <service> ; up -d --no-deps <service>
       Unraid template    -> docker pull <repo> ; recreate from the template (rebuild_container minus its
                             "remove old image" step, which deletes with force=1 and would kill the rollback)
  4. health check: running, not restarting, healthy if it has a healthcheck, still up after `stable_seconds`
  5. failure -> rollback: tag the kept image back to the repo, recreate the same way, check again
Results go to /data/nights/<date>.json and into the next chat report.

Refused on purpose (the item stays "queued" with a note, to be done by hand):
  - containers patchwarden needs itself or that have their own procedure (night_exclude in targets.json)
  - database images on a moving tag (latest / major-only absent), e.g. postgres:latest: a pull can be a major
    version that refuses the old data
  - Docker on other Unraid hosts than the scan host; non-Docker items go to pkgnight/osnight
"""
import datetime as dt
import json
import os
import re
import shlex
import time

import patchwarden as pw

DEFAULT_EXCLUDE = ["patchwarden"]  # more via `night_exclude` in the config (e.g. the backup store's own containers)
DB_IMAGE = re.compile(r"(^|/)(postgres|postgis|mariadb|mysql|mongo|timescaledb|pgvector|redis-stack)(:|$)", re.I)
# a tag that pins at least a major version: 16, 16.4, 11.4-noble, v2, 8.0-debian ... (latest/alpine/stable do not)
PINNED_TAG = re.compile(r"^(v|pg)?\d+")
PHP_RECREATE = r"""<?php
$docroot = '/usr/local/emhttp';
require_once "$docroot/plugins/dynamix.docker.manager/include/DockerClient.php";
$DockerClient = new DockerClient(); $DockerTemplates = new DockerTemplates();
$var = (array)@parse_ini_file('/var/local/emhttp/var.ini');  // xmlToCommand takes TZ and HOST_HOSTNAME from it
$start  = array_map(function($r){return strtok($r,' ');}, @file('/var/lib/docker/unraid-autostart', FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES) ?: []);
$custom = DockerUtil::custom(); $subnet = DockerUtil::network($custom); $cpus = DockerUtil::cpus();
$tmpl = $DockerTemplates->getUserTemplate($argv[1]);
if (!$tmpl) { fwrite(STDERR, "no template for {$argv[1]}\n"); exit(3); }
[$cmd, $name, $repository] = xmlToCommand($tmpl);
removeContainer($name, false, false);
execCommand(str_replace('/docker create ', '/docker run -d ', $cmd), false);
if ($argv[2] === 'stopped') stopContainer($name, false, false);
$DockerClient->flushCaches();
echo "RECREATED $name\n";
"""


class Refused(Exception):
    """Not an error: this item is not for the robot. It stays queued with a note."""


def _c():
    return pw.conf()


def host_addr(name):
    for u in _c().get("unraid", []):
        if u["name"] == name:
            return u["addr"]
    raise KeyError(name)


def sh(addr, cmd, timeout=900, check=True):
    return pw.ssh(addr, cmd, timeout, check=check)


def inspect(addr, name):
    out = sh(addr, f"docker inspect {shlex.quote(name)} 2>/dev/null || true", 60, check=False)
    try:
        return json.loads(out)[0]
    except (ValueError, IndexError):
        return None


AIO_MASTER = "nextcloud-aio-mastercontainer"


def mode_of(info):
    lab = info["Config"].get("Labels") or {}
    name = info.get("Name", "").lstrip("/")
    if lab.get("com.docker.compose.project"):
        return "compose", lab
    if name.startswith("nextcloud-aio-") and name != AIO_MASTER:
        return "aio", lab  # created and updated by the Nextcloud AIO mastercontainer
    return "template", lab


def labels_from_image(addr, info):
    """An image can bring compose labels of its own and so name a compose file of its choice on this host."""
    out = sh(addr, f"docker image inspect --format '{{{{json .Config.Labels}}}}' {shlex.quote(info['Image'])} 2>/dev/null || true",
             60, check=False)
    try:
        lab = json.loads(out) or {}
    except ValueError:
        return True   # cannot tell: a person decides
    return any(k in lab for k in ("com.docker.compose.project.config_files", "com.docker.compose.project.working_dir"))


def check_host(item):
    c = _c()
    if item["kind"] != "docker":
        raise Refused("nach net automatesch (Etapp 4)")
    if item["host"] not in {u["name"] for u in c.get("unraid", [])}:
        raise Refused(f"Docker op {item['host']} net automatesch")


def check_allowed(item, info):
    c = _c()
    check_host(item)
    name = item["name"]
    if name in c.get("night_exclude", DEFAULT_EXCLUDE):
        raise Refused("gëtt net automatesch gemaach (eegen Prozedur / Patchwarden hänkt drun)")
    ref = info["Config"]["Image"]
    tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else "latest"
    if DB_IMAGE.search(ref.split("@")[0]) and not PINNED_TAG.match(tag):
        raise Refused(f"Datebank op engem bewegleche Tag ({ref}) – kéint eng nei Haaptversioun sinn, mat der Hand")
    if "@sha256:" in ref:
        raise Refused("Image op en Digest fixéiert")
    return ref


# Unraid's compose.manager plugin used to keep its projects on the flash drive; newer setups keep them under
# appdata/COMPOSE. Containers keep the old path in their labels until they are recreated, so look in the new place
# when the old one is gone.
MOVED_COMPOSE = ("/boot/config/plugins/compose.manager/projects/", "/mnt/user/appdata/COMPOSE/")


def compose_base(lab, addr=None):
    files = [f for f in lab.get("com.docker.compose.project.config_files", "").split(",") if f]
    wd = lab.get("com.docker.compose.project.working_dir")
    if addr:
        old, new = MOVED_COMPOSE
        moved = lambda p: new + p[len(old):] if p.startswith(old) else p
        cand = [(f, moved(f)) for f in files]
        script = " ".join(f"{{ [ -f {shlex.quote(a)} ] && echo {shlex.quote(a)} || {{ [ -f {shlex.quote(b)} ] && echo {shlex.quote(b)}; }}; }};"
                          for a, b in cand)
        if wd and wd.startswith(old):
            script += f" [ -d {shlex.quote(wd)} ] || echo WD-MOVED;"
        out = sh(addr, script or "true", 30, check=False)
        found = [l for l in out.splitlines() if l and l != "WD-MOVED"]
        if "WD-MOVED" in out:
            wd = moved(wd)
        # plugin-generated helper files (e.g. /var/tmp/compose-icon-normalize/*.yaml) vanish on reboot: skip missing ones
        if found:
            files = found
    parts = ["docker", "compose", "-p", lab["com.docker.compose.project"]]
    if wd:
        parts += ["--project-directory", wd]
    for f in files:
        parts += ["-f", f]
    return " ".join(shlex.quote(p) for p in parts)


def recreate(addr, info, pull):
    """Recreate the container from its definition. pull=True fetches the newest image of the same tag first."""
    name = info["Name"].lstrip("/")
    mode, lab = mode_of(info)
    was_running = info["State"]["Running"]
    if mode == "compose":
        base, svc = compose_base(lab, addr), shlex.quote(lab["com.docker.compose.service"])
        if pull:
            sh(addr, f"{base} pull --quiet {svc} 2>&1", 1800)
        out = sh(addr, f"{base} up -d --no-deps --pull never {svc} 2>&1; echo RC=$?", 900, check=False)
        if "RC=0" not in out:
            raise RuntimeError("compose up: " + out.strip()[-300:])
        if not was_running:
            sh(addr, f"docker stop -t 60 {shlex.quote(name)}", 180, check=False)
    else:
        if pull:
            out = sh(addr, f"docker pull -q {shlex.quote(info['Config']['Image'])} 2>&1; echo RC=$?", 1800, check=False)
            if "RC=0" not in out:
                raise RuntimeError("docker pull: " + out.strip()[-300:])
        tmp = f"/tmp/pw-recreate-{os.getpid()}.php"
        sh(addr, f"cat > {tmp} <<'PWPHP'\n{PHP_RECREATE}\nPWPHP", 30)
        out = sh(addr, f"php -q {tmp} {shlex.quote(name)} {'running' if was_running else 'stopped'} 2>&1; "
                       f"echo RC=$?; rm -f {tmp}", 900, check=False)
        if "RECREATED" not in out:
            raise RuntimeError("recreate: " + out.strip()[-300:])


def fix_dependents(addr, name, old_ids, since=None):
    """Containers that share the network namespace of `name` (network_mode service:/container:) lose it when the
    parent is stopped or replaced and keep pointing at the old id. Recreate them so they join the new namespace.
    Returns the names that were fixed."""
    cur = inspect(addr, name)
    ids = {i for i in old_ids if i} | ({cur["Id"]} if cur else set())
    out = sh(addr, "docker ps -aq | xargs -r docker inspect -f '{{.Id}} {{.Name}} {{.HostConfig.NetworkMode}}' 2>/dev/null",
             120, check=False)
    fixed = []
    for line in out.splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[2].startswith("container:"):
            continue
        target = parts[2].split(":", 1)[1]
        if not (target == name or any(i.startswith(target) for i in ids)):
            continue
        dname = parts[1].lstrip("/")
        dinfo = inspect(addr, dname)
        if not dinfo:
            continue
        pol = (dinfo["HostConfig"].get("RestartPolicy") or {}).get("Name", "")
        if not dinfo["State"]["Running"]:
            fin = _ts(dinfo["State"].get("FinishedAt"))
            if pol not in ("always", "unless-stopped") or (since and (fin is None or fin < since - 5)):
                continue  # it was off before we touched the parent
        dmode, dlab = mode_of(dinfo)
        if dmode == "compose" and labels_from_image(addr, dinfo):
            fixed.append(f"{dname} (Feeler)")
            continue
        pw.log("night: dependent", dname, "->", name)
        if dmode == "compose":
            base = compose_base(dlab, addr)
            svc = shlex.quote(dlab["com.docker.compose.service"])
            r = sh(addr, f"{base} up -d --no-deps --force-recreate {svc} 2>&1; echo RC=$?", 300, check=False)
            ok = "RC=0" in r
        else:
            tmp = f"/tmp/pw-recreate-{os.getpid()}.php"
            sh(addr, f"cat > {tmp} <<'PWPHP'\n{PHP_RECREATE}\nPWPHP", 30)
            r = sh(addr, f"php -q {tmp} {shlex.quote(dname)} running 2>&1; echo RC=$?; rm -f {tmp}", 300, check=False)
            ok = "RECREATED" in r
        fixed.append(dname if ok else f"{dname} (Feeler)")
    return fixed


def healthy(addr, name, was_running, stable):
    """(ok, why). A container that was stopped before only has to exist."""
    if not was_running:
        return (True, "war virdrun gestoppt") if inspect(addr, name) else (False, "Container feelt")
    deadline = time.time() + 300
    first_ok = None
    while time.time() < deadline:
        info = inspect(addr, name)
        if not info:
            return False, "Container feelt"
        st = info["State"]
        h = (st.get("Health") or {}).get("Status")
        if st.get("Restarting") or not st["Running"]:
            return False, f"leeft net (Exit {st.get('ExitCode')}, Restarts {info.get('RestartCount')})"
        good = st["Running"] and h in (None, "healthy")
        if h == "unhealthy":
            return False, "Healthcheck: unhealthy"
        if good:
            if first_ok is None:
                first_ok = (time.time(), info.get("RestartCount", 0), st.get("StartedAt"))
            elif time.time() - first_ok[0] >= stable:
                if info.get("RestartCount", 0) != first_ok[1] or st.get("StartedAt") != first_ok[2]:
                    return False, "huet sech nei gestart"
                return True, "leeft" + (", healthy" if h else "")
        else:
            first_ok = None
        time.sleep(5)
    return False, "net gesond bannent 5 Minutten"


def preflight(item):
    """Read-only checks before an item is touched. Raises Refused for items that are not for the robot."""
    import agents
    if agents.is_agent(item["host"]):
        return agents.preflight(item)
    addr = host_addr(item["host"])
    name = item["name"]
    info = inspect(addr, name)
    if not info:
        raise Refused("Container gëtt et net méi")
    mode, lab = mode_of(info)
    if mode == "aio":
        check_host(item)
        if not inspect(addr, AIO_MASTER):
            raise Refused("Nextcloud-AIO-Mastercontainer feelt – mat der Hand")
        return addr, name, info, info["Config"]["Image"], mode
    if lab.get("com.nextcloud.appapi") or name == "appapi-harp" or name.startswith("nc_app_"):
        raise Refused("gëtt vun der Nextcloud AppAPI verwalt – an Nextcloud ënner Apps aktualiséieren")
    ref = check_allowed(item, info)
    if mode == "compose" and labels_from_image(addr, info):
        raise Refused("Compose-Labele kommen aus dem Image selwer – mat der Hand")
    if mode == "template":
        tmpl = f"/boot/config/plugins/dockerMan/templates-user/my-{name}.xml"
        if "yes" not in sh(addr, f"[ -f {shlex.quote(tmpl)} ] && echo yes || true", 30, check=False):
            raise Refused("weder Unraid-Template nach Compose (mat der Hand gestart) – mat der Hand")
    elif not lab.get("com.docker.compose.service") or not lab.get("com.docker.compose.project.config_files"):
        raise Refused("Compose-Labelen onvollstänneg – mat der Hand")
    return addr, name, info, ref, mode


RESULTS = {"done", "rolledback", "broken", "failed", "unchanged", "rebooting", "dry-run"}
_AIO = {}  # the AIO update of this run: all AIO items are done by one call of the mastercontainer


def run_aio(addr, res):
    """Nextcloud AIO updates itself: its daily-backup script makes a borg backup, updates the mastercontainer and
    then pulls and recreates all AIO containers. Nextcloud is offline for a few minutes. No rollback of our own:
    the borg backup made right before is the way back (AIO interface -> restore)."""
    if _AIO.get("res"):  # reset at the start of every run (night())
        first = _AIO["res"]
        res.update(result=first["result"], why=f"mam AIO-Update ({first['why']})")
        return res
    before = {l.split()[0]: l.split()[1] for l in sh(addr, "docker ps --format '{{.Names}} {{.ID}}' | grep '^nextcloud-aio-'",
                                                       60, check=False).splitlines() if len(l.split()) == 2}
    cmd = (f"docker exec --env AUTOMATIC_UPDATES=1 --env DAILY_BACKUP=1 {AIO_MASTER} /daily-backup.sh 2>&1 | tail -20; "
           "echo RC=${PIPESTATUS[0]}")
    out = ""
    for attempt in (1, 2):
        pw.step("AIO: Backup an Update" + (" (2. Laf nom Mastercontainer-Update)" if attempt == 2 else ""))
        m_before = (inspect(addr, AIO_MASTER) or {}).get("Id")
        out = sh(addr, cmd, 5400, check=False)
        m_after = None
        for _ in range(60):  # a mastercontainer update ends the exec: wait until it runs again
            mi = inspect(addr, AIO_MASTER)
            if mi and mi["State"]["Running"]:
                m_after = mi["Id"]
                break
            time.sleep(10)
        if "RC=0" in out and m_after == m_before:
            break
        if m_after is None:
            break
    pw.step("Gesondheets-Check")
    want = [n for n in before if n not in ("nextcloud-aio-borgbackup", "nextcloud-aio-watchtower", AIO_MASTER)]
    deadline = time.time() + 900
    missing = want
    while time.time() < deadline:
        running = set(sh(addr, "docker ps --format '{{.Names}}' --filter status=running", 60, check=False).split())
        missing = [n for n in want if n not in running]
        nc = inspect(addr, "nextcloud-aio-nextcloud")
        nc_ok = nc and nc["State"]["Running"] and (nc["State"].get("Health") or {}).get("Status") in (None, "healthy")
        if not missing and nc_ok:
            break
        time.sleep(15)
    after = {l.split()[0]: l.split()[1] for l in sh(addr, "docker ps --format '{{.Names}} {{.ID}}' | grep '^nextcloud-aio-'",
                                                      60, check=False).splitlines() if len(l.split()) == 2}
    renewed = sum(1 for n in want if after.get(n) and after.get(n) != before.get(n))
    res["aio_log"] = out.strip()[-1500:]
    if missing:
        res.update(result="broken", why="AIO: leeft net: " + ", ".join(missing) + " – AIO-Interface kucken (Backup ass do)")
    elif "RC=0" not in out:
        res.update(result="failed", why="AIO-Skript mat Feeler, Container lafen: " + out.strip()[-200:])
    else:
        res.update(result="done", why=f"AIO: Backup gemaach, {renewed} Container nei")
    _AIO["res"] = dict(res)
    return res


def run_item(item, dry=False):
    """Returns a result dict. Raises Refused for items that are not for the robot."""
    import agents
    if agents.is_agent(item["host"]):
        return agents.update(item, dry)
    addr, name, info, ref, mode = preflight(item)
    res = {"num": item["num"], "name": name, "mode": mode, "image": ref, "old_image": info["Image"]}
    if mode == "aio":
        if dry:
            res["result"] = "dry-run"
            return res
        return run_aio(addr, res)
    orig_id = info["Id"]
    res["_t0"] = time.time()
    if dry:
        res.pop("_t0", None)
        res["result"] = "dry-run"
        return res
    import backup as bk
    pw.step("Backup")
    t = {"id": item["target"], "kind": "docker", "host": item["host"], "name": name}
    prefix, _ = bk.backup(t)
    res["backup"] = prefix
    keep = f"pw-rollback/{re.sub(r'[^a-z0-9_.-]', '_', name.lower())}:{dt.date.today():%Y%m%d}"
    sh(addr, f"docker tag {info['Image']} {shlex.quote(keep)}", 60)
    res["rollback_tag"] = keep
    info = inspect(addr, name) or info  # the backup restarted it: compare with this state
    was_running = info["State"]["Running"]
    stable = _c().get("stable_seconds", 60)
    try:
        pw.step("Update")
        recreate(addr, info, pull=True)
        pw.step("Gesondheets-Check")
        new = inspect(addr, name)
        res["new_image"] = new["Image"] if new else None
        ok, why = healthy(addr, name, was_running, stable)
        if os.environ.get("PW_FORCE_ROLLBACK") == name:  # manual test of the rollback path
            ok, why = False, "Test: Zréckrollen erzwongen"
    except Exception as e:
        ok, why = False, str(e)[:300]
    if ok:
        res.update(result="done", why=why)
        _dependents(addr, name, orig_id, res)
        return res
    res["error"] = why
    now_ = inspect(addr, name)
    if (now_ and now_["Image"] == info["Image"] and now_["Id"] == info["Id"]
            and now_["State"]["Running"] == was_running):
        # the container was never replaced (pull or recreate failed before): nothing to roll back
        res.update(result="unchanged", why="näischt geännert, al Versioun leeft weider")
        _dependents(addr, name, orig_id, res)  # the backup stopped it: sidecars lost the namespace anyway
        return res
    pw.log("night: rollback", name, why)
    pw.step("Zréckrollen")
    try:
        sh(addr, f"docker tag {shlex.quote(keep)} {shlex.quote(ref)}", 60)
        info2 = inspect(addr, name) or info
        # how it was made is decided by the container before the update: the new image may bring labels of its own
        info2["Config"]["Labels"] = info["Config"].get("Labels")
        info2["State"]["Running"] = was_running  # recreate in the state it had before the night
        recreate(addr, info2, pull=False)
        ok2, why2 = healthy(addr, name, was_running, stable)
    except Exception as e:
        ok2, why2 = False, str(e)[:300]
    res.update(result="rolledback" if ok2 else "broken", why=why2)
    _dependents(addr, name, orig_id, res)
    return res


def _ts(v):
    """Docker timestamp (RFC 3339 with nanoseconds) -> epoch seconds, None if unset."""
    if not v or v.startswith("0001-"):
        return None
    try:
        return dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _dependents(addr, name, orig_id, res):
    try:
        fixed = fix_dependents(addr, name, [orig_id], since=res.get("_t0"))
    except Exception as e:
        fixed = [f"Feeler: {str(e)[:120]}"]
    if fixed:
        res["dependents"] = fixed
        pw.step("Ofhängeg Container nei erstallt: " + ", ".join(fixed))
    res.pop("_t0", None)


def cleanup_rollback_tags(addr, days):
    """Drop pw-rollback tags older than `days` (untag only; an image still used by a container stays)."""
    out = sh(addr, "docker images --format '{{.Repository}}:{{.Tag}}' | grep '^pw-rollback/' || true", 60, check=False)
    cutoff = (dt.date.today() - dt.timedelta(days=days)).strftime("%Y%m%d")
    old = [r for r in out.split() if r.rsplit(":", 1)[-1] < cutoff]
    if old:
        sh(addr, "docker rmi " + " ".join(shlex.quote(r) for r in old) + " >/dev/null 2>&1 || true", 300, check=False)
    return len(old)


def window_open(c, started, last=None):
    last = last or c.get("night_last_start", "04:30")
    hh, mm = map(int, last.split(":"))
    limit = started.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if limit < started:  # started by hand after the window: allow one item only
        return False
    return dt.datetime.now() < limit


def night(dry=False, only=None, ids=None, origin="night"):
    """Run the queue. only = list of item numbers (manual test); ids = item IDs (web page, "now", no time window).
    Returns the night record."""
    c = _c()
    if not pw.LOCK.acquire(blocking=False):
        return {"error": "Scan oder Nuetslaf leeft schonn"}
    started = dt.datetime.now()
    _AIO.clear()
    rec = {"started": pw.now(), "dry": dry, "origin": origin, "results": [], "skipped": []}
    try:
        db = pw.jload("items.json", {"items": {}, "next": 1})
        order = {"docker": 0, "lxc": 1, "vps": 2, "vm": 3, "windows": 3, "linux": 3, "pve-node": 4, "unraid": 5}
        queue = sorted([i for i in db["items"].values() if i["status"] == "queued"],
                       key=lambda i: (order.get(i["kind"], 9), i["host"] == pw.scan_host(),
                                      -i["level"], i["num"]))
        if only:
            queue = [i for i in queue if i["num"] in only]
        if ids is not None:
            queue = [i for i in queue if i["id"] in ids]
        import alerts
        for pos, item in enumerate(queue):
            bad = None if dry else alerts.check_data()
            if bad:   # nothing could be saved any more, not even what was done
                rec["stopped"] = f"Keng Plaz: {bad} – näischt méi ugefaangen"
                break
            with pw.DB:  # taken back on the web page or by chat in the meantime?
                cur = pw.jload("items.json", {"items": {}})["items"].get(item["id"])
                if not cur or cur["status"] != "queued":
                    continue
                pw.PROGRESS.clear()
                pw.PROGRESS.update(id=item["id"], name=item["name"], pos=pos + 1, total=len(queue), origin=origin,
                                   started=pw.now(), step="Kontroll", step_at=pw.now(),
                                   done=[{"name": r["name"], "result": r["result"]} for r in rec["results"]])
            pw.emit("progress")
            last = {"pve-node": c.get("night_pve_last_start", "03:45"),
                    "unraid": c.get("night_unraid_last_start", "03:30")}.get(item["kind"])
            if not only and ids is None and not window_open(c, started, last):
                rec["skipped"].append({"num": item["num"], "name": item["name"], "why": "Zäitfënster eriwwer"})
                continue
            try:
                bad = alerts.host_problem(item["host"]) if item["kind"] in ("docker", "unraid") and not dry else None
                if bad:
                    raise Refused(f"Keng Plaz op {item['host']}: {bad}")
                if item["kind"] == "docker":
                    r = run_item(item, dry)
                elif item["kind"] == "unraid":
                    import osnight
                    r = osnight.run(item, dry, rec)
                elif item["kind"] in ("windows", "linux"):
                    import agents
                    r = agents.update(item, dry)
                else:
                    import pkgnight
                    r = pkgnight.run(item, dry, rec)
            except Exception as e:
                if type(e).__name__ == "Refused":  # night.Refused or pkgnight.Refused: not for the robot
                    with pw.DB:
                        db = pw.jload("items.json", db)
                        if item["id"] in db["items"]:
                            db["items"][item["id"]]["night_note"] = str(e)
                            pw.jsave("items.json", db)
                    rec["skipped"].append({"num": item["num"], "name": item["name"], "why": str(e)})
                    continue
                # backup or simulation failed before anything was changed: stays queued
                r = {"num": item["num"], "name": item["name"], "result": "failed", "why": str(e)[:300]}
            if r.get("result") not in RESULTS or (r["result"] == "dry-run") != bool(dry):
                r = {"num": item["num"], "name": item["name"], "result": "failed", "why": "onverständlecht Resultat"}
            rec["results"].append(r)
            pw.log("night", r)
            if dry:
                continue
            with pw.DB:
                db = pw.jload("items.json", db)
                it = db["items"][item["id"]]
                it["night"] = {k: r.get(k) for k in ("result", "why", "backup", "rollback_tag", "snapshot", "error")}
                it["status"] = {"done": "done", "rolledback": "failed", "broken": "failed", "failed": "queued",
                                "unchanged": "failed", "rebooting": "rebooting"}[r["result"]]
                it["decided_run"] = pw.now()
                if r["result"] == "failed":
                    it["night_note"] = "Net gemaach: " + (r.get("why") or "Feeler")
                else:
                    it.pop("night_note", None)
                pw.jsave("items.json", db)
            pw.emit("changed", {"what": "items"})
            if r["result"] == "broken":
                rec["stopped"] = f"{item['name']} brauch d'Hand – de Rescht vun der Nuecht gouf gestoppt"
                break
        done = {i["target"] for i in queue for r in rec["results"]
                if r["num"] == i["num"] and r["result"] in ("done", "rolledback", "unchanged", "broken")}
        if done and not dry:
            try:
                pw.step("Nei Versiounen androen")
                rec["refreshed"] = pw.refresh(done)
            except Exception as e:   # the daily scan sees them too
                pw.log("night refresh", e)
        if not dry:
            try:
                rec["rollback_tags_removed"] = cleanup_rollback_tags(host_addr(pw.scan_host()),
                                                                     c.get("rollback_keep_days", 7))
            except Exception as e:
                pw.log("night cleanup", e)
            try:
                import pkgnight
                rec["snapshots_removed"] = pkgnight.cleanup_snapshots(c.get("rollback_keep_days", 7))
            except Exception as e:
                pw.log("night snapshot cleanup", e)
    finally:
        rec["finished"] = pw.now()
        pw.PROGRESS.clear()
        pw.LOCK.release()
        pw.emit("progress")
        pw.emit("state")
    if rec.get("stopped") and origin == "night" and not dry:   # before saving: that may be what fails
        import alerts
        alerts.add("night", "🆘 *Nuetslaf gestoppt*: " + rec["stopped"] + "".join(
            f"\n{r.get('error') or r.get('why') or ''}" for r in rec["results"] if r["result"] == "broken"))
    if not dry:
        os.makedirs(os.path.join(pw.DATA, "nights"), exist_ok=True)
        rec["file"] = os.path.join("nights", started.strftime("%Y%m%d-%H%M") + ".json")
        pw.jsave(rec["file"], rec)
        pw.emit("changed", {"what": "runs"})
        # what was started on the web page is seen there: no chat report about it
        if origin == "night" and (rec["results"] or rec.get("stopped")):
            with pw.DB:
                st = pw.jload("state.json", {})
                st["last_night"] = {**rec, "reported": False}
                pw.jsave("state.json", st)
        if rec.get("reboot_self") and not rec.get("stopped"):
            import osnight
            osnight.reboot_self(rec)  # the scan host reboots now; serve() checks it after the restart
    return rec


ICON = {"done": "✅", "rolledback": "↩️", "broken": "🆘", "failed": "⚠️", "unchanged": "⚠️", "dry-run": "🧪",
        "rebooting": "🔄"}


def night_text(rec):
    if not rec or not (rec.get("results") or rec.get("stopped")):
        return ""
    lines = ["🌙 *Nuecht*"]
    for r in rec["results"]:
        word = {"done": "gemaach", "rolledback": "zréckgerullt (al Versioun leeft)", "broken": "KAPUTT – Hand néideg",
                "failed": "net gemaach, bleift an der Schlaang", "unchanged": "Update gescheitert, näischt geännert",
                "dry-run": "Test", "rebooting": "Neistart, Kontroll leeft nach"}[r["result"]]
        extra = r.get("error") if r["result"] in ("rolledback", "unchanged") else r.get("why")
        if r["result"] == "broken":
            extra = " · ".join(x for x in (r.get("error"), r.get("why")) if x)
        lines.append(f"{ICON[r['result']]} {r['name']}: {word}" + (f" – {extra}" if extra else ""))
    if rec.get("stopped"):
        lines.append("🆘 " + rec["stopped"])
    return "\n".join(lines)
