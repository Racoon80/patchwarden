"""Read models for the web page: dashboard, items, inventory, CVE view, runs. The engine's JSON files stay the truth."""
import datetime as dt
import glob
import json
import os
import threading
import time

import overview as ov
import patchwarden as pw

from . import db
from .i18n import msg

SEV = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_inv = {"mtime": None, "targets": [], "by_id": {}, "skipped": [], "at": None, "summary": [], "vulns": None}
_ilock = threading.Lock()


def inventory():
    """inventory.json is big (60+ MB): read once per change, keep summaries."""
    path = os.path.join(pw.DATA, "inventory.json")
    try:
        m = os.stat(path).st_mtime_ns
    except OSError:
        return _inv
    with _ilock:
        if m != _inv["mtime"]:
            j = pw.jload("inventory.json", {})
            ts = j.get("targets", [])
            _inv.update(mtime=m, targets=ts, by_id={t["id"]: t for t in ts}, skipped=j.get("skipped", []),
                        at=j.get("at"), vulns=None, kev=load_kev())
            _inv["summary"] = [summary(t) for t in ts]
        return _inv


def load_kev():
    k = pw.jload("kev.json", {})   # {cve: {added, name}} written by the scan
    return set(k) if isinstance(k, (dict, list)) else set()


def counts(vulns, kev=frozenset()):
    c = {s.lower(): 0 for s in SEV[:4]} | {"fixable": 0, "kev": 0}
    seen = set()
    for v in vulns or []:
        key = (v["cve"], v.get("pkg"))
        if key in seen:
            continue
        seen.add(key)
        s = (v.get("severity") or "UNKNOWN").lower()
        if s in c:
            c[s] += 1
        if v.get("fixed"):
            c["fixable"] += 1
        if v["cve"] in kev:
            c["kev"] += 1
    return c


def summary(t):
    return {"id": t["id"], "kind": t["kind"], "host": t["host"], "name": t["name"],
            "image": t.get("image"), "version": t.get("version") or t.get("os"), "os": t.get("os"),
            "kernel": t.get("kernel"), "state": t.get("state"), "compose_project": t.get("compose_project"),
            "update": bool(t.get("update_available") or t.get("upgradable")),
            "upgradable": len(t.get("upgradable") or []),
            "vulns": counts(t.get("vulns"), _inv.get("kev") or set()),
            "error": t.get("scan_error") or t.get("registry_error"), "reboot_required": t.get("reboot_required")}


# ---------------------------------------------------------------- items

def items_db():
    return pw.jload("items.json", {"items": {}, "next": 1})


def app_of(items):
    """item id -> app label (compose project grouping, same rule as the chat text)."""
    out = {}
    for a in ov.apps(items):
        for i in a["items"]:
            out[i["id"]] = a["label"]
    return out


def item_out(i, labels, kev):
    o = {k: i.get(k) for k in ("id", "num", "status", "kind", "host", "name", "target", "action", "what", "level",
                               "epss", "n_crit", "n_high", "n_fix", "reboot", "manual", "night_note", "created", "decided",
                               "decided_by", "via", "snooze_until", "note", "packages")}
    o["stage"] = i.get("stage")
    o["installable"] = (i.get("action") == "pkg-upgrade" and i["kind"] in ("pve-node", "vps", "windows", "linux")) or i.get("action") == "unraid-os"
    dl = _downloads().get(i["id"]) or {}
    o["downloaded"] = dl.get("at") if dl.get("ok") else None
    o["kev"] = i.get("kev") or []
    o["reboot"] = bool(i.get("reboot"))
    o["app"] = labels.get(i["id"], i["name"])
    o["top"] = [dict(v, kev=v["cve"] in kev) for v in i.get("top") or []]
    o["last_run"] = i.get("night")
    o["self_host"] = i.get("host") == pw.scan_host()   # rebooting it takes this page down too
    o["gateway"] = i.get("name") in _gateways()          # ssh_hosts entry marked "gateway": outside access drops
    return o


_dl = {"mtime": None, "data": {}}


def _downloads():
    """downloads.json, read again only when it changed (item lists ask for every item)."""
    path = os.path.join(pw.DATA, "downloads.json")
    try:
        m = os.stat(path).st_mtime_ns
    except OSError:
        return {}
    if m != _dl["mtime"]:
        _dl.update(mtime=m, data=pw.jload("downloads.json", {}))
    return _dl["data"]


def _gateways():
    return {h["name"] for h in pw.conf().get("ssh_hosts") or [] if h.get("gateway")}


def items(statuses=None):
    pw.wake_snoozed() if any(i["status"] == "snoozed" for i in items_db()["items"].values()) else None
    d = items_db()
    its = [i for i in d["items"].values() if not statuses or i["status"] in statuses]
    kev = inventory().get("kev") or set()
    labels = app_of(its)
    return sorted((item_out(i, labels, kev) for i in its), key=lambda o: (-o["level"], -(o["epss"] or 0), o["app"].lower(), o["name"]))


def item_detail(item_id):
    i = items_db()["items"].get(item_id)
    if not i:
        return None
    inv = inventory()
    kev = inv.get("kev") or set()
    o = item_out(i, app_of([i]), kev)
    t = inv["by_id"].get(i["target"]) or {}
    vulns = [v for v in (t.get("vulns") or []) if v.get("fixed")]
    if i["kind"] not in ("docker", "unraid"):
        up = {u["pkg"] for u in i.get("packages") or []}
        vulns = [v for v in vulns if v["pkg"] in up]
    seen, out = set(), []
    for v in sorted(vulns, key=lambda v: (-(v["cve"] in kev), -(v.get("score") or 0))):
        if (v["cve"], v["pkg"]) not in seen:
            seen.add((v["cve"], v["pkg"]))
            out.append(dict(v, kev=v["cve"] in kev))
    o["vulns"] = out
    o["target_info"] = summary(t) if t else None
    o["history"] = db.q("SELECT at, what, by FROM item_log WHERE item_id=? ORDER BY at DESC LIMIT 50", (item_id,))
    return o


# ---------------------------------------------------------------- inventory + CVE view

def inventory_list(kind=None, host=None, q=None):
    inv = inventory()
    its = items_db()["items"].values()
    open_by_target = {i["target"]: i["id"] for i in its if i["status"] in ("open", "queued", "snoozed")}
    ql = (q or "").lower()
    out = []
    for s in inv["summary"]:
        if kind and s["kind"] != kind or host and s["host"] != host:
            continue
        if ql and ql not in s["name"].lower() and ql not in (s.get("image") or "").lower() and ql not in s["host"].lower():
            continue
        out.append(dict(s, open_item=open_by_target.get(s["id"])))
    return {"at": inv["at"], "targets": out, "skipped": inv["skipped"]}


def inventory_target(tid):
    inv = inventory()
    t = inv["by_id"].get(tid)
    if not t:
        return None
    kev = inv.get("kev") or set()
    o = {k: v for k, v in t.items() if k not in ("vulns",)}
    o["summary"] = summary(t)
    o["vulns"] = sorted((dict(v, kev=v["cve"] in kev) for v in t.get("vulns") or []),
                        key=lambda v: (-v["kev"], SEV.index(v.get("severity", "UNKNOWN")) if v.get("severity") in SEV
                                       else 9, -(v.get("score") or 0)))
    o["items"] = [item_out(i, {}, kev) for i in items_db()["items"].values() if i["target"] == tid]
    return o


def vulns(severity=None, fixable=None, kev_only=None, q=None, limit=2000):
    inv = inventory()
    if inv["vulns"] is None:
        kev = inv.get("kev") or set()
        agg = {}
        for t in inv["targets"]:
            for v in t.get("vulns") or []:
                a = agg.get(v["cve"])
                if not a:
                    a = agg[v["cve"]] = {"cve": v["cve"], "severity": v.get("severity", "UNKNOWN"),
                                         "score": v.get("score") or 0, "epss": v.get("epss") or 0, "title": v.get("title", ""),
                                         "kev": v["cve"] in kev, "fixable": False, "targets": [], "_seen": set()}
                a["score"] = max(a["score"], v.get("score") or 0)
                a["fixable"] = a["fixable"] or bool(v.get("fixed"))
                if t["id"] not in a["_seen"]:
                    a["_seen"].add(t["id"])
                    a["targets"].append({"id": t["id"], "name": t["name"], "host": t["host"], "kind": t["kind"],
                                         "pkg": v.get("pkg"), "installed": v.get("installed"), "fixed": v.get("fixed")})
        for a in agg.values():
            a.pop("_seen")
            a["count"] = len(a["targets"])
        inv["vulns"] = sorted(agg.values(), key=lambda a: (-a["kev"], -(a["score"] or 0), -a["epss"], -a["count"]))
    sev = {s.upper() for s in (severity or "").split(",") if s}
    ql = (q or "").lower()
    out = []
    for a in inv["vulns"]:
        if sev and a["severity"] not in sev or fixable and not a["fixable"] or kev_only and not a["kev"]:
            continue
        if ql and ql not in a["cve"].lower() and ql not in a["title"].lower() and \
                not any(ql in x["name"].lower() or ql in (x["pkg"] or "").lower() for x in a["targets"]):
            continue
        out.append(a)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------- runs

def run_files():
    return sorted(glob.glob(os.path.join(pw.DATA, "nights", "*.json")), reverse=True)


def run_summary(path):
    r = pw.jload(os.path.relpath(path, pw.DATA), {})
    res = r.get("results", [])
    return {"file": os.path.basename(path)[:-5], "started": r.get("started"), "finished": r.get("finished"),
            "origin": r.get("origin", "night"), "dry": bool(r.get("dry")),
            "done": sum(1 for x in res if x.get("result") == "done"),
            "failed": sum(1 for x in res if x.get("result") in ("failed", "unchanged", "broken")),
            "rolledback": sum(1 for x in res if x.get("result") == "rolledback"),
            "skipped": len(r.get("skipped", [])), "stopped": r.get("stopped"), "total": len(res)}


def runs(limit=50, with_empty=False):
    out = []
    for p in run_files():
        s = run_summary(p)
        if with_empty or s["total"] or s["skipped"] or s["stopped"]:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def run(file):
    if not file.replace("-", "").isdigit():
        return None
    r = pw.jload(os.path.join("nights", file + ".json"), None)
    if r is None:
        return None
    return {**run_summary(os.path.join(pw.DATA, "nights", file + ".json")), "results": r.get("results", []),
            "skipped_items": r.get("skipped", []), "stopped": r.get("stopped")}


# ---------------------------------------------------------------- dashboard

def next_at(hhmm):
    hh, mm = map(int, hhmm.split(":"))
    n = dt.datetime.now()
    t = n.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return (t + dt.timedelta(days=1) if t <= n else t).isoformat(timespec="seconds")


def dashboard(runner_waiting):
    c = pw.conf()
    st = pw.jload("state.json", {})
    its = list(items_db()["items"].values())
    inv = inventory()
    by = lambda s: [i for i in its if i["status"] == s]  # noqa: E731
    active = [i for i in its if i["status"] in ("open", "queued")]
    kinds = {}
    for t in inv["summary"]:
        kinds[t["kind"]] = kinds.get(t["kind"], 0) + 1
    last = runs(1)
    att = []
    for r in last[:1]:
        if r["stopped"]:
            att.append({"level": "error", "text": r["stopped"], "link": f"/runs/{r['file']}"})
        elif r["failed"] or r["rolledback"]:
            att.append({"level": "warn", "text": msg("Leschte Laf: {failed} Feeler, {rolledback} zréckgerullt",
                                                      failed=r["failed"], rolledback=r["rolledback"]),
                        "link": f"/runs/{r['file']}"})
    import alerts
    for name, bad in list(alerts.DISK.items()):
        att.append({"level": "error", "text": f"Späicherplaz {name}: {bad}", "link": "/settings/run"})
    crit = [i for i in by("open") if i["level"] >= 4 and not i.get("manual")]
    if crit:
        att.append({"level": "error", "text": msg("{n} dréngend Updates waarden op eng Decisioun", n=len(crit)),
                    "link": "/updates?status=open&level=4"})
    notes = [i for i in by("queued") if i.get("night_note")]
    if notes:
        att.append({"level": "warn", "text": msg("{n} Updates goufen am leschte Laf iwwersprongen", n=len(notes)),
                    "link": "/updates?status=queued"})
    errs = [t for t in inv["summary"] if t["error"]]
    if errs:
        att.append({"level": "info", "text": msg("{n} Ziler mat Scan-Feeler", n=len(errs)), "link": "/inventory?errors=1"})
    try:
        import feeds
        ended = [e for e in feeds.eol() if e["ended"]]
    except Exception as e:   # the overview must open even when the software database is damaged
        pw.log("eol", e)
        ended = []
    if ended:
        att.append({"level": "info", "text": msg("{n} Programmversioune kréien keng Sécherheets-Updates méi", n=len(ended)),
                    "link": "/software"})
    if st.get("last_scan") and st["last_scan"] < (dt.datetime.now() - dt.timedelta(hours=30)).isoformat():
        att.append({"level": "warn", "text": "De leschte Scan ass méi al wéi 30 Stonnen", "link": "/system"})
    if not c.get("night_run_enabled"):
        att.append({"level": "info", "text": "Den Nuecht-Laf ass ausgeschalt", "link": "/settings"})
    prog = dict(pw.PROGRESS) or None
    if prog is not None:
        prog["waiting"] = runner_waiting
    return {
        "counts": {"open": len(by("open")), "queued": len(by("queued")), "rejected": len(by("rejected")),
                   "snoozed": len(by("snoozed")), "manual": sum(1 for i in active if i.get("manual")),
                   "critical": sum(1 for i in active if i["level"] >= 4),
                   "kev": sum(1 for i in active if i.get("kev")),
                   "reboot": sum(1 for i in active if i.get("reboot"))},
        "targets": {"total": len(inv["summary"]), "by_kind": kinds, "skipped": len(inv["skipped"]),
                    "errors": len(errs)},
        "scan": {"last": st.get("last_scan"), "next": next_at(c.get("scan_time", "05:30")),
                 "trivy_db": st.get("db"), "running": pw.SCANNING.is_set()},
        "night": {"enabled": bool(c.get("night_run_enabled")), "next": next_at(c.get("night_time", "02:30")),
                  "window_end": c.get("night_last_start", "04:30"), "last": last[0] if last else None},
        "busy": pw.LOCK.locked(), "progress": prog, "stuck": st.get("stuck", []), "attention": att,
    }


# ---------------------------------------------------------------- backups (RustFS)

_bk = {"at": 0, "list": []}
_bk_lock = threading.Lock()


def backups(target=None):
    with _bk_lock:   # one listing at a time, the others get its result
        return _backups(target)


def _backups(target):
    import backup as bk
    if time.time() - _bk["at"] > 120:
        raw = json.loads(bk.rclone(["lsjson", "-R", "--files-only", bk.remote("")], timeout=120) or b"[]")
        groups = {}
        for f in raw:
            parts = f["Path"].split("/")
            if len(parts) < 3:
                continue
            key = parts[0] + "/" + parts[1]
            g = groups.setdefault(key, {"prefix": key, "target": parts[0], "files": [], "bytes": 0})
            g["files"].append({"name": "/".join(parts[2:]), "bytes": f.get("Size", 0)})
            g["bytes"] += f.get("Size", 0)
        for g in groups.values():
            stamp = g["prefix"].split("/")[1]
            try:
                g["at"] = dt.datetime.strptime(stamp, "%Y%m%d-%H%M%S").isoformat()
            except ValueError:
                g["at"] = None
            g["kind"] = g["target"].split("_")[0]
        _bk.update(at=time.time(), list=sorted(groups.values(), key=lambda g: g["at"] or "", reverse=True))
    return [g for g in _bk["list"] if not target or g["target"] == target]


def verify_backup(prefix):
    import backup as bk
    man = json.loads(bk.rclone(["cat", bk.remote(prefix + "/manifest.json")]))
    out = []
    for name, f in man.get("files", {}).items():
        if f and name.endswith(".tar.zst"):
            n = bk.verify_tar(f"{prefix}/{name}", f["sha256"])
            out.append(f"{name}: {n} Dateien ok")
    return out or ["Keng tar-Dateien am Backup."]
