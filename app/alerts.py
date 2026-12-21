"""Messages that must not wait for the daily report, and the disk check.

An alert waits here until the agent (Hermes, every few minutes: GET /alerts) takes it. It lives in memory first and in
/data/alerts.json second: the most important one is "the disk is full", which cannot be written to that disk.

Disk check: "GB free" alone is not enough. Unraid refuses new files as soon as less than the share's "Minimum free
space" is left, however much that is. So a file is really written, and the free space is checked as well.
"""
import datetime as dt
import os
import shutil
import threading

import patchwarden as pw

FILE = "alerts.json"
_lock = threading.Lock()
_waiting = None      # [{key, text, at, quiet}]
DISK = {}            # place -> problem, as of the last check


def _load():
    global _waiting
    if _waiting is None:
        w = pw.jload(FILE, [])
        _waiting = w if isinstance(w, list) else []


def _save():
    try:
        pw.jsave(FILE, _waiting)
    except OSError as e:
        pw.log("alerts", e)


def add(key, text, quiet=False, title=None, short=None):
    """key: a waiting alert with the same key is replaced. quiet = can wait until the morning (not 22:00-07:00).
    title and short go to the phones through Apple's servers; the full text is only read inside the app."""
    with _lock:
        _load()
        _waiting[:] = [a for a in _waiting if a["key"] != key][-49:]
        _waiting.append({"key": key, "text": text, "at": pw.now(), "quiet": quiet})
        _save()
    pw.log("alert", key)
    plain = text.replace("*", "")
    pw.emit("alert", {"title": title or plain.split(":")[0].split("\n")[0][:80], "text": plain, "quiet": quiet,
                      "short": short or plain.split(":", 1)[-1].strip().split("\n")[0][:150]})


def take(now=None):
    """The text to send now; what was taken is gone."""
    night = not 7 <= (now or dt.datetime.now()).hour < 22
    with _lock:
        _load()
        out = [a for a in _waiting if not (a["quiet"] and night)]
        if out:
            _waiting[:] = [a for a in _waiting if a not in out]
            _save()
    return "\n\n".join(a["text"] for a in out)


# ---------------------------------------------------------------- disk

def _judge(free, writable):
    need = pw.conf().get("min_free_gb", 50)
    if not writable:
        return f"keng nei Datei méiglech ({free // 2**30} GB fräi)"
    if free < need * 2**30:
        return f"nëmmen {free // 2**30} GB fräi ({need} GB néideg)"
    return None


def check_data():
    """Can Patchwarden itself still save? None or the problem."""
    path = os.path.join(pw.DATA, ".disk-test")
    try:
        with open(path, "wb") as f:
            f.write(b"\0" * 2**20)
            f.flush()
            os.fsync(f.fileno())
        ok = True
    except OSError:
        ok = False
    try:
        os.remove(path)
    except OSError:
        pass
    return _judge(shutil.disk_usage(pw.DATA).free, ok)


def check_host(addr):
    """Docker storage and appdata of an Unraid host. None or the problem; a host that does not answer is no disk
    problem (the update itself will say so)."""
    out = pw.ssh(addr, "for d in /var/lib/docker /mnt/user/appdata; do [ -d $d ] || continue; "
                       "f=$(mktemp $d/.pw-disk-XXXXXX 2>/dev/null) && echo x > $f 2>/dev/null && w=1 || w=0; "
                       "[ -n \"$f\" ] && rm -f \"$f\"; echo \"$d $w $(df -Pk $d | awk 'NR==2{print $4}')\"; done", 60)
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[2].isdigit():
            bad = _judge(int(p[2]) * 1024, p[1] == "1")
            if bad:
                return f"{p[0]}: {bad}"
    return None


def host_problem(name):
    """check_host by name, through the agent when the host has one."""
    import agents
    if agents.is_agent(name):
        bad = agents.disk(name)
        return agents._text(bad, 200) if bad else None
    return check_host(next(u["addr"] for u in pw.conf().get("unraid") or [] if u["name"] == name))


def watch_disk():
    """Every half hour: one alert when a place gets a problem, one when it is gone."""
    places = {"Patchwarden": check_data}
    for u in pw.conf().get("unraid") or []:
        places[u["name"]] = lambda n=u["name"]: host_problem(n)
    for name in [n for n in DISK if n not in places]:
        DISK.pop(name)
    for name, fn in places.items():
        try:
            bad = fn()
        except Exception as e:
            pw.log("disk", name, e)
            continue
        if bad and name not in DISK:
            add("disk:" + name, f"💽 *Späicherplaz {name}*: {bad}")
        elif not bad and name in DISK:
            add("disk:" + name, f"✅ *Späicherplaz {name}*: nees an der Rei")
        if bad:
            DISK[name] = bad
        else:
            DISK.pop(name, None)


# ---------------------------------------------------------------- new CVEs

def new_cves(old_targets, targets, old_kev, kev, shown=5):
    """One alert for CVEs that came out since the last look and hit software that has not changed: known to be
    exploited, or critical with a fix. A CVE that was here before is only told again when it starts being exploited."""
    old = {t["id"]: t for t in old_targets if t.get("sbom")}
    known = {v["cve"] for t in old.values() for v in t.get("vulns") or []}
    hit = {}
    for t in targets:
        if not t.get("sbom") or (old.get(t["id"]) or {}).get("sbom") != t["sbom"]:
            continue
        for v in t.get("vulns") or []:
            c = v["cve"]
            if c in known and not (c in kev and c not in old_kev):
                continue
            if not (c in kev or v["severity"] == "CRITICAL" and v["fixed"]):
                continue
            if t["kind"] == "docker" and (v["pkg"] or "").startswith(("linux-libc-dev", "linux-headers")):
                continue   # containers use the kernel of the host
            h = hit.setdefault(c, {"v": v, "names": []})
            if t["name"] not in h["names"]:
                h["names"].append(t["name"])
    if not hit:
        return 0
    rows = sorted(hit.items(), key=lambda x: (x[0] not in kev, -(x[1]["v"].get("epss") or 0), -x[1]["v"]["score"]))
    lines = ["🚨 *Nei Sécherheetslücken*"]
    for c, h in rows[:shown]:
        v, n = h["v"], h["names"]
        fix = f" → {v['fixed']}" if v["fixed"] else ", nach kee Fix"
        lines.append(f"• {c} ({v['score']:.1f}{', gëtt schonn ausgenotzt' if c in kev else ''}): {v['pkg']} {v['installed']}{fix}"
                     f"\n   {', '.join(n[:5])}" + (f" an nach {len(n) - 5}" if len(n) > 5 else ""))
    if len(rows) > shown:
        lines.append(f"an nach {len(rows) - shown} aner")
    if pw.conf().get("web_url"):
        lines.append(f"🌐 {pw.conf()['web_url']}")
    n = len({x for h in hit.values() for x in h["names"]})
    add("cve:" + pw.now(), "\n".join(lines), quiet=True, title="🚨 Nei Sécherheetslücken",
        short=f"{len(hit)} Lücken op {n} Ziler" + (", gëtt schonn ausgenotzt" if any(c in kev for c in hit) else ""))
    return len(hit)
