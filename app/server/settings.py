"""Settings page <-> engine config. The engine reads a flat dict (pw.conf()); the page works with sections.
Saved to /data/config.json (only what the page manages); secrets go to /data/secrets.json and are never sent back."""
import ipaddress
import re

from fastapi import HTTPException

import patchwarden as pw

from . import auth, sshkeys
from .i18n import msg

HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
NAME = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
ADDR = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
MANAGED = ("scan_time", "night_time", "night_last_start", "night_pve_last_start", "night_unraid_last_start",
           "night_run_enabled", "stable_seconds", "rollback_keep_days", "min_free_gb", "max_image_bytes", "night_exclude", "report",
           "pve", "ssh_hosts", "unraid", "libvirt", "api_clients", "oidc", "web")


def get():
    c = pw.conf()
    o = c.get("oidc") or {}
    sec = auth.secrets_load()
    return {
        "schedule": {k: c.get(k, d) for k, d in (("scan_time", "05:30"), ("night_time", "02:30"),
                                                  ("night_last_start", "04:30"), ("night_pve_last_start", "03:45"),
                                                  ("night_unraid_last_start", "03:30"))}
        | {"night_run_enabled": bool(c.get("night_run_enabled"))},
        "run": {"stable_seconds": c.get("stable_seconds", 60), "rollback_keep_days": c.get("rollback_keep_days", 7),
                "min_free_gb": c.get("min_free_gb", 50),
                "max_image_gb": round(c.get("max_image_bytes", 20 * 2**30) / 2**30, 1),
                "night_exclude": list(c.get("night_exclude", []))},
        "report": {"enabled": True, "only_new": True, "time": "07:30"} | (c.get("report") or {}),
        "targets": {"pve_nodes": [{"name": k, "addr": v} | ((c.get("pve") or {}).get("ssh") or {}).get(k, {})
                                  for k, v in ((c.get("pve") or {}).get("nodes") or {}).items()],
                    "ssh_hosts": list(c.get("ssh_hosts", [])), "unraid": list(c.get("unraid", [])),
                    "libvirt": c.get("libvirt") or {"host": "", "addr": "", "map": {}, "note": {}}},
        "api": {"clients": list(c.get("api_clients", [])), "token_set": bool(pw.api_token())},
        "oidc": {"enabled": bool(o.get("enabled")), "issuer": o.get("issuer", ""), "client_id": o.get("client_id", ""),
                 "secret_set": bool(sec.get("oidc_client_secret")), "label": o.get("label", "Mat Authentik aloggen"),
                 "role_claim": o.get("role_claim", "groups"), "role_map": o.get("role_map", {}),
                 "default_role": o.get("default_role", "")},
        "web": {"public_url": (c.get("web") or {}).get("public_url", ""),
                "session_hours": (c.get("web") or {}).get("session_hours", 12)},
    }


def _bad(text):
    raise HTTPException(400, {"error": text})


def _time(v, what):
    if not isinstance(v, str) or not HHMM.match(v):
        _bad(msg("{what}: Zäit als HH:MM aginn.", what=what))
    return v


def _int(v, lo, hi, what):
    try:
        v = int(v)
    except (TypeError, ValueError):
        _bad(msg("{what}: eng Zuel aginn.", what=what))
    if not lo <= v <= hi:
        _bad(msg("{what}: tëscht {lo} an {hi}.", what=what, lo=lo, hi=hi))
    return v


def _host(h, what, kinds=None):
    if not isinstance(h, dict) or not NAME.match(str(h.get("name", ""))) or not ADDR.match(str(h.get("addr", ""))):
        _bad(msg("{what}: Numm an Adress kontrolléieren.", what=what))
    out = {"name": h["name"].strip(), "addr": h["addr"].strip()}
    if kinds:
        k = h.get("kind") or h.get("docker") or kinds[0]
        if k not in kinds:
            _bad(msg("{what}: ongëltegen Typ.", what=what))
        out["kind" if "vps" in kinds else "docker"] = k
    if h.get("gateway"):
        out["gateway"] = True
    group = str(h.get("group") or "").strip()
    if group and "vps" in (kinds or ()):   # only sorts the hosts on the settings page
        if len(group) > 40 or not group.isprintable():
            _bad("Gruppennumm: héchstens 40 Zeechen.")
        out["group"] = group
    out.update(_ssh_opts(h, what))
    return out


USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
JUMP = re.compile(r"^([a-z_][a-z0-9_.-]{0,31}@)?[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")


def _ssh_opts(h, what):
    """Optional SSH settings of a host: user, port, jump (host name or user@addr[:port]), key."""
    out = {}
    user = str(h.get("user") or "").strip()
    if user:
        if not USER.match(user):
            _bad(msg("{what}: ongëltege SSH-Benotzer.", what=what))
        out["user"] = user
    port = h.get("port")
    if port not in (None, "", 22, "22"):
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            _bad(msg("{what}: Port 1 bis 65535.", what=what))
        out["port"] = port
    jump = str(h.get("jump") or "").strip()
    if jump:
        if not (NAME.match(jump) or JUMP.match(jump)):
            _bad(msg("{what}: ongëltege Sprong-Host.", what=what))
        out["jump"] = jump
    key = str(h.get("key") or "").strip()
    if key and key != "default":
        if not sshkeys.exists(key):
            _bad(msg("{what}: de Schlëssel „{key}“ gëtt et net.", what=what, key=key))
        out["key"] = key
    return out


def _check_jumps(new):
    """Every jump must name a configured host or look like user@addr[:port]; no host may jump to itself."""
    idx = pw.ssh_hosts_index(new)
    for h in {id(v): v for v in idx.values()}.values():
        seen, cur = {h["name"]}, h
        while cur.get("jump"):
            j = cur["jump"]
            if j not in idx:
                if not JUMP.match(j) or not any(ch in j for ch in "@.:"):
                    _bad(msg("{what}: Sprong-Host „{jump}“ ass net bekannt.", what=h["name"], jump=j))
                break
            nxt = idx[j]
            if nxt["name"] in seen:
                _bad(msg("{what}: d'Sprong-Hosts dréien sech am Krees.", what=h["name"]))
            seen.add(nxt["name"])
            cur = nxt


def put(body):
    """Validate the changed sections and save them. Returns the new settings."""
    if not isinstance(body, dict):
        _bad("Ongëlteg Ufro.")
    cur = pw.jload(pw.CONFIG_FILE, {}) or {}
    c = pw.conf()
    new = {k: c[k] for k in MANAGED if k in c} | cur
    if "schedule" in body:
        s = body["schedule"]
        for k, what in (("scan_time", "Scan"), ("night_time", "Nuecht-Laf"), ("night_last_start", "Leschten Start"),
                        ("night_pve_last_start", "Leschten PVE-Start"), ("night_unraid_last_start", "Leschten Unraid-Start")):
            if k in s:
                new[k] = _time(s[k], what)
        if "night_run_enabled" in s:
            new["night_run_enabled"] = bool(s["night_run_enabled"])
    if "run" in body:
        r = body["run"]
        if "stable_seconds" in r:
            new["stable_seconds"] = _int(r["stable_seconds"], 10, 1800, "Stabil Zäit")
        if "rollback_keep_days" in r:
            new["rollback_keep_days"] = _int(r["rollback_keep_days"], 1, 90, "Rollback-Deeg")
        if "min_free_gb" in r:
            new["min_free_gb"] = _int(r["min_free_gb"], 1, 10000, "Fräi Plaz")
        if "max_image_gb" in r:
            try:
                gb = float(r["max_image_gb"])
            except (TypeError, ValueError):
                _bad("Max. Image-Gréisst: eng Zuel aginn.")
            if not 0.5 <= gb <= 200:
                _bad("Max. Image-Gréisst: tëscht 0,5 an 200 GB.")
            new["max_image_bytes"] = int(gb * 2**30)
        if "night_exclude" in r:
            ex = r["night_exclude"]
            if not isinstance(ex, list) or not all(isinstance(x, str) and NAME.match(x) for x in ex):
                _bad("Ausnahmen: nëmmen Containernimm.")
            new["night_exclude"] = sorted(set(x.strip() for x in ex))
    if "report" in body:
        r = body["report"]
        new["report"] = {"enabled": bool(r.get("enabled", True)), "only_new": bool(r.get("only_new", True)),
                         "time": _time(r.get("time", "07:30"), "Rapport")}   # Hermes' cron sends it at this time
    if "targets" in body:
        t = body["targets"]
        if "pve_nodes" in t:
            nodes = [_host(h, "PVE-Node") for h in t["pve_nodes"]]
            new["pve"] = (new.get("pve") or {}) | {
                "nodes": {h["name"]: h["addr"] for h in nodes},
                "ssh": {h["name"]: {k: h[k] for k in ("user", "port", "jump", "key") if k in h}
                        for h in nodes if any(k in h for k in ("user", "port", "jump", "key"))}}
        if "ssh_hosts" in t:
            new["ssh_hosts"] = [_host(h, "SSH-Host", ["vps", "vm", "server"]) for h in t["ssh_hosts"]]
        if "unraid" in t:
            new["unraid"] = [_host(h, "Unraid", ["local", "ssh", "agent"]) for h in t["unraid"]]
        if "libvirt" in t:
            lv = t["libvirt"] or {}
            if not isinstance(lv.get("map", {}), dict) or not isinstance(lv.get("note", {}), dict):
                _bad("libvirt: ongëlteg.")
            new["libvirt"] = {"host": str(lv.get("host", ""))[:64], "addr": str(lv.get("addr", ""))[:253],
                              "map": {str(k)[:100]: str(v)[:100] for k, v in lv.get("map", {}).items()},
                              "note": {str(k)[:100]: str(v)[:300] for k, v in lv.get("note", {}).items()}}
            new["libvirt"].update(_ssh_opts(lv, "libvirt"))
        _check_jumps(new)
    if "api" in body and "clients" in body["api"]:
        cl = body["api"]["clients"]
        try:
            new["api_clients"] = [str(ipaddress.ip_address(str(x).strip())) for x in cl]
        except ValueError:
            _bad("Hermes-API: nëmmen IP-Adressen.")
    if "oidc" in body:
        o = body["oidc"]
        role_map = o.get("role_map", (new.get("oidc") or {}).get("role_map", {}))
        if not isinstance(role_map, dict) or any(v not in auth.ROLES for v in role_map.values()):
            _bad("OIDC: Rollen sinn viewer, approver oder admin.")
        dr = o.get("default_role", "")
        if dr and dr not in auth.ROLES:
            _bad("OIDC: Standard-Roll ongëlteg.")
        issuer = str(o.get("issuer", "")).strip()
        if issuer and not issuer.startswith("https://"):
            _bad("OIDC: den Issuer muss mat https:// ufänken.")
        new["oidc"] = {"enabled": bool(o.get("enabled")), "issuer": issuer, "client_id": str(o.get("client_id", "")).strip(),
                       "label": str(o.get("label", "Mat Authentik aloggen"))[:60],
                       "role_claim": str(o.get("role_claim", "groups"))[:60], "role_map": role_map, "default_role": dr}
        if o.get("client_secret"):
            sec = auth.secrets_load()
            sec["oidc_client_secret"] = str(o["client_secret"])
            auth.secrets_save(sec)
        if new["oidc"]["enabled"] and not (issuer and new["oidc"]["client_id"]):
            _bad("OIDC: Issuer a Client-ID sinn néideg.")
    if "web" in body:
        w = body["web"]
        url = str(w.get("public_url", "")).strip().rstrip("/")
        if url and not re.match(r"^https?://[A-Za-z0-9.:-]+$", url):
            _bad("Adress vun der Säit: z.B. https://patchwarden.example.org")
        new["web"] = {"public_url": url, "session_hours": _int(w.get("session_hours", 12), 1, 168, "Sessioun")}
    pw.jsave(pw.CONFIG_FILE, {**cur, **{k: new[k] for k in MANAGED if k in new}})   # keys without a field here stay
    return get()
