"""Patchwarden v2 web server: JSON API for the React page (/api/*), live events (SSE), the old Hermes API
(Bearer token, unchanged paths) and the built page itself (web/dist, copied to /app/www in the image)."""
import asyncio
import collections
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse

import patchwarden as pw

from . import agents_api, auth, data, db, limits, mcp, mobile, settings, sshkeys
from .i18n import LANGS, lang_of, localize, msg, tr

VERSION = "2.0.0"
WWW = os.environ.get("PW_WWW", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "www"))
STARTED = time.time()
READONLY = os.environ.get("PW_READONLY") == "1"   # local tests: never scan, never patch, no scheduler
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
LEGACY_GET = {"/health", "/report", "/list", "/detail", "/status", "/items", "/queue", "/inventory", "/alerts"}
LEGACY_POST = {"/decide", "/scan"}

app = FastAPI(title="Patchwarden", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(limits.BodyLimit)
app.include_router(mcp.router)
app.include_router(mobile.router)
app.include_router(agents_api.router)


# ---------------------------------------------------------------- update now (one worker)

class Runner:
    """Clicks during a run are appended; a scan or the night run is waited for."""

    def __init__(self):
        self.cv = threading.Condition()
        self.waiting, self.active = [], []
        self.thread = None

    def add(self, ids):
        if READONLY:
            pw.log("READ-ONLY: would run now", ids)
            return
        with self.cv:
            self.waiting += [i for i in ids if i not in self.waiting and i not in self.active]
            if not self.thread or not self.thread.is_alive():
                self.thread = threading.Thread(target=self.loop, daemon=True, name="runner")
                self.thread.start()
        pw.emit("progress")

    def drop(self, i):
        with self.cv:
            if i in self.waiting:
                self.waiting.remove(i)

    def waiting_items(self):
        with self.cv:
            ids = list(self.waiting)
        its = data.items_db()["items"]
        return [{"id": k, "name": its[k]["name"]} for k in ids if k in its]

    def loop(self):
        import night
        while True:
            with self.cv:
                if not self.waiting:
                    self.thread = None
                    return
            if pw.LOCK.locked():
                time.sleep(3)
                continue
            with self.cv:
                self.active, self.waiting = self.waiting, []
            try:
                rec = night.night(ids=list(self.active), origin="web")
                if rec.get("error"):  # a scan was faster: try again
                    with self.cv:
                        self.waiting = self.active + self.waiting
                    time.sleep(3)
            except Exception as e:
                pw.log("web run failed", e)
            finally:
                with self.cv:
                    self.active = []


RUN = Runner()


def installable(i):
    """Package updates where installing and restarting can be two steps."""
    return (i.get("action") == "pkg-upgrade" and i["kind"] in ("pve-node", "vps", "windows", "linux")) or i.get("action") == "unraid-os"


def act(action, ids, user, until=None, note=None):
    """now | install | night | reject | undo | snooze. Returns (ok, text, changed, skipped).
    install = now, but the packages only: the restart stays open as an item of its own."""
    if action not in ("now", "install", "night", "reject", "undo", "snooze") or not isinstance(ids, list) or not ids \
            or len(ids) > 1000:
        return False, "Ongëlteg Ufro.", 0, 0
    if action == "snooze":
        try:
            import datetime as _dt
            d = _dt.date.fromisoformat(str(until))
        except ValueError:
            return False, "Datum fir d'Verschiewen feelt.", 0, 0
        if d <= _dt.date.today():
            return False, "Den Datum muss an der Zukunft leien.", 0, 0
        until = d.isoformat()
    src = {"now": ("open", "queued", "snoozed", "failed"), "install": ("open", "queued", "snoozed", "failed"),
           "night": ("open", "snoozed", "failed"),
           "reject": ("open", "queued", "snoozed", "failed"),
           "undo": ("queued", "rejected", "snoozed", "failed"), "snooze": ("open", "queued")}
    dst = {"now": "queued", "install": "queued", "night": "queued", "reject": "rejected", "undo": "open", "snooze": "snoozed"}
    words = {"now": "elo maachen", "install": "elo installéieren, Neistart méi spéit", "night": "fir d'Nuecht", "reject": "net maachen", "undo": "zréck op op",
             "snooze": msg("verschafft bis {until}", until=until)}
    if dst[action] == "queued":
        pw.recheck_manual({k for k in ids if isinstance(k, str)})
    with pw.DB:
        d = data.items_db()
        hit, gone = [], 0
        old = set()   # failed ones that need nothing any more
        if dst[action] == "queued":
            failed = [d["items"][k] for k in ids if isinstance(k, str) and k in d["items"]
                      and d["items"][k]["status"] == "failed"]
            old = pw.settled(failed, d["items"], data.inventory().get("by_id") or {}) if failed else old
            for k in old:
                d["items"][k]["status"] = "gone"
        for k in ids:
            if k in old:
                continue
            i = d["items"].get(k) if isinstance(k, str) else None
            if not i or i["status"] not in src[action] or (dst[action] == "queued" and i.get("manual")) \
                    or (action == "install" and not installable(i)):
                gone += 1
            elif pw.PROGRESS.get("id") == k:
                return False, msg("{name} gëtt grad gemaach, dat kann een net méi stoppen.", name=i["name"]), 0, 0
            else:
                hit.append(i)
        for i in hit:
            i.update(status=dst[action], decided=pw.now(), via="web", decided_by=user)
            if action == "install":
                i["stage"] = "install"
            elif dst[action] == "queued" or action == "undo":
                i.pop("stage", None)
            i.pop("night_note", None)
            if action == "snooze":
                i["snooze_until"] = until
            else:
                i.pop("snooze_until", None)
            if note is not None:
                i["note"] = str(note)[:500] or None
            if dst[action] != "queued":
                RUN.drop(i["id"])
        pw.jsave("items.json", d)
    db.item_log([i["id"] for i in hit], words[action], user)
    pw.emit("changed", {"what": "items"})
    if action in ("now", "install") and hit:
        RUN.add([i["id"] for i in hit])
    if old and not hit and not gone:
        return True, msg("Näischt ze maachen: {n} schonn erleedegt, ewechgeholl.", n=len(old)), len(old), 0
    if not hit:
        return False, "D'Lëscht huet sech geännert. Kuck nach eng Kéier.", 0, gone
    text = msg("{n} Updates: {what}.", n=len(hit), what=words[action])
    if gone:
        text = msg("{a}{b}", a=text, b=msg(" {n} hu sech geännert a goufen net matgeholl.", n=gone))
    return True, text, len(hit), gone


# ---------------------------------------------------------------- live events (SSE)

class Hub:
    def __init__(self):
        self.subs = set()
        self.loop = None

    def publish(self, event, payload=None):
        """Called from any thread (engine)."""
        if not self.loop:
            return
        for q in list(self.subs):
            self.loop.call_soon_threadsafe(_put, q, (event, payload))


def _put(q, msg):
    try:
        q.put_nowait(msg)
    except asyncio.QueueFull:
        pass


HUB = Hub()


def _engine_event(event, payload=None):
    HUB.publish(event, payload)


def progress_payload():
    p = dict(pw.PROGRESS) or None
    if p is not None:
        p["waiting"] = RUN.waiting_items()
    elif RUN.waiting_items():
        p = {"id": None, "name": None, "pos": 0, "total": len(RUN.waiting_items()), "origin": "web", "step": "waart",
             "done": [], "waiting": RUN.waiting_items()}
    return p


# ---------------------------------------------------------------- startup

def housekeeping():
    while True:
        try:
            pw.wake_snoozed()
            db.prune()
            pw.recheck_manual()
        except Exception as e:
            pw.log("housekeeping", e)
        if not READONLY:
            import alerts
            alerts.watch_disk()
        time.sleep(1800)


@app.on_event("startup")
async def startup():
    HUB.loop = asyncio.get_running_loop()
    pw.LISTENERS.append(_engine_event)
    pw.LISTENERS.append(mobile.on_event)
    db.conn()
    auth.migrate_v1()
    if READONLY:
        pw.log("web: READ-ONLY mode (PW_READONLY=1): no scheduler, no scan, no update run")
    else:
        threading.Thread(target=pw.scheduler, daemon=True, name="scheduler").start()
        threading.Thread(target=pw._verify_pending, daemon=True, name="verify").start()
    threading.Thread(target=housekeeping, daemon=True, name="housekeeping").start()
    threading.Thread(target=data.inventory, daemon=True, name="inventory-load").start()  # warm the 60 MB cache
    pw.log("web: Patchwarden", VERSION, "ready")


# ---------------------------------------------------------------- security

@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.scope["path"]   # not request.url: that is built from the Host header
    shut = await off(mobile.door, request) if mobile.outside(request) else None
    if shut:
        return shut
    if path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if request.headers.get("x-patchwarden") != "1" or (
                origin and urllib.parse.urlparse(origin).netloc != request.headers.get("host")):
            return JSONResponse({"error": "forbidden"}, 403)
        try:
            if int(request.headers.get("content-length") or 0) > 1_000_000 and not path.startswith("/api/agent/result/"):
                return JSONResponse({"error": "Ze grouss."}, 413)
        except ValueError:
            return JSONResponse({"error": "Ongëlteg Ufro."}, 400)
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    if mobile.outside(request):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    if path.startswith("/api/") and "cache-control" not in resp.headers:
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.exception_handler(HTTPException)
async def http_error(request, exc):
    body = dict(exc.detail) if isinstance(exc.detail, dict) else {"error": str(exc.detail)}
    if isinstance(body.get("error"), str) and body["error"] not in ("login", "role"):
        body["error"] = tr(body["error"], lang_of(request))
    return JSONResponse(body, exc.status_code)


async def body_json(request):
    try:
        b = await request.json()
    except Exception:
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    if not isinstance(b, dict):
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    return b


def who(request):
    u = getattr(request.state, "user", None)
    return u["username"] if u else None


viewer, approver, admin = auth.need("viewer"), auth.need("approver"), auth.need("admin")


def off(fn, *a, **k):
    """Run blocking engine code in a thread."""
    return asyncio.to_thread(fn, *a, **k)


# ---------------------------------------------------------------- auth routes

@app.get("/api/auth/config")
async def auth_config(request: Request):
    o = pw.conf().get("oidc") or {}
    return {"local": not mobile.outside(request), "oidc": {"enabled": bool(o.get("enabled") and o.get("issuer") and o.get("client_id")),
                                    "label": o.get("label") or "Mat Authentik aloggen"}}  # the page translates the default


@app.post("/api/auth/login")
async def login(request: Request):
    b = await body_json(request)
    u, err, need_totp = await off(auth.login_local, request, str(b.get("username", "")), str(b.get("password", "")),
                                  b.get("totp"))
    if err:
        db.audit(str(b.get("username", ""))[:100], auth.client_ip(request), "login.failed")
        return JSONResponse({"error": tr(err, lang_of(request)), "totp_required": need_totp}, 401)
    tok = auth.new_session(u["id"], request)
    resp = JSONResponse({"ok": True})
    auth.set_cookie(resp, request, tok)
    db.audit(u["username"], auth.client_ip(request), "login", {"auth": "local"})
    return resp


@app.get("/api/auth/oidc/start")
async def oidc_start(request: Request):
    url, cookie = await auth.idp(auth.oidc_start, request)
    resp = RedirectResponse(url, 302)
    auth.set_state(resp, request, cookie)
    return resp


_failures = collections.deque(maxlen=30)


def _few_failures():
    """At most 30 failed sign-ins per 10 minutes go into the audit log: it is kept for a year."""
    now = time.monotonic()
    if len(_failures) == 30 and now - _failures[0] < 600:
        return False
    _failures.append(now)
    return True


@app.get("/api/auth/oidc/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    resp = await _callback(request, code, state, error)
    if state and len(state) <= 200:   # one answer per sign-in
        auth.clear_state(resp, request, state)
    return resp


async def _callback(request, code, state, error):
    started = auth.pending(request, state)
    if not started:   # nobody in this browser asked for it: no log line and no audit row for strangers
        return RedirectResponse("/login?login_error=" + urllib.parse.quote(
            tr("Login ofgelaf. Probéier nach eng Kéier.", lang_of(request))), 302)
    from_app = started["app"]

    def failed(why):
        if from_app:
            return mobile.back_to_app(from_app, error=why)
        return RedirectResponse("/login?login_error=" + urllib.parse.quote(why), 302)
    if error:
        return failed(tr("OIDC-Feeler, kuck de Log.", lang_of(request)))
    try:
        u = await auth.idp(auth.oidc_callback, request, code, started)
    except HTTPException as e:
        why = e.detail.get("error") if isinstance(e.detail, dict) else str(e.detail)
        if _few_failures():
            db.audit(None, auth.client_ip(request), "login.failed", {"auth": "oidc", "why": why})
        return failed(tr(why, lang_of(request)))
    except Exception as e:
        pw.log("oidc", e)
        return failed(tr("OIDC-Feeler, kuck de Log.", lang_of(request)))
    if from_app:
        return await off(mobile.back_to_app, from_app, u)
    tok = auth.new_session(u["id"], request)
    resp = RedirectResponse("/", 302)
    auth.set_cookie(resp, request, tok)
    db.audit(u["username"], auth.client_ip(request), "login", {"auth": "oidc", "role": u["role"]})
    return resp


@app.post("/api/auth/logout")
async def logout(request: Request):
    u = auth.current_user(request)
    auth.drop_session(request)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE, path="/")
    if u:
        db.audit(u["username"], auth.client_ip(request), "logout")
    return resp


@app.get("/api/me")
async def me(u=Depends(viewer)):
    p = auth.public_user(u)
    return {k: p[k] for k in ("username", "display", "role", "auth", "totp")}


def _local(u):
    if u["auth"] != "local":
        raise HTTPException(400, {"error": "Dëse Kont gëtt iwwer OIDC verwalt."})


@app.post("/api/me/password")
async def me_password(request: Request, u=Depends(viewer)):
    _local(u)
    b = await body_json(request)
    if not auth.check_password(u["pw_hash"], str(b.get("old", ""))):
        raise HTTPException(400, {"error": "Dat aalt Passwuert stëmmt net."})
    prob = auth.password_problem(str(b.get("new", "")))
    if prob:
        raise HTTPException(400, {"error": prob})
    db.x("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(b["new"]), u["id"]))
    mobile.forget_phones(u["id"])
    # every other session of this user ends
    cur = request.cookies.get(auth.COOKIE, "")
    import hashlib
    db.x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (u["id"], hashlib.sha256(cur.encode()).hexdigest()))
    db.audit(u["username"], auth.client_ip(request), "password.changed")
    return {"ok": True}


@app.post("/api/me/totp/start")
async def totp_start(u=Depends(viewer)):
    _local(u)
    s = auth.totp_new_secret()
    db.x("UPDATE users SET totp_pending=? WHERE id=?", (s, u["id"]))
    return {"secret": s, "uri": auth.totp_uri(s, u["username"])}


@app.post("/api/me/totp/confirm")
async def totp_confirm(request: Request, u=Depends(viewer)):
    _local(u)
    b = await body_json(request)
    if not u["totp_pending"] or not auth.totp_ok(u["totp_pending"], b.get("code")):
        raise HTTPException(400, {"error": "De Code stëmmt net."})
    db.x("UPDATE users SET totp_secret=totp_pending, totp_pending=NULL WHERE id=?", (u["id"],))
    mobile.forget_phones(u["id"])
    db.audit(u["username"], auth.client_ip(request), "totp.enabled")
    return {"ok": True}


@app.post("/api/me/totp/disable")
async def totp_disable(request: Request, u=Depends(viewer)):
    _local(u)
    b = await body_json(request)
    if not auth.check_password(u["pw_hash"], str(b.get("password", ""))):
        raise HTTPException(400, {"error": "Passwuert falsch."})
    db.x("UPDATE users SET totp_secret=NULL, totp_pending=NULL WHERE id=?", (u["id"],))
    mobile.forget_phones(u["id"])
    db.audit(u["username"], auth.client_ip(request), "totp.disabled")
    return {"ok": True}


# ---------------------------------------------------------------- read routes

@app.get("/api/dashboard")
async def dashboard(request: Request, u=Depends(viewer)):
    d = await off(data.dashboard, RUN.waiting_items())
    lang = lang_of(request)
    for a in d.get("attention") or []:
        a["text"] = tr(a.get("text"), lang)
    return localize(d, lang)


@app.get("/api/items")
async def items(request: Request, status: str = "", u=Depends(viewer)):
    st = [s for s in status.split(",") if s] or None
    return localize(await off(data.items, st), lang_of(request))


@app.get("/api/items/{item_id}")
async def item(request: Request, item_id: str, u=Depends(viewer)):
    if auth.ROLES[u["role"]] >= auth.ROLES["approver"]:
        await off(pw.recheck_manual, {item_id})  # opening an update shows the buttons as soon as the robot can do it
    r = await off(data.item_detail, item_id)
    if not r:
        raise HTTPException(404, {"error": "Dësen Update gëtt et net méi."})
    return localize(r, lang_of(request))


@app.post("/api/items/act")
async def items_act(request: Request, u=Depends(approver)):
    b = await body_json(request)
    ok, text, changed, skipped = await off(act, b.get("action"), b.get("ids"), u["username"], b.get("until"),
                                           b.get("note"))
    db.audit(u["username"], auth.client_ip(request), "items." + str(b.get("action"))[:10],
             {"ids": (b.get("ids") or [])[:50], "changed": changed, "until": b.get("until")})
    if not ok:
        return JSONResponse({"error": tr(text, lang_of(request))}, 409)
    return {"ok": True, "changed": changed, "skipped": skipped, "text": tr(text, lang_of(request))}


@app.get("/api/inventory")
async def inventory(request: Request, kind: str = "", host: str = "", q: str = "", u=Depends(viewer)):
    return localize(await off(data.inventory_list, kind or None, host or None, q or None), lang_of(request))


@app.get("/api/inventory/{tid:path}")
async def inventory_target(request: Request, tid: str, u=Depends(viewer)):
    r = await off(data.inventory_target, urllib.parse.unquote(tid))
    if not r:
        raise HTTPException(404, {"error": "Onbekannt Zil."})
    return localize(r, lang_of(request))


@app.get("/api/vulns")
async def vulns(severity: str = "", fixable: int = 0, kev: int = 0, q: str = "", u=Depends(viewer)):
    return await off(data.vulns, severity, bool(fixable), bool(kev), q)


@app.get("/api/eol")
async def eol(u=Depends(viewer)):
    import feeds
    return await off(feeds.eol)


@app.get("/api/software")
async def software(name: str = "", version: str = "", u=Depends(viewer)):
    import software as sw
    if len(name.strip()) < 2:
        return []
    return await off(sw.find, name[:100], version[:50])


@app.get("/api/runs")
async def runs(request: Request, limit: int = 50, u=Depends(viewer)):
    return localize(await off(data.runs, max(1, min(limit, 500))), lang_of(request))


@app.get("/api/runs/{file}")
async def run(request: Request, file: str, u=Depends(viewer)):
    r = await off(data.run, file)
    if not r:
        raise HTTPException(404, {"error": "Onbekannte Laf."})
    return localize(r, lang_of(request))


@app.post("/api/scan")
async def scan(request: Request, u=Depends(approver)):
    if READONLY:
        return JSONResponse({"error": tr("Test-Modus: keen Scan.", lang_of(request))}, 409)
    if pw.LOCK.locked():
        return JSONResponse({"error": tr("Et leeft schonn eppes (Scan oder Update).", lang_of(request))}, 409)
    threading.Thread(target=pw.scan, daemon=True, name="scan").start()
    db.audit(u["username"], auth.client_ip(request), "scan")
    return {"ok": True}


@app.get("/api/events")
async def events(request: Request, lang: str = "", u=Depends(viewer)):
    lang = lang if lang in LANGS else lang_of(request)  # EventSource cannot send its own Accept-Language
    q = asyncio.Queue(maxsize=200)
    HUB.subs.add(q)

    async def gen():
        try:
            yield "retry: 3000\n\n"
            yield f"event: state\ndata: {json.dumps({'busy': pw.LOCK.locked(), 'scan_running': pw.SCANNING.is_set()})}\n\n"
            yield f"event: progress\ndata: {json.dumps(localize(progress_payload(), lang), ensure_ascii=False)}\n\n"
            while True:
                try:
                    ev, payload = await asyncio.wait_for(q.get(), 20)
                except asyncio.TimeoutError:
                    if await request.is_disconnected():
                        return
                    yield ": keep-alive\n\n"
                    continue
                if ev == "progress":
                    payload = localize(progress_payload(), lang)
                elif ev == "state":
                    payload = {"busy": pw.LOCK.locked(), "scan_running": pw.SCANNING.is_set()}
                yield f"event: {ev}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        finally:
            HUB.subs.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


# ---------------------------------------------------------------- backups

@app.get("/api/backups")
async def backups(target: str = "", u=Depends(viewer)):
    try:
        return await off(data.backups, target or None)
    except Exception as e:
        raise HTTPException(502, {"error": msg("RustFS: {e}", e=str(e)[:200])})


@app.post("/api/backups/verify")
async def backup_verify(request: Request, u=Depends(admin)):
    b = await body_json(request)
    prefix = str(b.get("prefix", ""))
    if not prefix or ".." in prefix or prefix.startswith("/"):
        raise HTTPException(400, {"error": "Ongëltege Backup."})
    db.audit(u["username"], auth.client_ip(request), "backup.verify", {"prefix": prefix})
    try:
        lines = await off(data.verify_backup, prefix)
    except Exception as e:
        raise HTTPException(502, {"error": msg("Préiwung feelgeschloen: {e}", e=str(e)[:300])})
    return {"ok": True, "text": "\n".join(tr(x, lang_of(request)) for x in lines)}


# ---------------------------------------------------------------- settings, users, audit, system (admin)

@app.get("/api/settings")
async def settings_get(u=Depends(admin)):
    return settings.get()


@app.put("/api/settings")
async def settings_put(request: Request, u=Depends(admin)):
    b = await body_json(request)
    r = await off(settings.put, b)
    safe = {k: (v if k != "oidc" else {kk: vv for kk, vv in v.items() if kk != "client_secret"}) for k, v in b.items()}
    db.audit(u["username"], auth.client_ip(request), "settings", safe)
    return r


@app.post("/api/settings/api-token")
async def new_token(request: Request, u=Depends(admin)):
    t = secrets.token_urlsafe(32)
    path = os.path.join(pw.DATA, "api.token")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(t)
    os.replace(path + ".tmp", path)
    db.audit(u["username"], auth.client_ip(request), "api.token.new")
    return {"token": t}


@app.post("/api/settings/test-target")
async def test_target(request: Request, u=Depends(admin)):
    """Try SSH with the host's settings; values sent by the page (not saved yet) win."""
    b = await body_json(request)
    addr = str(b.get("addr", ""))
    if not settings.ADDR.match(addr):
        raise HTTPException(400, {"error": "Ongëlteg Adress."})
    lang = lang_of(request)
    opts = settings._ssh_opts(b, addr)
    rc, out, err = await off(pw.ssh_probe, addr, "hostname; uptime", 25, **opts)
    if rc == 0 and out.strip():
        return {"ok": True, "text": out.strip()[:300]}
    h = pw.ssh_hosts_index().get(addr, {})
    port = int(opts.get("port") or h.get("port") or 22)
    if pw.HOSTKEY_ERR.search(err or ""):
        changed = "IDENTIFICATION HAS CHANGED" in (err or "").upper()
        text = "Den Host-Schlëssel huet geännert – kontrolléieren an nei ophuelen." if changed else \
            "Host-Schlëssel net bekannt – ophuelen."
        return {"ok": False, "text": tr(text, lang), "hostkey_unknown": True, "addr": h.get("addr") or addr,
                "port": port}
    if re.search(r"Permission denied", err or ""):
        return {"ok": False, "text": tr("Login refuséiert: de Schlëssel ass um Host net an authorized_keys.", lang)}
    return {"ok": False, "text": tr("Keng Äntwert iwwer SSH.", lang) + (f" ({err.strip()[:160]})" if err.strip() else "")}


# ---------------------------------------------------------------- SSH keys and host keys (admin)

def _no_readonly(request):
    if READONLY:
        raise HTTPException(409, {"error": "Test-Modus: näischt gëtt geännert."})


@app.get("/api/ssh/keys")
async def ssh_keys(u=Depends(admin)):
    return await off(sshkeys.list_keys)


@app.post("/api/ssh/keys")
async def ssh_key_add(request: Request, u=Depends(admin)):
    _no_readonly(request)
    b = await body_json(request)
    name = str(b.get("name", ""))
    if b.get("generate"):
        res = await off(sshkeys.generate, name, str(b.get("comment") or ""))
        how = "generate"
    else:
        res = await off(sshkeys.upload, name, b.get("private_key"))
        how = "upload"
    db.audit(u["username"], auth.client_ip(request), "ssh.key." + how, {"name": name, "fingerprint": res["fingerprint"]})
    return res


@app.delete("/api/ssh/keys/{name}")
async def ssh_key_delete(name: str, request: Request, u=Depends(admin)):
    _no_readonly(request)
    await off(sshkeys.delete, name)
    db.audit(u["username"], auth.client_ip(request), "ssh.key.delete", {"name": name})
    return {"ok": True}


@app.get("/api/ssh/hostkeys")
async def ssh_hostkeys(u=Depends(admin)):
    return await off(sshkeys.list_hostkeys)


@app.post("/api/ssh/hostkeys/scan")
async def ssh_hostkeys_scan(request: Request, u=Depends(admin)):
    _no_readonly(request)
    b = await body_json(request)
    return await off(sshkeys.scan, b.get("addr"), b.get("port", 22))


@app.post("/api/ssh/hostkeys/trust")
async def ssh_hostkeys_trust(request: Request, u=Depends(admin)):
    _no_readonly(request)
    b = await body_json(request)
    res = await off(sshkeys.trust, b.get("addr"), b.get("port", 22), b.get("keys"))
    db.audit(u["username"], auth.client_ip(request), "ssh.hostkey.trust", res)
    return res


@app.delete("/api/ssh/hostkeys")
async def ssh_hostkeys_delete(request: Request, u=Depends(admin)):
    _no_readonly(request)
    b = await body_json(request)
    res = await off(sshkeys.untrust, b.get("addr"), b.get("port", 22))
    db.audit(u["username"], auth.client_ip(request), "ssh.hostkey.delete", res)
    return res


@app.get("/api/users")
async def users(u=Depends(admin)):
    return [auth.public_user(x) for x in db.q("SELECT * FROM users ORDER BY username")]


def _admins_left(excluding):
    return db.one("SELECT COUNT(*) n FROM users WHERE role='admin' AND disabled=0 AND id<>?", (excluding,))["n"]


@app.post("/api/users")
async def user_add(request: Request, u=Depends(admin)):
    b = await body_json(request)
    name = str(b.get("username", "")).strip().lower()
    if not settings.NAME.match(name) or " " in name:
        raise HTTPException(400, {"error": "Benotzernumm: Buschtawen, Zuelen, . _ -"})
    role = b.get("role", "viewer")
    if role not in auth.ROLES:
        raise HTTPException(400, {"error": "Ongëlteg Roll."})
    prob = auth.password_problem(str(b.get("password", "")))
    if prob:
        raise HTTPException(400, {"error": prob})
    if db.one("SELECT 1 FROM users WHERE username=?", (name,)):
        raise HTTPException(409, {"error": "Dee Benotzer gëtt et schonn."})
    db.x("INSERT INTO users(username,display,role,auth,pw_hash,created) VALUES(?,?,?,?,?,?)",
         (name, str(b.get("display") or name)[:100], role, "local", auth.hash_password(b["password"]), pw.now()))
    db.audit(u["username"], auth.client_ip(request), "user.add", {"username": name, "role": role})
    return {"ok": True}


@app.patch("/api/users/{uid}")
async def user_edit(uid: int, request: Request, u=Depends(admin)):
    b = await body_json(request)
    t = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not t:
        raise HTTPException(404, {"error": "Onbekannte Benotzer."})
    sets, args, log = [], [], {}
    if "role" in b:
        if b["role"] not in auth.ROLES:
            raise HTTPException(400, {"error": "Ongëlteg Roll."})
        if t["role"] == "admin" and b["role"] != "admin" and not _admins_left(uid):
            raise HTTPException(409, {"error": "De leschten Admin kann net erofgestuft ginn."})
        sets.append("role=?"), args.append(b["role"])
        log["role"] = b["role"]
    if "disabled" in b:
        if b["disabled"] and t["role"] == "admin" and not _admins_left(uid):
            raise HTTPException(409, {"error": "De leschten Admin kann net gespaart ginn."})
        sets.append("disabled=?"), args.append(1 if b["disabled"] else 0)
        log["disabled"] = bool(b["disabled"])
    if "display" in b:
        sets.append("display=?"), args.append(str(b["display"])[:100])
    if "password" in b:
        if t["auth"] != "local":
            raise HTTPException(400, {"error": "OIDC-Konten hu keent Passwuert hei."})
        prob = auth.password_problem(str(b["password"]))
        if prob:
            raise HTTPException(400, {"error": prob})
        sets.append("pw_hash=?"), args.append(auth.hash_password(b["password"]))
        log["password"] = "reset"
    if sets:
        db.x(f"UPDATE users SET {', '.join(sets)} WHERE id=?", (*args, uid))
        if "password" in log:
            mobile.forget_phones(uid)
    if b.get("disabled") or "password" in b:
        db.x("DELETE FROM sessions WHERE user_id=?", (uid,))
    db.audit(u["username"], auth.client_ip(request), "user.edit", {"username": t["username"], **log})
    return {"ok": True}


@app.delete("/api/users/{uid}")
async def user_delete(uid: int, request: Request, u=Depends(admin)):
    t = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not t:
        raise HTTPException(404, {"error": "Onbekannte Benotzer."})
    if t["id"] == u["id"]:
        raise HTTPException(409, {"error": "Du kanns dech net selwer läschen."})
    if t["role"] == "admin" and not _admins_left(uid):
        raise HTTPException(409, {"error": "De leschten Admin kann net geläscht ginn."})
    db.x("DELETE FROM users WHERE id=?", (uid,))
    db.audit(u["username"], auth.client_ip(request), "user.delete", {"username": t["username"]})
    return {"ok": True}


@app.post("/api/users/{uid}/reset-totp")
async def user_reset_totp(uid: int, request: Request, u=Depends(admin)):
    t = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not t:
        raise HTTPException(404, {"error": "Onbekannte Benotzer."})
    db.x("UPDATE users SET totp_secret=NULL, totp_pending=NULL WHERE id=?", (uid,))
    mobile.forget_phones(uid)
    db.audit(u["username"], auth.client_ip(request), "user.totp.reset", {"username": t["username"]})
    return {"ok": True}


@app.get("/api/audit")
async def audit(limit: int = 200, q: str = "", u=Depends(admin)):
    limit = max(1, min(limit, 2000))
    if q:
        like = f"%{q}%"
        rows = db.q("SELECT at,user,ip,action,detail FROM audit WHERE user LIKE ? OR action LIKE ? OR detail LIKE ? "
                    "ORDER BY id DESC LIMIT ?", (like, like, like, limit))
    else:
        rows = db.q("SELECT at,user,ip,action,detail FROM audit ORDER BY id DESC LIMIT ?", (limit,))
    for r in rows:
        r["detail"] = _audit_detail(r["detail"])
        r["user"] = r["user"] or ""
        r["ip"] = r["ip"] or ""
    return rows


def _audit_detail(raw):
    """Stored as JSON; the page shows one line of text (docs/API.md: detail is a string)."""
    if not raw:
        return ""
    try:
        d = json.loads(raw)
    except ValueError:
        return str(raw)
    if isinstance(d, dict):
        parts = []
        for k, v in d.items():
            if v is None or v == [] or v == "":
                continue
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            elif isinstance(v, dict):
                v = json.dumps(v, ensure_ascii=False)
            parts.append(f"{k}: {v}")
        return " · ".join(parts)
    return d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)


_trivy_ver = {}


def _du(path):
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


@app.get("/api/system")
async def system(u=Depends(admin)):
    if "v" not in _trivy_ver:
        try:
            out = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=20).stdout
            _trivy_ver["v"] = out.split("\n")[0].replace("Version:", "").strip()
        except Exception:
            _trivy_ver["v"] = "?"
    st = pw.jload("state.json", {})
    names = {t.name for t in threading.enumerate()}
    try:
        inv_b = os.path.getsize(os.path.join(pw.DATA, "inventory.json"))
    except OSError:
        inv_b = 0
    return {"version": VERSION, "python": sys.version.split()[0], "trivy": _trivy_ver["v"], "trivy_db": st.get("db"),
            "data_bytes": await off(_du, pw.DATA), "inventory_bytes": inv_b, "uptime_s": int(time.time() - STARTED),
            "threads": {"scheduler": "scheduler" in names, "runner": "runner" in names,
                        "housekeeping": "housekeeping" in names},
            "log": list(pw.LOGBUF)[-300:]}


# ---------------------------------------------------------------- Hermes API (unchanged contract)

def legacy_ok(request):
    allowed = pw.conf().get("api_clients", [])
    if allowed and auth.client_ip(request) not in allowed:
        return False
    tok = pw.api_token()
    import hmac
    return bool(tok) and hmac.compare_digest(request.headers.get("authorization", ""), "Bearer " + tok)


async def legacy_get(request: Request, path):
    import overview as ov
    q = request.query_params
    if path == "/health":
        return JSONResponse({"ok": True, **pw.jload("state.json", {})})
    if path == "/report":
        if not (pw.conf().get("report") or {}).get("enabled", True):
            return PlainTextResponse("")
        return PlainTextResponse(await off(ov.overview, q.get("new") == "1", True))
    if path == "/alerts":
        import alerts
        return PlainTextResponse(await off(alerts.take))
    if path == "/list":
        return PlainTextResponse(await off(ov.overview))
    if path == "/detail":
        return PlainTextResponse(await off(ov.detail, (q.get("q") or "").strip() or "1"))
    if path == "/status":
        return PlainTextResponse(await off(pw.status_text))
    if path in ("/items", "/queue"):
        want = ("open", "queued") if path == "/items" else ("queued",)
        return JSONResponse([i for i in data.items_db()["items"].values() if i["status"] in want])
    if path == "/inventory":
        return FileResponse(os.path.join(pw.DATA, "inventory.json"), media_type="application/json")


async def legacy_post(request: Request, path):
    import overview as ov
    try:
        body = await request.json()
    except Exception:
        body = {}
    if path == "/decide":
        r = await off(ov.decide, body.get("approve"), body.get("reject"), body.get("without"))
        pw.emit("changed", {"what": "items"})
        db.audit("hermes", auth.client_ip(request), "hermes.decide", body)
        return PlainTextResponse(r)
    if path == "/scan":
        if READONLY:
            return PlainTextResponse("Test-Modus: keen Scan.", 409)
        threading.Thread(target=pw.scan, daemon=True).start()
        db.audit("hermes", auth.client_ip(request), "scan")
        return PlainTextResponse("Scan gestart.", 202)


# ---------------------------------------------------------------- page + fallback

def _static(path):
    full = os.path.realpath(os.path.join(WWW, path.lstrip("/")))
    if full.startswith(os.path.realpath(WWW) + os.sep) and os.path.isfile(full):
        cache = "public, max-age=31536000, immutable" if "/assets/" in full else "no-cache"
        return FileResponse(full, headers={"Cache-Control": cache})
    return None


@app.api_route("/{full:path}", methods=["GET", "HEAD", "POST"])
async def catch_all(request: Request, full: str):
    path = "/" + full
    is_bearer = request.headers.get("authorization", "").startswith("Bearer ")
    if is_bearer and (path in LEGACY_GET and request.method == "GET" or path in LEGACY_POST and request.method == "POST"):
        if not legacy_ok(request):
            return JSONResponse({"error": "forbidden"}, 403)
        return await (legacy_get(request, path) if request.method == "GET" else legacy_post(request, path))
    if path.startswith("/api/") or request.method == "POST":
        return JSONResponse({"error": "unknown"}, 404)
    f = _static(path)
    if f:
        return f
    index = os.path.join(WWW, "index.html")
    if os.path.isfile(index):
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
    return PlainTextResponse("Patchwarden: d'Web-Säit ass net gebaut (web/dist feelt).", 503)
