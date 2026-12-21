"""The door to the outside, for the web page away from home, the iPhone app and the agents; app sign-in, devices, push.

Door: when `app.public_url` is configured, the server listens on a second port (PW_APP_PORT, 8081). The reverse proxy
points there and nowhere else. On that port only the paths in PUBLIC exist, and only for a signed-in phone or a browser
session of the identity provider: no local login, no settings, SSH keys, users, audit, /mcp or chat-agent API. Out there
nobody is more than an approver, so a stolen session does not lead to the keys of the servers. It is decided by the port
the request came in on, not by a header that somebody could send.

Sign-in: the app opens /api/app/login in the system browser. Outside that leads to the identity provider; inside the house
to the normal sign-in of the web page (local users too) and a button "connect this phone". Then a one-time code goes to
the app (patchwarden://auth). The code is bound to a secret that never leaves the app (PKCE), so whoever catches
the address holds nothing. The app trades it for its own token, stored here as a hash.
A phone can never do more than an approver, and signs in again after 14 idle days or 30 days in any case, so that
somebody who loses the group at the identity provider also loses the app.
"""
import asyncio
import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

import patchwarden as pw

from . import auth, db
from .i18n import lang_of, localize, tr

router = APIRouter()
PORT = int(os.environ.get("PW_APP_PORT", "8081"))
PREFIX = "pwapp_"
IDLE_DAYS, MAX_DAYS = 14, 30
AGENT = re.compile(r"/api/agent/(poll|step|result/[0-9a-f]{16})")   # agents bring their own token (agents_api.py)
NO_TOKEN = {("GET", "/api/auth/config"), ("GET", "/api/auth/oidc/start"), ("POST", "/api/auth/logout"),
            ("GET", "/api/app/login"), ("GET", "/api/auth/oidc/callback"), ("POST", "/api/app/token")}
PUBLIC = [(m, re.compile(p)) for m, p in (
    ("GET", r"/api/(me|dashboard|items|inventory|vulns|software|eol|runs|alerts|events|backups)"),
    ("GET", r"/api/(items|runs)/[\w-]{1,64}"), ("GET", r"/api/inventory/.{1,200}"),
    ("POST", r"/api/(items/act|scan|app/push|app/logout)"))]


def conf():
    return pw.conf().get("app") or {}


def public_url():
    u = str(conf().get("public_url") or "").rstrip("/")
    return u if u.startswith("https://") else ""


def outside(request):
    """Decided by the socket alone. Never by the config: it can change while the port stays open. Unknown = outside."""
    s = request.scope.get("server")
    return not s or s[1] == PORT


def door(request):
    """None = may pass, otherwise the answer. Called for every request before anything else."""
    if not outside(request):
        return None
    url = public_url()
    if not url:
        return JSONResponse({"error": "closed"}, 503)
    if request.headers.get("host", "").lower() != urllib.parse.urlparse(url).netloc.lower():
        return JSONResponse({"error": "unknown"}, 404)
    # the path the router uses; request.url is put together with the Host header, which the caller chooses
    call = (request.method, request.scope["path"])
    if call in NO_TOKEN or call[0] == "POST" and AGENT.fullmatch(call[1]):
        return None
    # the page itself: files without secrets. A Bearer token means the chat-agent API, which stays inside.
    if call[0] in ("GET", "HEAD") and not re.match(r"/+(api|mcp)(/|$)", call[1]) and "authorization" not in request.headers:
        return None
    if not any(call[0] == m and p.fullmatch(call[1]) for m, p in PUBLIC):
        return JSONResponse({"error": "unknown"}, 404)
    if not auth.current_user(request):
        return JSONResponse({"error": "login"}, 401)
    return None


# ---------------------------------------------------------------- sign-in

def _hash(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _ago(days):
    return (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")


def device_user(request):
    """The user a phone acts for (role at most approver), or None."""
    h = request.headers.get("authorization", "")
    if not h.startswith("Bearer " + PREFIX):
        return None
    d = db.one("SELECT u.*, d.id AS device, d.last_used AS seen FROM app_devices d JOIN users u ON u.id=d.user_id "
               "WHERE d.token_hash=? AND d.created>? AND d.last_used>?", (_hash(h[7:].strip()), _ago(MAX_DAYS), _ago(IDLE_DAYS)))
    if not d or d["disabled"] or outside(request) and d["auth"] != "oidc":   # local accounts work inside only
        return None
    if d.pop("seen")[:15] != pw.now()[:15]:   # at most one write every ten minutes
        db.x("UPDATE app_devices SET last_used=? WHERE id=?", (pw.now(), d["device"]))
    return capped(d)


def forget_phones(user_id):
    """After a new password or second factor every phone signs in again."""
    db.x("DELETE FROM app_devices WHERE user_id=?", (user_id,))


def capped(user):
    if user["role"] == "admin":
        user["role"] = "approver"
    return user


def _check(challenge, state):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge) or not re.fullmatch(r"[A-Za-z0-9_-]{8,100}", state):
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})


@router.get("/api/app/login")
async def app_login(request: Request, challenge: str = "", state: str = "", via: str = ""):
    _check(challenge, state)
    if not outside(request) and via != "oidc":
        return RedirectResponse("/app-connect?" + urllib.parse.urlencode({"challenge": challenge, "state": state}), 302)
    url, cookie = await auth.idp(auth.oidc_start, request, {"challenge": challenge, "state": state})
    resp = RedirectResponse(url, 302)
    auth.set_state(resp, request, cookie)
    return resp


@router.post("/api/app/grant")
async def app_grant(request: Request, u=Depends(auth.need("viewer"))):
    """The button "connect this phone" on the web page (inside only: not in PUBLIC). A phone cannot connect another one."""
    b = await _body(request)
    app = {"challenge": str(b.get("challenge") or ""), "state": str(b.get("state") or "")}
    _check(**app)
    if u.get("device"):
        raise HTTPException(403, {"error": "role"})
    return {"url": await asyncio.to_thread(app_url, app, u)}


def back_to_app(app, user=None, error=None):
    return RedirectResponse(app_url(app, user, error), 302)


def app_url(app, user=None, error=None):
    """Where the identity provider's answer ends for a sign-in that the app started."""
    q = {"state": app["state"]}
    if user:
        code = secrets.token_urlsafe(32)
        db.x("DELETE FROM app_codes WHERE expires<?", (time.time(),))
        db.x("INSERT INTO app_codes(code_hash,challenge,user_id,expires) VALUES(?,?,?,?)",
             (_hash(code), app["challenge"], user["id"], time.time() + 120))
        q["code"] = code
    else:
        q["error"] = str(error)[:200]
    return "patchwarden://auth?" + urllib.parse.urlencode(q)


def _trade(ip, code, verifier, name):
    # no throttle: outside everybody has the address of the proxy, so it would only lock the owner out; the code has 256
    # bits, lives two minutes and is gone after one try
    r = db.one("SELECT * FROM app_codes WHERE code_hash=?", (_hash(code),))
    # one try per code: right or wrong, it is gone (rowcount decides when two requests race)
    gone = db.x("DELETE FROM app_codes WHERE code_hash=?", (_hash(code),))[1]
    want = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    if not r or not gone or r["expires"] < time.time() or not secrets.compare_digest(want, r["challenge"]):
        raise HTTPException(401, {"error": "Login ofgelaf. Probéier nach eng Kéier."})
    tok = PREFIX + secrets.token_urlsafe(32)
    db.x("INSERT INTO app_devices(user_id,name,token_hash,created,last_used) VALUES(?,?,?,?,?)",
         (r["user_id"], name, _hash(tok), pw.now(), pw.now()))
    u = db.one("SELECT username FROM users WHERE id=?", (r["user_id"],))
    db.audit(u["username"], ip, "app.login", {"device": name})
    return {"token": tok}


async def _body(request):
    try:
        b = await request.json()
    except ValueError:
        b = None
    if not isinstance(b, dict):
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    return b


@router.post("/api/app/token")
async def app_token(request: Request):
    b = await _body(request)
    name = "".join(c for c in str(b.get("device") or "iPhone") if c.isprintable())[:60]
    try:
        return await asyncio.to_thread(_trade, auth.client_ip(request), str(b.get("code") or "")[:200],
                                       str(b.get("verifier") or "")[:200], name)
    except HTTPException as e:
        e.detail["error"] = tr(e.detail["error"], lang_of(request))
        raise


viewer = auth.need("viewer")
admin = auth.need("admin")


@router.post("/api/app/logout")
async def app_logout(request: Request, u=Depends(viewer)):
    if u.get("device"):
        db.x("DELETE FROM app_devices WHERE id=?", (u["device"],))
        db.audit(u["username"], auth.client_ip(request), "app.logout")
    return {"ok": True}


@router.post("/api/app/push")
async def app_push(request: Request, u=Depends(viewer)):
    """The address Apple gave this phone; empty = no notifications."""
    b = await _body(request)
    tok = str(b.get("token") or "")
    if not u.get("device") or not re.fullmatch(r"([0-9a-f]{64,200})?", tok):
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    if tok:
        db.x("UPDATE app_devices SET apns=NULL WHERE apns=? AND id<>?", (tok, u["device"]))
    db.x("UPDATE app_devices SET apns=?, sandbox=? WHERE id=?", (tok or None, int(bool(b.get("sandbox"))), u["device"]))
    return {"ok": True, "configured": bool(apns_conf())}


@router.get("/api/app/devices")
async def devices(u=Depends(admin)):
    return db.q("SELECT d.id, d.name, u.username, d.created, d.last_used, d.apns IS NOT NULL AS push FROM app_devices d "
                "JOIN users u ON u.id=d.user_id WHERE d.created>? AND d.last_used>? ORDER BY d.last_used DESC",
                (_ago(MAX_DAYS), _ago(IDLE_DAYS)))


@router.delete("/api/app/devices/{did}")
async def device_delete(request: Request, did: int, u=Depends(admin)):
    row = db.one("SELECT name FROM app_devices WHERE id=?", (did,))
    if row:
        db.x("DELETE FROM app_devices WHERE id=?", (did,))
        db.audit(u["username"], auth.client_ip(request), "app.device.delete", row)
    return {"ok": True}


# ---------------------------------------------------------------- alerts + push (APNs)

@router.get("/api/alerts")
async def alert_list(request: Request, u=Depends(viewer)):
    return localize(db.q("SELECT id, at, title, text AS why FROM alert_log ORDER BY id DESC LIMIT 100"), lang_of(request))


def on_event(event, payload):
    """Engine listener. The night run must not wait for Apple."""
    if event == "alert":
        threading.Thread(target=_announce, args=(payload,), daemon=True, name="push").start()


def _announce(a):
    try:
        db.x("INSERT INTO alert_log(at,title,text) VALUES(?,?,?)", (pw.now(), a["title"], a["text"]))
        db.x("DELETE FROM alert_log WHERE id <= (SELECT max(id) FROM alert_log) - 500")
    except Exception as e:   # disk full: the push is the only thing that still gets out
        pw.log("alert log", e)
    try:
        send(a["title"], a["short"], quiet=a["quiet"] and not 7 <= dt.datetime.now().hour < 22)
    except Exception as e:
        pw.log("push", type(e).__name__, e)


def apns_conf():
    c = conf().get("apns") or {}
    path = os.path.join(pw.SECRETS, "apns.p8")
    return {**c, "path": path} if c.get("key_id") and c.get("team_id") and os.path.isfile(path) else None


_jwt = {"at": 0, "tok": ""}


def _bearer(c):
    if time.time() - _jwt["at"] > 45 * 60:   # Apple: not older than 60 minutes, not newer than 20
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")  # noqa: E731
        with open(c["path"], "rb") as f:
            key = serialization.load_pem_private_key(f.read(), None)
        head = b64(json.dumps({"alg": "ES256", "kid": c["key_id"]}).encode()) + b"." + b64(
            json.dumps({"iss": c["team_id"], "iat": int(time.time())}).encode())
        r, s = utils.decode_dss_signature(key.sign(head, ec.ECDSA(hashes.SHA256())))
        _jwt.update(at=time.time(), tok=(head + b"." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))).decode())
    return _jwt["tok"]


def send(title, text, quiet=False):
    """To every phone that wants notifications. Returns how many Apple accepted."""
    c = apns_conf()
    phones = db.q("SELECT id, apns, sandbox FROM app_devices WHERE apns IS NOT NULL AND created>? AND last_used>?",
                  (_ago(MAX_DAYS), _ago(IDLE_DAYS)))
    if not c or not phones:
        return 0
    import httpx
    aps = {"alert": {"title": title, "body": text}, "interruption-level": "passive" if quiet else "active"}
    if not quiet:
        aps["sound"] = "default"
    ok = 0
    with httpx.Client(http2=True, timeout=20) as h:
        for p in phones:
            host = "api.sandbox.push.apple.com" if p["sandbox"] else "api.push.apple.com"
            r = h.post(f"https://{host}/3/device/{p['apns']}", json={"aps": aps, "open": "alerts"}, headers={
                "authorization": "bearer " + _bearer(c), "apns-topic": c.get("topic") or "lu.racoon.patchwarden",
                "apns-push-type": "alert", "apns-priority": "5" if quiet else "10",
                "apns-expiration": str(int(time.time()) + 86400)})
            ok += r.status_code == 200
            if r.status_code == 410 or r.status_code == 400 and "BadDeviceToken" in r.text:
                db.x("UPDATE app_devices SET apns=NULL WHERE id=? AND apns=?", (p["id"], p["apns"]))
            elif r.status_code != 200:
                pw.log("push", r.status_code, r.text[:200])
    return ok
