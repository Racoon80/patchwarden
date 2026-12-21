"""Login: local users (scrypt + optional TOTP) and OIDC (Authentik), sessions in SQLite, roles.

Roles: viewer < approver < admin. A session cookie holds a random token; the database keeps only its SHA-256.
"""
import asyncio
import base64
import concurrent.futures
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
import urllib.parse
import urllib.request

from fastapi import HTTPException, Request

import patchwarden as pw

from . import db

COOKIE = "pw_session"
ROLES = {"viewer": 1, "approver": 2, "admin": 3}
_fails = {}           # key (ip or username) -> [timestamps]
_flock = threading.Lock()


# ---------------------------------------------------------------- passwords + TOTP

def hash_password(password):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 2**20).hex()
    return f"scrypt${salt.hex()}${h}"


def check_password(stored, password):
    try:
        kind, salt, h = (stored or "").split("$")
    except ValueError:
        return False
    if kind != "scrypt":
        return False
    got = hashlib.scrypt(password[:200].encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                         maxmem=64 * 2**20).hex()
    return hmac.compare_digest(got, h)


def password_problem(p):
    if len(p) < 12:
        return "D'Passwuert muss op d'mannst 12 Zeechen hunn."
    if len(p) > 200:
        return "D'Passwuert ass ze laang."
    return None


def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_at(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def totp_ok(secret, code):
    code = "".join(c for c in str(code or "") if c.isdigit())
    if len(code) != 6 or not secret:
        return False
    c = int(time.time()) // 30
    return any(hmac.compare_digest(totp_at(secret, c + d), code) for d in (-1, 0, 1))


def totp_uri(secret, username):
    label = urllib.parse.quote(f"Patchwarden:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=Patchwarden&digits=6&period=30"


# ---------------------------------------------------------------- brute force

def throttled(*keys):
    """True when one of the keys had 8 failures in the last 5 minutes."""
    t = time.time()
    with _flock:
        for k in keys:
            _fails[k] = [x for x in _fails.get(k, []) if x > t - 300]
            if len(_fails[k]) >= 8:
                return True
    return False


def failed(*keys):
    with _flock:
        for k in keys:
            _fails.setdefault(k, []).append(time.time())


def cleared(*keys):
    with _flock:
        for k in keys:
            _fails.pop(k, None)


# ---------------------------------------------------------------- sessions

def session_hours():
    return int((pw.conf().get("web") or {}).get("session_hours") or 12)


def new_session(user_id, request):
    tok = secrets.token_urlsafe(32)
    exp = (dt.datetime.now() + dt.timedelta(hours=session_hours())).isoformat(timespec="seconds")
    db.x("INSERT INTO sessions(token_hash,user_id,created,expires,ip,ua) VALUES(?,?,?,?,?,?)",
         (hashlib.sha256(tok.encode()).hexdigest(), user_id, pw.now(), exp, client_ip(request),
          (request.headers.get("user-agent") or "")[:200]))
    db.x("UPDATE users SET last_login=? WHERE id=?", (pw.now(), user_id))
    return tok


def set_cookie(response, request, tok):
    from . import mobile
    secure = mobile.outside(request) or request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https"
    response.set_cookie(COOKIE, tok, max_age=session_hours() * 3600, httponly=True, samesite="strict",
                        secure=secure, path="/")


def drop_session(request):
    tok = request.cookies.get(COOKIE)
    if tok:
        db.x("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),))


def client_ip(request):
    return request.client.host if request.client else "?"


def current_user(request):
    if os.environ.get("PW_READONLY") == "1" and os.environ.get("PW_DEV_AUTOLOGIN"):
        # local UI tests only (read-only mode): act as this user without a login
        return db.one("SELECT * FROM users WHERE username=?", (os.environ["PW_DEV_AUTOLOGIN"],))
    from . import mobile
    if request.headers.get("authorization", "").startswith("Bearer " + mobile.PREFIX):
        return mobile.device_user(request)
    tok = request.cookies.get(COOKIE)
    if not tok:
        return None
    row = db.one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",
                 (hashlib.sha256(tok.encode()).hexdigest(), pw.now()))
    if not row or row["disabled"]:
        return None
    if mobile.outside(request):
        return mobile.capped(row) if row["auth"] == "oidc" else None
    return row


def need(role):
    """FastAPI dependency: the logged-in user with at least this role."""
    def dep(request: Request):
        u = current_user(request)
        if not u:
            raise HTTPException(401, {"error": "login"})
        if ROLES[u["role"]] < ROLES[role]:
            raise HTTPException(403, {"error": "role"})
        request.state.user = u
        return u
    return dep


def public_user(u):
    return {"id": u["id"], "username": u["username"], "display": u["display"] or u["username"], "role": u["role"],
            "auth": u["auth"], "totp": bool(u["totp_secret"]), "disabled": bool(u["disabled"]),
            "last_login": u["last_login"], "created": u["created"]}


def login_local(request, username, password, totp):
    """(user, error, totp_required)"""
    ip = client_ip(request)
    uname = (username or "").strip().lower()[:100]
    if throttled("ip:" + ip, "user:" + uname):
        return None, "Ze vill falsch Versich. Waart 5 Minutten.", False
    u = db.one("SELECT * FROM users WHERE username=? AND auth='local'", (uname,))
    if not u or u["disabled"] or not check_password(u["pw_hash"], password or ""):
        failed("ip:" + ip, "user:" + uname)
        time.sleep(1)
        return None, "Benotzer oder Passwuert falsch.", False
    if u["totp_secret"]:
        if not totp:
            return None, "Code vun der Authenticator-App aginn.", True
        if not totp_ok(u["totp_secret"], totp):
            failed("ip:" + ip, "user:" + uname)
            time.sleep(1)
            return None, "De Code stëmmt net.", True
    cleared("ip:" + ip, "user:" + uname)
    return u, None, False


# ---------------------------------------------------------------- OIDC (authorization code + PKCE)

def secrets_load():
    return pw.jload("secrets.json", {})


def secrets_save(d):
    path = os.path.join(pw.DATA, "secrets.json")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(path + ".tmp", path)


def oidc_conf():
    o = dict(pw.conf().get("oidc") or {})
    o["client_secret"] = secrets_load().get("oidc_client_secret")
    return o


_disco = {}
_disco_lock = threading.Lock()
_POOL = concurrent.futures.ThreadPoolExecutor(4, "idp")   # a slow identity provider must not take the other threads
_waiting = [0]


async def idp(fn, *a):
    """Run something that talks to the identity provider: at most 4 at a time and 40 in the queue."""
    if _waiting[0] >= 40:
        raise HTTPException(503, {"error": "Ze vill Umeldungen op eemol. Probéier nach eng Kéier."})
    _waiting[0] += 1
    try:
        return await asyncio.get_running_loop().run_in_executor(_POOL, fn, *a)
    finally:
        _waiting[0] -= 1


def _http_json(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": pw.UA, "Accept": "application/json",
                                                           **(headers or {})})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read(2 * 2**20))


def discovery(issuer):
    with _disco_lock:
        d = _disco.get(issuer)
        if not d or d[0] < time.time():
            try:
                d = (time.time() + 3600, _http_json(issuer.rstrip("/") + "/.well-known/openid-configuration"))
            except Exception as e:
                pw.log("oidc discovery", e)
                d = (time.time() + 20, None)   # not again for every request while it is down
            _disco[issuer] = d
    if not d[1]:
        raise HTTPException(503, {"error": "OIDC-Feeler, kuck de Log."})
    return d[1]


# A sign-in that has begun is kept by the browser, not here: a signed cookie. So strangers cannot fill a table, and an
# answer only counts in the browser that asked for it.
_STATE_KEY = secrets.token_bytes(32)   # a restart ends sign-ins that are under way


def _sign_state(d):
    raw = base64.urlsafe_b64encode(json.dumps(d).encode()).decode()
    return raw + "." + hmac.new(_STATE_KEY, raw.encode(), hashlib.sha256).hexdigest()


def _secure(request):
    from . import mobile
    return mobile.outside(request) or request.url.scheme == "https"


def _state_name(request, state):
    # __Host-: no other host of the domain can plant one
    return ("__Host-" if _secure(request) else "") + "pw_oidc_" + hashlib.sha256(state.encode()).hexdigest()[:12]


def set_state(resp, request, cookie):
    resp.set_cookie(cookie[0], cookie[1], max_age=600, httponly=True, samesite="lax", path="/", secure=_secure(request))


def clear_state(resp, request, state):
    resp.delete_cookie(_state_name(request, state), path="/", secure=_secure(request), httponly=True, samesite="lax")


def pending(request, state):
    """What this browser started with this state, or None."""
    if not state or len(state) > 200:
        return None
    raw, _, sig = (request.cookies.get(_state_name(request, state)) or "").partition(".")
    if not hmac.compare_digest(sig.encode(), hmac.new(_STATE_KEY, raw.encode(), hashlib.sha256).hexdigest().encode()):
        return None
    d = json.loads(base64.urlsafe_b64decode(raw))
    from . import mobile
    return d if d["state"] == state and d["outside"] == mobile.outside(request) and d["at"] > time.time() - 600 else None


def redirect_uri(request):
    from . import mobile
    if mobile.outside(request):
        return mobile.public_url() + "/api/auth/oidc/callback"
    base = ((pw.conf().get("web") or {}).get("public_url") or "").rstrip("/")
    if not base:
        base = f"{request.url.scheme}://{request.headers.get('host')}"
    return base + "/api/auth/oidc/callback"


def oidc_start(request, app=None):
    """app = sign-in started by the iPhone app (mobile.py): {challenge, state}"""
    o = oidc_conf()
    if not o.get("enabled") or not o.get("issuer") or not o.get("client_id"):
        raise HTTPException(404, {"error": "OIDC ass net agestallt."})
    doc = discovery(o["issuer"])
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode({"response_type": "code", "client_id": o["client_id"],
                                "redirect_uri": redirect_uri(request), "scope": "openid profile email groups",
                                "state": state, "nonce": nonce, "code_challenge": challenge,
                                "code_challenge_method": "S256"})
    from . import mobile
    keep = {"state": state, "verifier": verifier, "nonce": nonce, "at": time.time(), "app": app,
            "outside": mobile.outside(request)}
    return doc["authorization_endpoint"] + "?" + q, (_state_name(request, state), _sign_state(keep))


def _claims_from_id_token(tok):
    """Only used for the nonce: the token comes straight from the token endpoint over TLS (OIDC Core 3.1.3.7)."""
    try:
        part = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


def oidc_callback(request, code, p):
    """Returns the user row or raises HTTPException."""
    o = oidc_conf()
    if not p or not code:
        raise HTTPException(400, {"error": "Login ofgelaf. Probéier nach eng Kéier."})
    doc = discovery(o["issuer"])
    body = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code,
                                   "redirect_uri": redirect_uri(request), "code_verifier": p["verifier"],
                                   "client_id": o["client_id"], "client_secret": o.get("client_secret") or ""}).encode()
    tok = _http_json(doc["token_endpoint"], body, {"Content-Type": "application/x-www-form-urlencoded"})
    idc = _claims_from_id_token(tok.get("id_token", ""))
    aud = idc.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if idc.get("nonce") != p["nonce"] or o["client_id"] not in auds or idc.get("exp", 0) < time.time() - 60 \
            or str(idc.get("iss", "")).rstrip("/") != str(doc.get("issuer", "")).rstrip("/"):
        raise HTTPException(400, {"error": "OIDC-Äntwert stëmmt net (nonce/aud)."})
    info = _http_json(doc["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"]})
    sub = info.get("sub") or idc.get("sub")
    if not sub:
        raise HTTPException(400, {"error": "OIDC huet keen 'sub' geschéckt."})
    claim = o.get("role_claim") or "groups"
    groups = info.get(claim) or idc.get(claim) or []
    if isinstance(groups, str):
        groups = [groups]
    role = None
    for g, r in (o.get("role_map") or {}).items():
        if g in groups and r in ROLES and (role is None or ROLES[r] > ROLES[role]):
            role = r
    role = role or o.get("default_role") or None
    if role not in ROLES:
        raise HTTPException(403, {"error": "Däi Kont huet keen Zougang zum Patchwarden."})
    uname = (info.get("preferred_username") or info.get("email") or sub)[:100].lower()
    display = info.get("name") or uname
    u = db.one("SELECT * FROM users WHERE oidc_sub=?", (sub,))
    if not u:
        if db.one("SELECT 1 FROM users WHERE username=?", (uname,)):
            uname = f"{uname}@oidc"
        db.x("INSERT INTO users(username,display,role,auth,oidc_sub,created) VALUES(?,?,?,?,?,?)",
             (uname, display, role, "oidc", sub, pw.now()))
        u = db.one("SELECT * FROM users WHERE oidc_sub=?", (sub,))
    else:
        db.x("UPDATE users SET role=?, display=? WHERE id=?", (role, display, u["id"]))  # groups decide every time
        u = db.one("SELECT * FROM users WHERE id=?", (u["id"],))
    if u["disabled"]:
        raise HTTPException(403, {"error": "Dëse Kont ass gespaart."})
    return u


# ---------------------------------------------------------------- first start

def V1_USER():
    return str(pw.conf().get("v1_admin_user") or "admin")


def migrate_v1():
    """The v1 page had one password (web-auth.json): it becomes the admin user (config `v1_admin_user`, default
    'admin')."""
    if db.one("SELECT 1 FROM users LIMIT 1"):
        return
    a = pw.jload("web-auth.json", None)
    if a and a.get("salt") and a.get("hash"):
        db.x("INSERT INTO users(username,display,role,auth,pw_hash,created) VALUES(?,?,?,?,?,?)",
             (V1_USER(), V1_USER(), "admin", "local", f"scrypt${a['salt']}${a['hash']}", pw.now()))
        pw.log(f"auth: v1 password moved to admin user '{V1_USER()}'")


def create_user_cli(username, role):
    import getpass
    import sys
    p = getpass.getpass("Password (at least 12 characters): ")
    if password_problem(p):
        sys.exit(password_problem(p))
    if p != getpass.getpass("Again: "):
        sys.exit("Not the same.")
    u = db.one("SELECT id FROM users WHERE username=?", (username.lower(),))
    if u:
        db.x("UPDATE users SET pw_hash=?, role=?, disabled=0 WHERE id=?", (hash_password(p), role, u["id"]))
    else:
        db.x("INSERT INTO users(username,display,role,auth,pw_hash,created) VALUES(?,?,?,?,?,?)",
             (username.lower(), username, role, "local", hash_password(p), pw.now()))
    db.audit("cli", "local", "user.set", {"username": username, "role": role})
    print("Gespäichert.")
