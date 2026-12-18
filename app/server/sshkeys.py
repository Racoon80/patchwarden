"""SSH keys and trusted host keys, managed from the web page (Settings -> SSH).

Keys live in /data/ssh/keys/<name> (600, folder 700) with <name>.pub next to them; /data/ssh/keys.json holds
name, type, fingerprint, comment, created and source. The mounted /secrets/id_ed25519 is shown read-only as
"default". Private key material is never returned by any function here.

Trusted host keys: /data/ssh/known_hosts (managed here) plus /secrets/known_hosts (read-only). Scanning a host
saves nothing; only "trust" writes, so a key is never accepted blindly.
"""
import json
import os
import re
import subprocess
import tempfile

from fastapi import HTTPException

import patchwarden as pw

from .i18n import msg

META = os.path.join(pw.SSH_DIR, "keys.json")
MAX_KEY_BYTES = 16 * 1024
HOST = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
KEYLINE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|"
                     r"sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{20,8192}$")


def _bad(text, code=400):
    raise HTTPException(code, {"error": text})


def _ensure_dirs():
    os.makedirs(pw.SSH_KEYS_DIR, mode=0o700, exist_ok=True)
    os.chmod(pw.SSH_DIR, 0o700)
    os.chmod(pw.SSH_KEYS_DIR, 0o700)


def _meta():
    return pw.jload(META, {}) or {}


def _save_meta(m):
    _ensure_dirs()
    tmp = META + ".tmp"
    with open(tmp, "w") as f:
        json.dump(m, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, META)


def _fingerprint(path):
    """(bits, 'SHA256:…', comment, type) of a public or private key file."""
    p = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", path], capture_output=True, text=True, timeout=15)
    if p.returncode != 0 or not p.stdout.strip():
        return None
    first = p.stdout.strip().splitlines()[0].split()
    ktype = first[-1].strip("()") if first[-1].startswith("(") else ""
    return {"bits": first[0], "fingerprint": first[1], "comment": " ".join(first[2:-1]), "type": ktype}


def _fp_lines(lines):
    """Fingerprints of known_hosts / keyscan lines, in the same order (None where a line is not a key)."""
    out = []
    for line in lines:
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as f:
            f.write(line + "\n")
            path = f.name
        try:
            out.append(_fingerprint(path))
        finally:
            os.unlink(path)
    return out


def _used_by(name):
    return sorted({h["name"] for h in pw.ssh_hosts_index().values() if (h.get("key") or "default") == name})


def exists(name):
    if name in ("", None, "default"):
        return True
    return bool(pw.KEY_NAME.match(name)) and os.path.isfile(pw.key_path(name))


def list_keys():
    keys = []
    if os.path.isfile(pw.SSH_KEY):
        pub = pw.SSH_KEY + ".pub"
        fp = _fingerprint(pub if os.path.isfile(pub) else pw.SSH_KEY) or {}
        keys.append({"name": "default", "type": fp.get("type", ""), "fingerprint": fp.get("fingerprint", ""),
                     "comment": fp.get("comment", ""), "created": None, "source": "secrets", "readonly": True,
                     "public_key": _read_pub(pub), "used_by": _used_by("default")})
    for name, m in sorted(_meta().items()):
        if not os.path.isfile(pw.key_path(name)):
            continue
        keys.append({"name": name, "type": m.get("type", ""), "fingerprint": m.get("fingerprint", ""),
                     "comment": m.get("comment", ""), "created": m.get("created"), "source": m.get("source", ""),
                     "readonly": False, "public_key": _read_pub(pw.key_path(name) + ".pub"), "used_by": _used_by(name)})
    return keys


def _read_pub(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _check_new_name(name):
    if not isinstance(name, str) or not pw.KEY_NAME.match(name):
        _bad("Numm: kleng Buschtawen, Zuelen, - an _ (max. 40).")
    if name == "default" or name in _meta() or os.path.exists(pw.key_path(name)):
        _bad(msg("De Schlëssel „{name}“ gëtt et schonn.", name=name), 409)


def generate(name, comment=""):
    _check_new_name(name)
    _ensure_dirs()
    comment = re.sub(r"[^A-Za-z0-9@._ -]", "", str(comment or f"patchwarden-{name}"))[:80]
    path = pw.key_path(name)
    p = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path],
                       capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        _bad("Schlëssel konnt net gemaach ginn.", 500)
    return _register(name, "generated")


def upload(name, private_key):
    _check_new_name(name)
    if not isinstance(private_key, str) or not private_key.strip():
        _bad("Kee Schlëssel aginn.")
    data = private_key.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
    if len(data.encode()) > MAX_KEY_BYTES:
        _bad("De Schlëssel ass ze grouss (max. 16 KB).")
    if "PRIVATE KEY" not in data:
        _bad("Dat ass kee private Schlëssel.")
    _ensure_dirs()
    path = pw.key_path(name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    # -P "" : an encrypted key fails here instead of asking for a passphrase
    p = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], capture_output=True, text=True, timeout=15)
    if p.returncode != 0:
        os.unlink(path)
        if re.search(r"passphrase|incorrect|bad decrypt", p.stderr, re.I):
            _bad("De Schlëssel huet e Passwuert. Patchwarden brauch e Schlëssel ouni Passwuert.")
        _bad("De Schlëssel ass net liesbar.")
    with open(path + ".pub", "w") as f:
        f.write(p.stdout.strip() + "\n")
    os.chmod(path + ".pub", 0o644)
    return _register(name, "uploaded")


def _register(name, source):
    path = pw.key_path(name)
    fp = _fingerprint(path + ".pub") or {}
    m = _meta()
    m[name] = {"type": fp.get("type", ""), "fingerprint": fp.get("fingerprint", ""), "comment": fp.get("comment", ""),
               "created": pw.now(), "source": source}
    _save_meta(m)
    return {"name": name, "public_key": _read_pub(path + ".pub"), "fingerprint": m[name]["fingerprint"],
            "type": m[name]["type"]}


def delete(name):
    if name == "default":
        _bad("De Standard-Schlëssel kënnt aus /secrets a kann hei net geläscht ginn.")
    if not pw.KEY_NAME.match(name or "") or name not in _meta():
        _bad("Onbekannte Schlëssel.", 404)
    used = _used_by(name)
    if used:
        _bad(msg("De Schlëssel gëtt nach gebraucht vun: {hosts}", hosts=", ".join(used)), 409)
    for p in (pw.key_path(name), pw.key_path(name) + ".pub"):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    m = _meta()
    m.pop(name, None)
    _save_meta(m)


# ---------------------------------------------------------------- host keys

def _check_host(addr, port):
    addr = str(addr or "").strip()
    if not HOST.match(addr) or addr.startswith("-"):
        _bad("Ongëlteg Adress.")
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        _bad("Port: 1 bis 65535.")
    if not 1 <= port <= 65535:
        _bad("Port: 1 bis 65535.")
    return addr, port


def _host_field(addr, port):
    """known_hosts host field: plain for port 22, [addr]:port otherwise (also for IPv6)."""
    return addr if port == 22 else f"[{addr}]:{port}"


def scan(addr, port):
    addr, port = _check_host(addr, port)
    try:
        p = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(port), addr], capture_output=True, text=True,
                           timeout=25)
    except subprocess.TimeoutExpired:
        _bad("Keng Äntwert vum Host (Timeout).", 504)
    keys = []
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            kl = f"{parts[1]} {parts[2]}"
            if KEYLINE.match(kl):
                keys.append(kl)
    if not keys:
        _bad("Keng Host-Schlësselen kritt. Adress a Port kontrolléieren.", 502)
    fps = _fp_lines(keys)
    known = {k["key"] for k in list_hostkeys() if k["host"] == _host_field(addr, port)}
    return {"addr": addr, "port": port, "host": _host_field(addr, port),
            "keys": [{"key": k, "type": k.split()[0], "fingerprint": (f or {}).get("fingerprint", ""),
                      "known": k in known} for k, f in zip(keys, fps)]}


def _read_known(path):
    try:
        with open(path) as f:
            return [l.rstrip("\n") for l in f]
    except OSError:
        return []


def list_hostkeys():
    out = []
    for path, managed in ((pw.MANAGED_KNOWN_HOSTS, True), (pw.KNOWN_HOSTS, False)):
        lines = [l for l in _read_known(path) if l.strip() and not l.startswith("#")]
        parsed = []
        for l in lines:
            parts = l.split()
            if len(parts) >= 3:
                parsed.append((parts[0], f"{parts[1]} {parts[2]}"))
        fps = _fp_lines([k for _, k in parsed])
        for (host, key), f in zip(parsed, fps):
            out.append({"host": "(hashed)" if host.startswith("|1|") else host, "key": key, "type": key.split()[0],
                        "fingerprint": (f or {}).get("fingerprint", ""), "managed": managed})
    return out


def trust(addr, port, keys):
    addr, port = _check_host(addr, port)
    if not isinstance(keys, list) or not keys or len(keys) > 10:
        _bad("Keng Schlësselen ausgewielt.")
    clean = []
    for k in keys:
        k = " ".join(str(k).split()[:2])
        if not KEYLINE.match(k):
            _bad("Ongëltege Host-Schlëssel.")
        clean.append(k)
    if not all(_fp_lines(clean)):   # ssh-keygen must be able to read every key, not just the format
        _bad("Ongëltege Host-Schlëssel.")
    host = _host_field(addr, port)
    _ensure_dirs()
    keep = [l for l in _read_known(pw.MANAGED_KNOWN_HOSTS) if l.strip() and l.split()[0] != host]
    lines = keep + [f"{host} {k}" for k in clean]
    tmp = pw.MANAGED_KNOWN_HOSTS + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, pw.MANAGED_KNOWN_HOSTS)
    return {"host": host, "keys": len(clean)}


def untrust(addr, port):
    addr, port = _check_host(addr, port)
    host = _host_field(addr, port)
    lines = [l for l in _read_known(pw.MANAGED_KNOWN_HOSTS) if l.strip()]
    keep = [l for l in lines if l.split()[0] != host]
    if len(keep) == len(lines):
        _bad("Dee Host-Schlëssel steet net an der verwalter Lëscht.", 404)
    tmp = pw.MANAGED_KNOWN_HOSTS + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(keep) + ("\n" if keep else ""))
    os.replace(tmp, pw.MANAGED_KNOWN_HOSTS)
    return {"host": host}
