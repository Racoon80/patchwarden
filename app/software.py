"""What is installed where: one software list (SBOM) per image version or package state, kept in /data/software.db.

An image is opened only once (`trivy image --format cyclonedx`, 1-60 s). When the CVE database or the CISA KEV list
changes, only the stored lists are matched again (`trivy sbom`, below a second each), nothing is collected or opened.

  sboms     key (image ID, or pkg:<target>:<hash of its package list>) -> SBOM + the CVEs found with DB version `db`
  packages  key -> name, version, type (deb, apk, npm ... from the SBOM; `env` = <NAME>_VERSION of the image)
  targets   target (container, LXC, VPS, node) -> key it runs now

`env` rows exist because official images compile their main program (php, node, python): no package manager knows it,
so trivy neither lists it nor finds CVEs for it. feeds.py finds them.
The file is a cache of facts: when it is lost, the next scan rebuilds it.
"""
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import zlib

import patchwarden as pw

SCHEMA = """
CREATE TABLE IF NOT EXISTS sboms (
  key TEXT PRIMARY KEY, made TEXT NOT NULL, used TEXT NOT NULL, sbom BLOB NOT NULL, db TEXT, vulns BLOB
);
CREATE TABLE IF NOT EXISTS packages (
  key TEXT NOT NULL REFERENCES sboms(key) ON DELETE CASCADE,
  name TEXT NOT NULL COLLATE NOCASE, version TEXT NOT NULL, type TEXT NOT NULL,
  PRIMARY KEY (key, name, version, type)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS packages_name ON packages(name);
CREATE TABLE IF NOT EXISTS targets (
  id TEXT PRIMARY KEY, kind TEXT, host TEXT, name TEXT, image TEXT, key TEXT NOT NULL, since TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS targets_key ON targets(key);
"""
ENV_VERSION = re.compile(r"([A-Z][A-Z0-9_]*)_VERSION=v?(?:\d+:)?(\d+(?:\.\d+)+[\w.+-]*)")


@contextlib.contextmanager
def _db():
    """One connection per use, one transaction; the engine and the web page may use it at the same time."""
    con = sqlite3.connect(os.path.join(pw.DATA, "software.db"), timeout=60)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA foreign_keys=ON")
        con.executescript(SCHEMA)
        with con:
            yield con
    finally:
        con.close()


def _pack(o):
    return zlib.compress(json.dumps(o, ensure_ascii=False, separators=(",", ":")).encode())


def _unpack(b):
    return json.loads(zlib.decompress(b))


def packages_of(sbom, env=()):
    out = set()
    for c in sbom.get("components") or []:
        name, version = c.get("name"), c.get("version")
        if not name or not version:
            continue
        if c.get("type") == "operating-system":
            out.add((name, version, "os"))
        elif (c.get("purl") or "").startswith("pkg:"):
            full = f"{c['group']}/{name}" if c.get("group") else name
            out.add((full, version, c["purl"][4:].split("/", 1)[0]))
    for e in env:
        m = ENV_VERSION.fullmatch(e)
        if m:
            out.add((m.group(1).lower(), m.group(2), "env"))
    return sorted(out)


def key_of(t):
    if t["kind"] == "docker":
        import agents   # what an agent says about an image counts for its own host only
        return f"agent:{t['host']}:{t['image_id']}" if agents.is_agent(t["host"]) else t["image_id"]
    h = hashlib.sha1("\0".join(t[k] for k in ("_osrelease", "_debv", "_dpkg", "_apk")).encode())
    if t.get("_rpmdb") or t.get("_files"):   # Linux agent: the rpm database and release files count too
        h.update(json.dumps(t.get("_files") or {}, sort_keys=True).encode() + (t["_rpmdb"][1] if t.get("_rpmdb") else b""))
    h = h.hexdigest()[:16]
    return f"pkg:{t['id']}:{h}"


def _make(t, max_size):
    fmt = ["--format", "cyclonedx", "--skip-db-update"]
    if t["kind"] == "docker":
        import agents
        if agents.is_agent(t["host"]):
            agents.budget(t["host"])
            s = agents.sbom(t["host"], t["image_id"])
            if not isinstance(s, dict) or len(_pack(s)) > 8 * 2**20:
                raise RuntimeError("Agent: onverständlech Äntwert")
            return s
        if t.get("size", 0) > max_size:
            raise RuntimeError(f"Image ze grouss fir de Scan ({t['size'] // 2**30} GB)")
        return pw.trivy(["image", "--image-src", "docker", "--timeout", "30m"] + fmt + [t["image_id"]], 2400)
    return pw.trivy(["rootfs", "--pkg-types", "os"] + fmt + [pw.write_rootfs(t)], 600)


def record(t, max_size):
    """Make sure the software list of a collected target is stored and noted as the one it runs now. Returns the key."""
    key, at = key_of(t), pw.now()
    with _db() as con:
        known = con.execute("SELECT 1 FROM sboms WHERE key=?", (key,)).fetchone()
    sbom = None if known else _make(t, max_size)   # slow: outside the transaction
    with _db() as con:
        if sbom is not None:
            con.execute("INSERT OR REPLACE INTO sboms(key,made,used,sbom) VALUES(?,?,?,?)", (key, at, at, _pack(sbom)))
            con.executemany("INSERT OR IGNORE INTO packages VALUES(?,?,?,?)",
                            [(key, *p) for p in packages_of(sbom, t.get("_env") or ())])
        con.execute("UPDATE sboms SET used=? WHERE key=?", (at, key))
        con.execute("INSERT INTO targets(id,kind,host,name,image,key,since) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, host=excluded.host, name=excluded.name, "
                    "image=excluded.image, since=CASE WHEN key=excluded.key THEN since ELSE excluded.since END, "
                    "key=excluded.key", (t["id"], t["kind"], t["host"], t["name"], t.get("image"), key, at))
    return key


def match(key, dbver):
    """CVEs of a stored list; trivy runs only when the CVE database is newer than the stored answer."""
    with _db() as con:
        r = con.execute("SELECT sbom, db, vulns FROM sboms WHERE key=?", (key,)).fetchone()
    if not r:
        raise RuntimeError("Software-Lëscht feelt")
    if r[2] is not None and dbver and r[1] == dbver:
        return _unpack(r[2])
    tmp = os.path.join(pw.DATA, "tmp")
    os.makedirs(tmp, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".cdx.json", dir=tmp) as f:
        f.write(zlib.decompress(r[0]))
        f.flush()
        v = pw.vulns_of(pw.trivy(["sbom", "--scanners", "vuln", "--skip-db-update", "--format", "json", f.name], 600))
    with _db() as con:
        con.execute("UPDATE sboms SET db=?, vulns=? WHERE key=?", (dbver, _pack(v), key))
    return v


def prune(ids, days=14):
    """Forget targets that are gone, and lists no target has used for `days` (a rollback may need them again)."""
    old = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
    with _db() as con:
        gone = [(i,) for (i,) in con.execute("SELECT id FROM targets") if i not in ids]
        con.executemany("DELETE FROM targets WHERE id=?", gone)
        con.execute("DELETE FROM sboms WHERE used < ? AND key NOT IN (SELECT key FROM targets)", (old,))


def find(name, version="", limit=2000):
    """Who has it: packages whose name contains `name`, version starting with `version` ("8.2" finds 8.2 and 8.2.7,
    not 8.20)."""
    esc = lambda s: re.sub(r"([\\%_])", r"\\\1", s)  # noqa: E731
    v = version.strip().rstrip(".")
    with _db() as con:
        rows = con.execute(
            "SELECT t.id, t.kind, t.host, t.name, p.name, p.version, p.type FROM packages p JOIN targets t USING(key) "
            "WHERE p.name LIKE ? ESCAPE '\\' ORDER BY p.name, t.name", (f"%{esc(name.strip())}%",)).fetchall()
    ok = re.compile(r"(?:\d+:)?" + re.escape(v) + r"(?!\d)") if v else None
    cols = ("id", "kind", "host", "target", "pkg", "version", "type")
    return [dict(zip(cols, r)) for r in rows if not ok or ok.match(r[5])][:limit]
