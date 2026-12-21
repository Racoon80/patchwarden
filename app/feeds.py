"""CVEs for programs no package manager knows (php, node, redis ... compiled into official images, see software.py).

Two public sources, joined because each one misses some:
  osv   the Bitnami list on OSV.dev, one ZIP (~11 MB) for all programs: quick with new CVEs, knows the fixed version
  nvd   NIST's list per product, once a day (5 requests per 30 s without a key): scores, older CVEs
Whole lists are downloaded and compared here, so nobody outside learns which versions run. When a source does not
answer, its last list stays in use.
"""
import datetime as dt
import io
import json
import re
import time
import urllib.parse
import urllib.request
import zipfile

import patchwarden as pw
import software as sw

OSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/Bitnami/all.zip"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# <NAME>_VERSION of the image -> (name in the Bitnami list, vendor:product at the NVD)
PROGRAMS = {
    "php": ("php", ["php:php"]), "node": ("node", ["nodejs:node.js"]), "python": ("python", ["python:python"]),
    "redis": ("redis", ["redis:redis"]), "valkey": ("valkey", ["lfprojects:valkey"]),
    "haproxy": ("haproxy", ["haproxy:haproxy"]), "nginx": ("nginx", ["f5:nginx_open_source", "f5:nginx"]),
    "pg": ("postgresql", ["postgresql:postgresql"]), "mariadb": ("mariadb", ["mariadb:mariadb"]),
    "httpd": ("apache", ["apache:http_server"]), "nextcloud": ("nextcloud", ["nextcloud:nextcloud_server"]),
    "influxdb": ("influxdb", ["influxdata:influxdb"]), "telegraf": (None, ["influxdata:telegraf"]),
    "tika": (None, ["apache:tika"]), "golang": ("golang", ["golang:go"]), "ruby": ("ruby", ["ruby-lang:ruby"]),
    "mongo": ("mongodb", ["mongodb:mongodb"]), "rabbitmq": ("rabbitmq", ["vmware:rabbitmq"]),
    "memcached": ("memcached", ["memcached:memcached"]), "tomcat": ("tomcat", ["apache:tomcat"]),
}
SCHEMA = "CREATE TABLE IF NOT EXISTS feeds (src TEXT, list TEXT, at TEXT NOT NULL, data BLOB, PRIMARY KEY (src, list))"
_last_request = [0.0]


def num(version):
    """"17.12-1.pgdg13+1" -> (17, 12, 0, 0): only the release number counts, 8.2 equals 8.2.0."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", version or "")
    n = tuple(int(x) for x in m.group(1).split(".")) if m else ()
    return n + (0,) * (4 - len(n))


def _get(url, timeout=120, limit=200 * 2**20):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "patchwarden"}), timeout=timeout) as r:
        body = r.read(limit + 1)
    if len(body) > limit:
        raise RuntimeError("answer too big")
    return body


def cvss3(vector):
    """Base score of a CVSS 3.x vector (FIRST, section 7.1)."""
    m = dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p)
    try:
        changed = m["S"] == "C"
        cia = {"H": .56, "L": .22, "N": 0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        exploit = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * pr \
            * {"N": .85, "R": .62}[m["UI"]]
    except KeyError:
        return 0.0
    if impact <= 0:
        return 0.0
    n = round(min(10, (impact + exploit) * (1.08 if changed else 1)) * 100000)
    return (n if n % 10000 == 0 else (n // 10000 + 1) * 10000) / 100000


def severity(score):
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score else "UNKNOWN"


# Both sources become [{cve, score, severity, title, ranges: [[from, from_included, to, to_included, fixed]]}]

def parse_osv(blob, wanted):
    out = {w: [] for w in wanted}
    z = zipfile.ZipFile(io.BytesIO(blob))
    for name in z.namelist():
        j = json.loads(z.read(name))
        if j.get("withdrawn"):
            continue
        cve = next((a for a in j.get("aliases") or [] if a.startswith("CVE-")), None)
        for a in j.get("affected") or []:
            prog = (a.get("package") or {}).get("name")
            if prog not in out or not cve:
                continue
            ranges = []
            for r in a.get("ranges") or []:
                start = None
                for e in r.get("events") or []:
                    if "introduced" in e:
                        if start is not None:
                            ranges.append([start, True, None, False, ""])
                        start = e["introduced"]
                    elif start is not None and ("fixed" in e or "last_affected" in e):
                        ranges.append([start, True, e.get("fixed") or e["last_affected"], "fixed" not in e,
                                       e.get("fixed", "")])
                        start = None
                if start is not None:
                    ranges.append([start, True, None, False, ""])
            score = max([cvss3(s.get("score")) for s in (a.get("severity") or []) + (j.get("severity") or [])
                         if s.get("type") == "CVSS_V3"] or [0.0])
            word = ((j.get("database_specific") or {}).get("severity") or "").upper()
            out[prog].append({"cve": cve, "score": score, "ranges": ranges, "title": (j.get("summary") or "")[:120],
                              "severity": word if word in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else severity(score)})
    return out


def parse_nvd(j, product):
    out = []
    for v in j.get("vulnerabilities") or []:
        c = v["cve"]
        if c.get("vulnStatus") == "Rejected" or any("disputed" in (t.get("tags") or []) for t in c.get("cveTags") or []):
            continue
        ranges = []
        for conf in c.get("configurations") or []:
            nodes = conf.get("nodes") or []
            crit = lambda n: [m["criteria"] for m in n.get("cpeMatch") or []]  # noqa: E731
            if conf.get("operator") == "AND" and any(
                    crit(n) and all(re.match(r"cpe:2\.3:o:(microsoft|apple):", x) for x in crit(n)) for n in nodes):
                continue   # only together with Windows or macOS: not a container
            for m in (m for n in nodes for m in n.get("cpeMatch") or []):
                p = re.split(r"(?<!\\):", m["criteria"])
                if not m.get("vulnerable") or ":".join(p[3:5]) != product:
                    continue
                lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
                if hi or lo:
                    ranges.append([lo or "0", "versionStartExcluding" not in m, hi, "versionEndExcluding" not in m,
                                   m.get("versionEndExcluding", "")])
                elif p[5] not in ("*", "-") and p[6] in ("*", "-"):
                    ranges.append([p[5], True, p[5], True, ""])
                # no version at all: "every PHP ever" from the nineties, says nothing about this one
        if not ranges:
            continue
        met = c.get("metrics") or {}
        score = max([m["cvssData"].get("baseScore", 0) for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
                     for m in met.get(k) or []] or [0.0])
        title = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append({"cve": c["id"], "score": score, "severity": severity(score), "title": title[:120], "ranges": ranges})
    return out


def fetch_nvd(product):
    out, start = [], 0
    while True:
        time.sleep(max(0, _last_request[0] + 6.5 - time.time()))   # 5 requests per 30 s are allowed
        _last_request[0] = time.time()
        j = json.loads(_get(NVD_URL + "?" + urllib.parse.urlencode(
            {"virtualMatchString": f"cpe:2.3:a:{product}", "resultsPerPage": 2000, "startIndex": start})))
        out += parse_nvd(j, product)
        start += j.get("resultsPerPage") or 0
        if start >= j.get("totalResults", 0) or not j.get("resultsPerPage"):
            return out


def _older(at, hours):
    return not at or at < (dt.datetime.now() - dt.timedelta(hours=hours)).isoformat(timespec="seconds")


def installed():
    with sw._db() as con:
        return {n for (n,) in con.execute("SELECT DISTINCT p.name FROM packages p JOIN targets USING(key) "
                                          "WHERE p.type='env'") if n in PROGRAMS}


def update(only_missing=False):
    """Refresh the lists of the installed programs. True = some list is different now."""
    names = installed()
    changed = False

    def store(src, name, data):
        nonlocal changed
        blob = sw._pack(data)
        with sw._db() as con:
            old = con.execute("SELECT data FROM feeds WHERE src=? AND list=?", (src, name)).fetchone()
            changed |= not old or old[0] != blob
            con.execute("INSERT OR REPLACE INTO feeds VALUES(?,?,?,?)", (src, name, pw.now(), blob))
    with sw._db() as con:
        con.execute(SCHEMA)
        at = {(s, n): a for s, n, a in con.execute("SELECT src, list, at FROM feeds")}
    due = lambda src, name, hours: _older(at.get((src, name)), 10**5 if only_missing else hours)  # noqa: E731
    osv = {PROGRAMS[n][0] for n in names if PROGRAMS[n][0]}
    if any(due("osv", n, 3) for n in osv):
        try:
            for n, rows in parse_osv(_get(OSV_URL), osv).items():
                store("osv", n, rows)
        except Exception as e:
            pw.log("feeds osv", e)
    for product in sorted({p for n in names for p in PROGRAMS[n][1]}):
        if due("nvd", product, 23):
            try:
                store("nvd", product, fetch_nvd(product))
            except Exception as e:
                pw.log("feeds nvd", product, e)
    return changed


def affected(rows, version):
    """[(row, fixed version)] of the rows whose ranges contain this version."""
    v, out = num(version), []
    for r in rows:
        for lo, lo_in, hi, hi_in, fixed in r["ranges"]:
            if (num(lo) <= v if lo_in else num(lo) < v) and (hi is None or (v <= num(hi) if hi_in else v < num(hi))):
                out.append((r, fixed))
                break
    return out


def vulns(name, version):
    if name not in PROGRAMS:
        return []
    osv, products = PROGRAMS[name]
    found = {}
    with sw._db() as con:
        con.execute(SCHEMA)
        for src, lst in ([("osv", osv)] if osv else []) + [("nvd", p) for p in products]:
            r = con.execute("SELECT data FROM feeds WHERE src=? AND list=?", (src, lst)).fetchone()
            for row, fixed in affected(sw._unpack(r[0]), version) if r else []:
                f = found.setdefault(row["cve"], {"cve": row["cve"], "pkg": name, "installed": version, "fixed": fixed,
                                                  "severity": row["severity"], "score": row["score"], "title": row["title"]})
                f["fixed"] = f["fixed"] or fixed
                if row["score"] > f["score"]:
                    f.update(score=row["score"], severity=severity(row["score"]))
    return list(found.values())


def of(key):
    """CVEs of the programs an image states itself."""
    with sw._db() as con:
        rows = con.execute("SELECT name, version FROM packages WHERE key=? AND type='env'", (key,)).fetchall()
    return [v for n, ver in rows for v in vulns(n, ver)]
