"""CVEs for programs no package manager knows (php, node, redis ... compiled into official images, see software.py).

Two public sources, joined because each one misses some:
  osv   the Bitnami list on OSV.dev, one ZIP (~11 MB) for all programs: quick with new CVEs, knows the fixed version
  nvd   NIST's list per product, once a day (5 requests per 30 s without a key): scores, older CVEs
And for every CVE and program:
  epss  FIRST's estimate how likely a CVE is attacked in the next 30 days (one file a day): sorts the urgent ones
  eol   endoflife.date: until when a program or distribution version still gets security fixes
(The lists of exploited CVEs, CISA KEV and the EU's EUVD, are read by patchwarden.load_kev.)
Whole lists are downloaded and compared here, so nobody outside learns which versions run. When a source does not
answer, its last list stays in use.
"""
import datetime as dt
import gzip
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
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EOL_URL = "https://endoflife.date/api/v1/products/full"
# program or distribution (type "os" in the software list) -> product at endoflife.date
EOL = {"php": "php", "node": "nodejs", "python": "python", "redis": "redis", "valkey": "valkey", "haproxy": "haproxy",
       "nginx": "nginx", "pg": "postgresql", "mariadb": "mariadb", "httpd": "apache-http-server",
       "nextcloud": "nextcloud", "influxdb": "influxdb", "telegraf": "telegraf", "golang": "go", "ruby": "ruby",
       "mongo": "mongodb", "rabbitmq": "rabbitmq", "memcached": "memcached", "tomcat": "tomcat",
       "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine-linux", "rocky": "rocky-linux",
       "almalinux": "almalinux", "fedora": "fedora", "centos": "centos", "redhat": "rhel", "amazon": "amazon-linux"}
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
    if due("epss", "all", 23):
        try:
            store("epss", "all", [_parse_epss(_get(EPSS_URL))])
        except Exception as e:
            pw.log("feeds epss", e)
    if due("eol", "all", 23):
        try:
            store("eol", "all", parse_eol(json.loads(_get(EOL_URL))))
        except Exception as e:
            pw.log("feeds eol", e)
    return changed


def _parse_epss(blob):
    """"CVE-2024-4577 0.99985" lines, only the ones above 1 %: the other 70 % of the file say "unlikely"."""
    out = []
    for line in gzip.decompress(blob).decode().splitlines():
        p = line.split(",")
        if len(p) == 3 and p[0].startswith("CVE-") and float(p[1]) >= .01:
            out.append(f"{p[0]} {float(p[1]):.4f}")
    if len(out) < 1000:
        raise RuntimeError("list too short")
    return "\n".join(out)


def _stored(src):
    with sw._db() as con:
        con.execute(SCHEMA)
        r = con.execute("SELECT data FROM feeds WHERE src=? AND list='all'", (src,)).fetchone()
    return sw._unpack(r[0]) if r else None


def add_epss(targets):
    """Writes `epss` (0-1) into the CVEs of the targets."""
    data = _stored("epss")
    if not data:
        return
    want = {v["cve"] for t in targets for v in t.get("vulns") or []}
    score = {c: float(s) for c, s in (x.split(" ") for x in data[0].splitlines()) if c in want}
    for t in targets:
        for v in t.get("vulns") or []:
            v["epss"] = score.get(v["cve"], 0.0)


def parse_eol(j):
    """{product: [[cycle, end date or null, ended already]]}"""
    want = set(EOL.values())
    return {p["name"]: [[r["name"], r.get("eolFrom"), bool(r.get("isEol"))] for r in p.get("releases") or []]
            for p in j["result"] if p["name"] in want}


def cycle_of(cycles, version):
    """The most exact cycle a version belongs to: 8.2.7 -> 8.2, 24.21.0 -> 24."""
    m = re.match(r"\d+(?:\.\d+)*", version or "")
    v = m.group(0).split(".") if m else []
    fit = [c for c in cycles if re.fullmatch(r"\d+(\.\d+)*", c[0]) and v[:c[0].count(".") + 1] == c[0].split(".")]
    return max(fit, key=lambda c: c[0].count(".")) if fit else None


def eol(days=90):
    """Program versions that get no security fixes any more, or not for longer than `days`; ended first."""
    data = _stored("eol") or {}
    with sw._db() as con:
        rows = con.execute("SELECT p.name, p.version, p.type, t.id, t.name, t.host FROM packages p JOIN targets t "
                           "USING(key) WHERE p.type IN ('env','os') ORDER BY t.name").fetchall()
    today, soon = dt.date.today().isoformat(), (dt.date.today() + dt.timedelta(days=days)).isoformat()
    out = {}
    for name, version, typ, tid, target, host in rows:
        c = cycle_of(data.get(EOL.get(name.lower()), []), version)
        if not c or not (c[1] <= soon if c[1] else c[2]):
            continue
        o = out.setdefault((name, c[0]), {"program": name, "cycle": c[0], "until": c[1], "type": typ,
                                          "ended": c[1] < today if c[1] else True, "targets": []})
        if tid not in [x["id"] for x in o["targets"]]:
            o["targets"].append({"id": tid, "name": target, "host": host, "version": version})
    return sorted(out.values(), key=lambda o: (not o["ended"], o["until"] or "", o["program"]))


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
