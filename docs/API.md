# Patchwarden v2 – Web API (contract between backend and frontend)

Base: same origin, prefix `/api`. JSON everywhere. UI language: **Luxembourgish**.
Times are local ISO strings without a zone (`2026-12-17T05:30:00`, Europe/Luxembourg).

## Auth and security
- Session cookie `pw_session` (HttpOnly, SameSite=Strict). The frontend never sees the token.
- **Every non-GET request** must send the header `X-Patchwarden: 1` (CSRF guard). Without it the answer is 403.
- **Language:** the page sends `Accept-Language: lb|de|fr|en`. Error texts (`error`), `act` results (`text`) and the dashboard `attention[].text` come back in that language (default lb). Texts the engine stored in Luxembourgish
  (`what`, `manual`, `night_note`, `why`, `error`, `stopped`, `step`) are translated phrase by phrase on the way out
  (`PHRASES` in `app/server/i18n.py`); `/api/events` takes `?lang=` because EventSource cannot set headers.
  The codes `"login"` and `"role"` are never translated. The legacy Hermes routes (`/report`, `/status` …) always answer in Luxembourgish.
- `401 {"error":"login"}` → show the login page. `403 {"error":"role"}` → no right (hide the button).
- Roles: `viewer` (read only) < `approver` (decide, start updates, scan) < `admin` (settings, users, audit, system).
- Error body is always `{"error": "<Luxembourgish text for the user>"}`.

### Endpoints
| Method | Path | Role | Body / answer |
|---|---|---|---|
| GET | `/api/auth/config` | – | `{"local": true, "oidc": {"enabled": true, "label": "Mat Authentik aloggen"}}` |
| POST | `/api/auth/login` | – | `{"username","password","totp"?}` → `{"ok":true}` or `401 {"error":…, "totp_required": true}` |
| GET | `/api/auth/oidc/start` | – | redirect (link, not fetch) |
| POST | `/api/auth/logout` | any | `{"ok":true}` |
| GET | `/api/me` | any | `{"username","display","role","auth":"local"|"oidc","totp":bool}` |
| POST | `/api/me/password` | local user | `{"old","new"}` |
| POST | `/api/me/totp/start` | local user | → `{"secret","uri"}` (otpauth URI; frontend renders a QR code) |
| POST | `/api/me/totp/confirm` | local user | `{"code"}` |
| POST | `/api/me/totp/disable` | local user | `{"password"}` |

## Dashboard
`GET /api/dashboard` (viewer)
```json
{
 "counts": {"open": 12, "queued": 44, "rejected": 3, "snoozed": 1, "manual": 5, "critical": 4, "kev": 1, "reboot": 2},
 "targets": {"total": 207, "by_kind": {"docker": 150, "lxc": 30, "pve-node": 5, "vps": 2, "unraid": 2}, "skipped": 6, "errors": 2},
 "scan": {"last": "2026-12-17T05:49:00", "next": "2026-12-18T05:30:00", "trivy_db": "2026-12-17T01:08:52", "running": false},
 "night": {"enabled": true, "next": "2026-12-18T02:30:00", "window_end": "04:30",
           "last": {"started": "...", "finished": "...", "done": 3, "failed": 1, "rolledback": 0, "skipped": 2, "stopped": null}},
 "busy": false,
 "progress": null,
 "stuck": ["plex", "…"],
 "attention": [{"level": "error"|"warn"|"info", "text": "…", "link": "/updates?status=open"}]
}
```
`progress` (when an update run is going on, also sent live over SSE):
```json
{"id":"1052c2ecff8c","name":"metube","pos":3,"total":44,"origin":"night"|"web","started":"…","step":"Backup","step_at":"…",
 "done":[{"name":"x","result":"done"}],"waiting":[{"id":"…","name":"…"}]}
```

## Updates (items)
One item = one decision: update one target. Status: `open`, `queued`, `rejected`, `snoozed`, `done`, `failed`, `gone`, `rebooting`.
Level: 4 🔴 critical (KEV or CVSS≥9 fixable) · 3 🟠 high · 2 🟡 other fixable · 1 ⚪ only a newer version.

`GET /api/items?status=open,queued` (viewer) → list:
```json
[{"id":"1052c2ecff8c","num":61,"status":"queued","kind":"docker","host":"tower","name":"metube",
  "app":"metube",            // compose project or name: items with the same app are grouped in the UI
  "target":"docker:tower:metube","action":"docker-pull"|"pkg-upgrade"|"unraid-os",
  "what":"neit Image (ghcr.io/alexta69/metube)","level":3,"n_crit":0,"n_high":3,"n_fix":7,"kev":[],
  "reboot":false,"manual":null,          // text = the night run will not do it (must be done by hand)
  "night_note":null,                     // why the last run skipped it
  "created":"…","decided":"…","decided_by":"admin","via":"web"|"hermes"|"night",
  "snooze_until":null,"note":null,
  "top":[{"cve":"CVE-…","score":8.8,"severity":"HIGH","pkg":"setuptools","installed":"70.3.0","fixed":"78.1.1","title":"…","kev":false}],
  "packages":[{"pkg":"base-files","from":"13.8+deb13u7","to":"13.8+deb13u8","security":false}]   // pkg-upgrade only
}]
```
`GET /api/items/{id}` (viewer) → item + `"vulns": [...all fixable vulns of this update...]`, `"target_info": {...short target...}`,
`"history": [{"at","what","by"}]`, `"last_run": {"result","why","backup","rollback_tag","error"}`.

`POST /api/items/act` (approver): `{"action":"now"|"night"|"reject"|"undo"|"snooze","ids":[…],"until":"2026-12-24"?, "note":"…"?}`
→ `{"ok":true,"changed":5,"skipped":1,"text":"…"}` or `409 {"error":…}`.
- Items marked `manual` are checked again on `now`/`night`, when one is opened (`GET /api/items/{id}`) and every
  30 minutes, so a container that moved to Compose or got a template does not wait for the next scan.
- `now` = queue + start immediately (same backup / check / rollback as the night). `night` = queue for the next night.
- `reject` = never again for this version. `undo` = back to open. `snooze` = hide until the date (then open again).

## Inventory
`GET /api/inventory?kind=&host=&q=` (viewer) → `{"at":"…","targets":[{"id","kind","host","name","version"|"image",
 "state","update":bool,"vulns":{"critical":n,"high":n,"medium":n,"low":n,"fixable":n,"kev":n},"open_item":"id"|null,
 "error":null,"compose_project":…,"os":…,"kernel":…}], "skipped":[{"id","name","why"}]}`
`GET /api/inventory/{target_id}` (target id is URL-encoded) → full target incl. `vulns` (all), `upgradable`, and related items.

## Software (who runs which version)
`GET /api/software?name=php&version=8.2` (viewer) → `[{"id","kind","host","target","pkg","version","type"}]` (max 2000).
  `name` = part of the package name (at least 2 characters, otherwise `[]`); `version` = beginning of the version
  (`8.2` finds 8.2 and 8.2.7, not 8.20). `type` = `deb`, `apk`, `npm` … or `env`: the version the image itself states
  (`PHP_VERSION`), for programs no package manager knows; their CVEs come from OSV (Bitnami list) and NVD, whole lists compared locally.
  Source: `/data/software.db`, one software list per image version. An image is opened once; every `rematch_hours`
  (default 6) the stored lists are matched against the new CVE database and KEV list. After an update the new
  versions are stored right away.

`GET /api/eol` (viewer) → `[{"program","cycle","until","type","ended","targets":[{"id","name","host","version"}]}]`:
  versions without security fixes, or without them within 90 days (endoflife.date).
`epss` (0–1) in updates and CVEs = chance of an attack within 30 days (FIRST EPSS, values under 1 % are 0).
`kev` = known to be exploited according to CISA KEV or the EU's EUVD.

## Vulnerabilities (CVE view)
`GET /api/vulns?severity=CRITICAL,HIGH&fixable=1&kev=0&q=` (viewer) →
`[{"cve","severity","score","title","kev":bool,"fixable":bool,"targets":[{"id","name","host","pkg","installed","fixed"}],"count":n}]`
sorted by KEV, then score. Link to `https://nvd.nist.gov/vuln/detail/<cve>`.

## Runs (update history + live)
`GET /api/runs?limit=50` (viewer) → `[{"file":"20261217-0230","started","finished","origin","dry","done","failed","rolledback","skipped","stopped"}]`
`GET /api/runs/{file}` → full record: `results[{num,name,result,why,error,backup,rollback_tag,image,old_image,new_image,mode}]`, `skipped[{num,name,why}]`, `stopped`.
Result words: done ✅ gemaach · rolledback ↩️ zréckgerullt · broken 🆘 kaput, Hand néideg · failed ⚠️ net gemaach · unchanged ⚠️ näischt geännert · rebooting 🔄.
`GET /api/events` → **Server-Sent Events**: `event: progress` (data = progress or null), `event: state` (data = `{"busy":bool,"scan_running":bool}`), `event: changed` (data = `{"what":"items"|"inventory"|"runs"}` → refetch). Keep-alive every 20 s.
`POST /api/scan` (approver) → `{"ok":true}` or `409`.

## Backups (RustFS bucket `hermes`)
`GET /api/backups?target=` (viewer) → `[{"target","prefix","at","files":[{"name","bytes","sha256"}],"kind"}]` newest first.
`POST /api/backups/verify` (admin) `{"prefix"}` → `{"ok":true,"text":"…"}` (can take minutes; answer when done).

## Settings (admin)
`GET /api/settings` → `{"schedule":{"scan_time":"05:30","night_time":"02:30","night_last_start":"04:30","night_pve_last_start":"03:45","night_unraid_last_start":"03:30","night_run_enabled":true},
 "run":{"stable_seconds":60,"rollback_keep_days":7,"min_free_gb":50,"max_image_gb":20,"night_exclude":["patchwarden",…]},
 "report":{"enabled":true,"time":"07:30","only_new":true},
 "targets":{"pve_nodes":[{"name","addr"}],"ssh_hosts":[{"name","kind":"vps","addr"}],"unraid":[{"name","addr","docker":"local"|"ssh"}],
            "libvirt":{"host","addr","map":{…},"note":{"VM name":"why"}}},
 "api":{"clients":["192.0.2.52"],"token_set":true},
 "oidc":{"enabled":true,"issuer":"https://auth.example.org/application/o/patchwarden/","client_id":"…","secret_set":true,"label":"Mat Authentik aloggen","role_claim":"groups","role_map":{"patchwarden-admin":"admin","patchwarden-approver":"approver"},"default_role":"viewer"},
 "web":{"public_url":"https://patchwarden.example.org","session_hours":12}}`
`PUT /api/settings` same shape (partial is fine). Secrets are write-only: `"oidc":{"client_secret":"…"}` sets it, never returned.
`POST /api/settings/api-token` → `{"token":"…"}` shown once (new Hermes token).
`POST /api/settings/test-target` `{"kind","addr", "user"?, "port"?, "jump"?, "key"?}` → `{"ok":bool,"text"}` (SSH
reachability with the host's SSH settings; values sent here win over the saved ones). When the host key is not
trusted yet: `{"ok":false,"text","hostkey_unknown":true,"addr","port"}`.

Per host (`targets.pve_nodes[]`, `ssh_hosts[]`, `unraid[]`, `libvirt`) optional SSH settings: `user` (default
`root`), `port` (default 22), `jump` (name of another configured host, or `user@addr[:port]`), `key` (key name,
default `default`). Saving checks that the key exists, the port is 1–65535 and jump hosts are known and do not loop.
A jump that names a configured host goes through `ProxyCommand` with that host's own user, port and key.

## SSH keys and host keys (admin)
Keys: `/data/ssh/keys/<name>` (600, folder 700) + `<name>.pub`, metadata in `/data/ssh/keys.json`. The mounted
`/secrets/id_ed25519` is the read-only key `default`. Private key material is never returned.
Host keys: `/data/ssh/known_hosts` (managed) and `/secrets/known_hosts` (read-only) are both used,
`StrictHostKeyChecking=yes` (nothing is accepted blindly). Names: `[a-z0-9_-]{1,40}`. Every change is in the audit.
Changes are refused (409) in `PW_READONLY` test mode.
- `GET /api/ssh/keys` → `[{name,type,fingerprint,comment,created,source:"secrets"|"generated"|"uploaded",readonly,public_key,used_by:[host]}]`
- `POST /api/ssh/keys` `{name, generate:true, comment?}` (ed25519) or `{name, private_key}` (upload, max 16 KB,
  no passphrase) → `{name,type,fingerprint,public_key}`
- `DELETE /api/ssh/keys/{name}` (not `default`, not while a host uses it)
- `GET /api/ssh/hostkeys` → `[{host,type,key,fingerprint,managed}]`
- `POST /api/ssh/hostkeys/scan` `{addr,port}` → `{addr,port,host,keys:[{key,type,fingerprint,known}]}` (ssh-keyscan,
  saves nothing)
- `POST /api/ssh/hostkeys/trust` `{addr,port,keys:["type base64",…]}` → replaces the managed entries of that host
- `DELETE /api/ssh/hostkeys` `{addr,port}` (managed entries only)

## Users (admin)
`GET /api/users` → `[{"id","username","display","role","auth":"local"|"oidc","totp":bool,"disabled":bool,"last_login","created"}]`
`POST /api/users` `{"username","display","role","password"}` · `PATCH /api/users/{id}` `{"role"?,"disabled"?,"display"?,"password"?}` · `DELETE /api/users/{id}` · `POST /api/users/{id}/reset-totp`.

## Audit (admin)
`GET /api/audit?limit=200&q=` → `[{"at","user","ip","action","detail"}]` (login, logout, act, scan, settings, users, token, verify).

## System (admin)
`GET /api/system` → `{"version":"2.0.0","python":"3.13","trivy":"0.77.0","trivy_db":"…","data_bytes":n,"inventory_bytes":n,"uptime_s":n,
 "threads":{"scheduler":true,"runner":true},"log":["2026-12-17 23:10:00 scan …", …last 300 lines]}`

## Agents (hosts without SSH)
An Unraid host can call Patchwarden itself. Settings → Targets → Agents: name the host, download `patchwarden-agent-<name>.sh`,
run it there as root (`… uninstall` removes it). Needs `app.public_url`; the agent uses that address only.
- `GET|POST /api/settings/agents`, `DELETE /api/settings/agents/{name}` (admin). `POST {"name"}` → `{file, script}` with a new
  token, shown once; an older installation of that name stops working.
- Agent side (own token): `POST /api/agent/poll` (long poll) → `{job, sig}`, `/api/agent/step`, `/api/agent/result/{id}` (gzip).
- Jobs are signed (Ed25519), meant for one host, valid 10 minutes, and accepted once. Verbs: `collect`, `sbom`, `preflight`,
  `update`, `dry`, `disk` (`app/agent.py`); there is no way to send a command. Backups stay on the host
  (`appdata/patchwarden-agent/backups`, last 3 per container).
- At the first contact the host's `unraid` entry changes to docker `agent`; its images are then checked for CVEs too.

## MCP server for an AI (`POST /mcp`)
Streamable HTTP, stateless, JSON answers. `Authorization: Bearer <token>`; one token per AI, made by an admin on
Settings → API (`GET|POST /api/settings/mcp-tokens`, `DELETE /api/settings/mcp-tokens/{id}`), stored as a hash.
Tools: `status`, `list_updates`, `get_update`, `list_targets`, `get_target`, `find_software`, `list_cves`,
`list_runs`, `get_run` (read) and `add_note` (writes into the history of an update, audited). There is no tool that
approves, rejects or starts an update. What the AI reads (host names, versions, open CVEs) goes to its provider.
`claude mcp add --transport http patchwarden http://<host>:8080/mcp --header "Authorization: Bearer <token>"`

## Hermes API (Bearer token + IP allow-list)
`GET /health /report /list /detail?q= /status /items /queue /inventory`, `POST /decide /scan`.
`GET /alerts` → text of everything that must not wait for the daily report, empty = nothing; **reading it takes it**.
  Night run stopped, a scheduled job that broke off, disk problem (checked every 30 min by really writing a file;
  `min_free_gb`), and new CVEs on unchanged software (known exploited, or critical with a fix; not 22:00–07:00).
