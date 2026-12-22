// Vite dev-server plugin that answers every /api endpoint of docs/API.md from an in-memory mock.
// Only loaded by vite.config.ts when `command === "serve" && mode === "mock"` – never in `vite build`.
//
// Logins (password for all: "patchwarden"):
//   admin = admin (TOTP on, code 123456) · anna = approver · tom = viewer
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { MockDb, iso, nextAt, now, statusWord, type MockUser, type RawTarget } from "./db.ts";
import type {
  ActBody,
  Attention,
  Dashboard,
  InventoryTarget,
  Item,
  ItemStatus,
  Progress,
  Role,
  RunDetail,
  RunItemResult,
  Settings,
  SettingsPatch,
} from "../src/api/types.ts";

type Json = unknown;
type Req = IncomingMessage & { body?: Record<string, unknown> };
class HttpError extends Error {
  constructor(public status: number, public body: Record<string, unknown>) {
    super(String(body.error));
  }
}
const fail = (status: number, error: string, extra: Record<string, unknown> = {}): never => {
  throw new HttpError(status, { error, ...extra });
};
const ROLE_RANK: Record<Role, number> = { viewer: 0, approver: 1, admin: 2 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function mockApi(): Plugin {
  let db: MockDb;
  const sessions = new Map<string, string>(); // token -> username
  const sse = new Set<ServerResponse>();

  function send(event: string, data: Json) {
    const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const r of sse) r.write(msg);
  }
  const changed = (what: "items" | "inventory" | "runs") => send("changed", { what });
  const pushState = () => send("state", { busy: !!db.progress, scan_running: db.scanRunning });

  function user(req: Req): MockUser | null {
    const m = /(?:^|;\s*)pw_session=([^;]+)/.exec(req.headers.cookie ?? "");
    const name = m ? sessions.get(m[1]) : undefined;
    const u = db.users.find((x) => x.username === name);
    return u && !u.disabled ? u : null;
  }
  function need(req: Req, role: Role): MockUser {
    const u = user(req);
    if (!u) fail(401, "login");
    if (ROLE_RANK[u!.role] < ROLE_RANK[role]) fail(403, "role");
    return u!;
  }

  // ------------------------------------------------------------ simulated update run
  const STEPS = ["Backup", "Image lueden", "Update", "Kontroll"];
  async function runNow(ids: string[], by: string, origin: "web" | "night" = "web") {
    const list = ids.map((id) => db.items.find((i) => i.id === id)).filter((i): i is Item => !!i);
    if (!list.length) return;
    const started = now();
    const results: RunItemResult[] = [];
    db.progress = { id: list[0].id, name: list[0].name, pos: 1, total: list.length, origin, started, step: STEPS[0], step_at: now(), done: [], waiting: list.slice(1).map((i) => ({ id: i.id, name: i.name })) };
    pushState();
    db.addLog(`runner: start ${list.length} Updaten (${origin}, ${by})`);
    for (let k = 0; k < list.length; k++) {
      const it = list[k];
      for (const step of STEPS) {
        db.progress = { ...db.progress!, id: it.id, name: it.name, pos: k + 1, step, step_at: now(), waiting: list.slice(k + 1).map((i) => ({ id: i.id, name: i.name })) };
        send("progress", db.progress);
        db.addLog(`runner: ${it.name}: ${step}`);
        await sleep(1400 + Math.random() * 900);
      }
      const roll = Math.random();
      const result: RunItemResult["result"] = it.kind === "pve-node" || it.kind === "unraid" ? "rebooting" : roll < 0.12 ? "rolledback" : roll < 0.17 ? "failed" : "done";
      const stamp = started.slice(0, 10).replaceAll("-", "") + "-" + started.slice(11, 16).replace(":", "");
      results.push({
        num: it.num, name: it.name, result,
        why: result === "done" ? "leeft, healthy" : result === "rolledback" ? "Healthcheck rout, al Versioun leeft erëm" : result === "rebooting" ? "Neistart, Kontroll leeft nach" : "Pull huet net geschafft",
        error: result === "failed" ? "manifest unknown" : null,
        backup: `${it.kind}_${it.host}_${it.name}/${stamp}`, rollback_tag: it.kind === "docker" ? `pw-rollback/${it.name}:${stamp.slice(0, 8)}` : null,
        image: it.what, old_image: null, new_image: null, mode: it.kind === "docker" ? "compose" : null,
      });
      it.status = result === "done" ? "done" : result === "rebooting" ? "rebooting" : result === "rolledback" || result === "failed" ? "failed" : it.status;
      it.night_note = result === "done" ? null : results[results.length - 1].why;
      db.addHistory(it.id, `Laf: ${result}`, origin === "night" ? "night" : by);
      db.progress = { ...db.progress!, done: [...db.progress!.done, { name: it.name, result }] };
      send("progress", db.progress);
      changed("items");
    }
    const run: RunDetail = { file: started.slice(0, 10).replaceAll("-", "") + "-" + started.slice(11, 16).replace(":", ""), started, finished: now(), origin, dry: false, results, skipped: [], stopped: null };
    db.runs.unshift(run);
    db.progress = null;
    send("progress", null);
    pushState();
    changed("runs");
    changed("inventory");
    db.addLog(`runner: fäerdeg (${results.filter((r) => r.result === "done").length} gemaach)`);
  }

  async function scan(by: string) {
    db.scanRunning = true;
    pushState();
    db.addLog(`scan: gestart vun ${by}`);
    await sleep(9000);
    db.scanRunning = false;
    db.lastScan = now();
    db.addLog("scan: fäerdeg, 207 Ziler");
    pushState();
    changed("inventory");
    changed("items");
  }

  // ------------------------------------------------------------ helpers
  function dashboard(): Dashboard {
    const it = db.items;
    const c = (s: ItemStatus) => it.filter((i) => i.status === s).length;
    const active = it.filter((i) => i.status === "open" || i.status === "queued");
    const byKind: Dashboard["targets"]["by_kind"] = {};
    for (const t of db.targets) byKind[t.kind] = (byKind[t.kind] ?? 0) + 1;
    const last = db.runs.find((r) => r.origin === "night") ?? null;
    const attention: Attention[] = [];
    const broken = db.runs.flatMap((r) => r.results.filter((x) => x.result === "broken").map((x) => x.name));
    if (broken.length) attention.push({ level: "error", text: `${broken[0]} ass kaput, Hand néideg.`, link: "/runs" });
    const kev = active.filter((i) => i.kev.length);
    if (kev.length) attention.push({ level: "error", text: `${kev.map((i) => i.name).join(", ")}: Lück gëtt schonn ausgenotzt.`, link: "/updates?status=open&level=4" });
    const errs = db.targets.filter((t) => db.targetError(t)).length;
    if (errs) attention.push({ level: "warn", text: `${errs} Ziler mat Feeler beim Scan.`, link: "/inventory?errors=1" });
    const manual = it.filter((i) => i.manual && (i.status === "open" || i.status === "queued")).length;
    if (manual) attention.push({ level: "info", text: `${manual} Updaten musse vun Hand gemaach ginn.`, link: "/updates?status=open&manual=1" });
    if (db.meta.stuck.length) attention.push({ level: "info", text: `${db.meta.stuck.length} Appen hu kritesch Lücken, mee nach keen neit Image.`, link: null });
    return {
      counts: {
        open: c("open"), queued: c("queued"), rejected: c("rejected"), snoozed: c("snoozed"),
        manual: it.filter((i) => i.manual && (i.status === "open" || i.status === "queued")).length,
        critical: active.filter((i) => i.level === 4).length, kev: kev.length, reboot: active.filter((i) => i.reboot).length,
      },
      targets: { total: db.targets.length, by_kind: byKind, skipped: db.meta.skipped.length, errors: errs },
      scan: { last: db.lastScan, next: nextAt(db.settings.schedule.scan_time), trivy_db: db.meta.trivy_db, running: db.scanRunning },
      night: {
        enabled: db.settings.schedule.night_run_enabled, next: nextAt(db.settings.schedule.night_time), window_end: db.settings.schedule.night_last_start,
        last: last && {
          started: last.started, finished: last.finished, done: last.results.filter((r) => r.result === "done").length,
          failed: last.results.filter((r) => r.result === "failed" || r.result === "broken" || r.result === "unchanged").length,
          rolledback: last.results.filter((r) => r.result === "rolledback").length, skipped: last.skipped.length, stopped: last.stopped,
        },
      },
      busy: !!db.progress || db.scanRunning,
      progress: db.progress,
      stuck: db.meta.stuck,
      attention,
    };
  }

  function invRow(t: RawTarget): InventoryTarget {
    const item = db.items.find((i) => i.target === t.id && (i.status === "open" || i.status === "queued"));
    const kevN = t.vulns_count.kev;
    return {
      id: t.id, kind: t.kind, host: t.host, name: t.name, version: t.version ?? (t.kind === "unraid" ? t.version : null), image: t.image ?? null,
      state: t.state ?? (t.kind === "docker" ? null : "running"), update: !!item || t.update_available || t.upgradable.length > 0,
      vulns: { critical: t.vulns_count.critical, high: t.vulns_count.high, medium: t.vulns_count.medium, low: t.vulns_count.low, fixable: t.vulns_count.fixable, kev: kevN },
      open_item: item?.id ?? null, error: db.targetError(t), compose_project: t.compose_project ?? null, os: t.os ?? null, kernel: t.kernel ?? null,
    };
  }

  function mergeSettings(cur: Settings, patch: SettingsPatch): Settings {
    const out = structuredClone(cur) as unknown as Record<string, Record<string, unknown>>;
    for (const [sec, val] of Object.entries(patch as Record<string, Record<string, unknown> | undefined>)) {
      if (!val || !(sec in out)) continue;
      for (const [k, v] of Object.entries(val)) {
        if (sec === "oidc" && k === "client_secret") {
          out.oidc.secret_set = !!v;
          continue;
        }
        out[sec][k] = v;
      }
    }
    return out as unknown as Settings;
  }
  const hhmm = /^([01]\d|2[0-3]):[0-5]\d$/;

  // ------------------------------------------------------------ router
  type Handler = (req: Req, m: RegExpExecArray, q: URLSearchParams) => Json | Promise<Json>;
  const routes: [string, RegExp, Handler][] = [];
  const on = (method: string, pattern: string, h: Handler) => routes.push([method, new RegExp("^" + pattern.replace(/:(\w+)/g, "([^/]+)") + "$"), h]);

  // auth
  on("GET", "/auth/config", () => ({ local: true, oidc: { enabled: db.settings.oidc.enabled, label: db.settings.oidc.label } }));
  on("POST", "/auth/login", (req) => {
    const b = req.body ?? {};
    const u = db.users.find((x) => x.username === b.username && x.auth === "local");
    if (!u || u.password !== b.password || u.disabled) fail(401, "Benotzer oder Passwuert stëmmt net.");
    if (u!.totp && !b.totp) fail(401, "Code vun der Authenticator-App aginn.", { totp_required: true });
    if (u!.totp && b.totp !== "123456") fail(401, "De Code stëmmt net.", { totp_required: true });
    const tok = Math.random().toString(36).slice(2);
    sessions.set(tok, u!.username);
    u!.last_login = now();
    db.addAudit(u!.username, "login", u!.totp ? "lokal, mat TOTP" : "lokal");
    return { ok: true, __cookie: `pw_session=${tok}; Path=/; HttpOnly; SameSite=Strict` };
  });
  on("GET", "/auth/oidc/start", () => fail(400, "Am Mock-Modus gëtt et keen Authentik. Mat admin / patchwarden aloggen."));
  on("POST", "/auth/logout", (req) => {
    const u = user(req);
    if (u) db.addAudit(u.username, "logout", "");
    return { ok: true, __cookie: "pw_session=; Path=/; Max-Age=0" };
  });
  on("GET", "/me", (req) => db.me(need(req, "viewer")));
  on("POST", "/me/password", (req) => {
    const u = need(req, "viewer");
    if (u.auth !== "local") fail(400, "Däi Passwuert gëtt am Authentik geännert.");
    if (req.body?.old !== u.password) fail(400, "Dat aalt Passwuert stëmmt net.");
    if (String(req.body?.new ?? "").length < 10) fail(400, "Dat neit Passwuert muss mindestens 10 Zeechen hunn.");
    u.password = String(req.body!.new);
    return { ok: true };
  });
  on("POST", "/me/totp/start", (req) => {
    const u = need(req, "viewer");
    const secret = "JBSWY3DPEHPK3PXP" + Math.random().toString(32).slice(2, 10).toUpperCase().replace(/[^A-Z2-7]/g, "A");
    db.totpPending.set(u.username, secret);
    return { secret, uri: `otpauth://totp/Patchwarden:${u.username}?secret=${secret}&issuer=Patchwarden&digits=6&period=30` };
  });
  on("POST", "/me/totp/confirm", (req) => {
    const u = need(req, "viewer");
    if (!db.totpPending.has(u.username)) fail(409, "Fir d'éischt eng nei Aschreiwung ufänken.");
    if (req.body?.code !== "123456") fail(400, "De Code stëmmt net. (Mock: 123456)");
    u.totp = true;
    db.totpPending.delete(u.username);
    return { ok: true };
  });
  on("POST", "/me/totp/disable", (req) => {
    const u = need(req, "viewer");
    if (req.body?.password !== u.password) fail(400, "D'Passwuert stëmmt net.");
    u.totp = false;
    return { ok: true };
  });

  // dashboard + items
  on("GET", "/dashboard", (req) => (need(req, "viewer"), dashboard()));
  on("GET", "/items", (req, _m, q) => {
    need(req, "viewer");
    const st = q.get("status");
    const wanted = st ? new Set(st.split(",")) : null;
    return db.items.filter((i) => !wanted || wanted.has(i.status));
  });
  on("GET", "/items/:id", (req, m) => {
    need(req, "viewer");
    const it = db.items.find((i) => i.id === m[1]) ?? fail(404, "Dësen Update gëtt et net méi.");
    const t = db.targets.find((x) => x.id === it.target);
    const vulns = t ? db.targetVulns(t).filter((v) => v.fixed) : it.top;
    const run = db.runs.flatMap((r) => r.results).find((r) => r.name === it.name) ?? null;
    return {
      ...it, vulns, target_info: t ? invRow(t) : { id: it.target }, history: db.history.get(it.id) ?? [],
      last_run: run && { result: run.result, why: run.why, backup: run.backup, rollback_tag: run.rollback_tag, error: run.error },
    };
  });
  on("POST", "/items/act", (req) => {
    const u = need(req, "approver");
    const b = req.body as unknown as ActBody;
    if (!b || !Array.isArray(b.ids) || !b.ids.length) fail(400, "Näischt ausgewielt.");
    if (b.action === "now" && db.progress) fail(409, "Et leeft schonn een Update. Waart bis e fäerdeg ass.");
    if (b.action === "snooze" && !/^\d{4}-\d{2}-\d{2}$/.test(b.until ?? "")) fail(400, "Datum feelt.");
    let changedN = 0, skipped = 0;
    const picked: string[] = [];
    for (const id of b.ids) {
      const it = db.items.find((i) => i.id === id);
      if (!it || (it.manual && (b.action === "now" || b.action === "night"))) { skipped++; continue; }
      const next: Record<string, ItemStatus> = { now: "queued", night: "queued", reject: "rejected", undo: "open", snooze: "snoozed" };
      it.status = next[b.action];
      it.decided = now();
      it.decided_by = u.username;
      it.via = "web";
      it.snooze_until = b.action === "snooze" ? b.until! : null;
      if (b.note !== undefined) it.note = b.note || null;
      db.addHistory(it.id, b.action === "now" ? "elo maachen" : statusWord(it.status), u.username);
      picked.push(id);
      changedN++;
    }
    db.addAudit(u.username, "act", `${b.action}: ${changedN} Updaten`);
    changed("items");
    if ((b.action === "now" || b.action === "install") && picked.length) void runNow(picked, u.username);
    const text = { now: "Geet lass.", install: "Gëtt installéiert, Neistart méi spéit.", night: "Gëtt d'Nuecht gemaach.", reject: "Gëtt net gemaach.", undo: "Steet erëm op der Lëscht.", snooze: `Verschafft bis ${b.until}.` }[b.action];
    return { ok: true, changed: changedN, skipped, text: skipped ? `${text} ${skipped} iwwersprongen (vun Hand).` : text };
  });

  // inventory + vulns
  on("GET", "/inventory", (req, _m, q) => {
    need(req, "viewer");
    const kind = q.get("kind"), host = q.get("host"), s = (q.get("q") ?? "").toLowerCase();
    const targets = db.targets
      .filter((t) => (!kind || t.kind === kind) && (!host || t.host === host) && (!s || t.name.toLowerCase().includes(s) || (t.image ?? "").toLowerCase().includes(s)))
      .map(invRow);
    return { at: db.lastScan, targets, skipped: db.meta.skipped };
  });
  on("GET", "/inventory/:id", (req, m) => {
    need(req, "viewer");
    const id = decodeURIComponent(m[1]);
    const t = db.targets.find((x) => x.id === id) ?? fail(404, "Dëst Zil gëtt et net.");
    const { vulns_sample: _s, vulns_count: _c, vulns_total: _t, ...rest } = t;
    return { ...rest, ...invRow(t), vulns: db.targetVulns(t), upgradable: t.upgradable, items: db.items.filter((i) => i.target === id) };
  });
  on("GET", "/eol", (req) => {
    need(req, "viewer");
    const some = db.targets.filter((x) => x.kind === "docker").slice(0, 9).map((x) => ({ id: x.id, name: x.name, host: x.host, version: "3.20.1" }));
    return [
      { program: "alpine", cycle: "3.20", until: "2026-04-01", type: "os", ended: true, targets: some },
      { program: "php", cycle: "8.2", until: "2026-12-31", type: "env", ended: false, targets: some.slice(0, 1) },
    ];
  });
  on("GET", "/software", (req, _m, q) => {
    need(req, "viewer");
    const name = (q.get("name") ?? "").toLowerCase();
    const version = q.get("version") ?? "";
    return db.targets
      .flatMap((x) => db.targetVulns(x).slice(0, 200).map((v) => ({ id: x.id, kind: x.kind, host: x.host, target: x.name, pkg: v.pkg, version: v.installed ?? "", type: "deb" })))
      .filter((r) => r.pkg.toLowerCase().includes(name) && r.version.startsWith(version))
      .slice(0, 500);
  });
  on("GET", "/vulns", (req, _m, q) => {
    need(req, "viewer");
    const sev = q.get("severity") ? new Set(q.get("severity")!.split(",")) : null;
    const fx = q.get("fixable"), kev = q.get("kev"), s = (q.get("q") ?? "").toLowerCase();
    return db
      .cveRows()
      .filter((c) => (!sev || sev.has(c.severity)) && (fx !== "1" || c.fixable) && (kev !== "1" || c.kev) &&
        (!s || c.cve.toLowerCase().includes(s) || c.title.toLowerCase().includes(s) || c.targets.some((t) => t.name.toLowerCase().includes(s) || t.pkg.toLowerCase().includes(s))))
      .sort((a, b) => Number(b.kev) - Number(a.kev) || (b.score ?? 0) - (a.score ?? 0));
  });

  // runs
  on("GET", "/runs", (req, _m, q) => {
    need(req, "viewer");
    const limit = Number(q.get("limit") ?? 50);
    return db.runs.slice(0, limit).map((r) => ({
      file: r.file, started: r.started, finished: r.finished, origin: r.origin, dry: r.dry, stopped: r.stopped, skipped: r.skipped.length,
      done: r.results.filter((x) => x.result === "done").length, rolledback: r.results.filter((x) => x.result === "rolledback").length,
      failed: r.results.filter((x) => ["failed", "broken", "unchanged"].includes(x.result)).length,
    }));
  });
  on("GET", "/runs/:file", (req, m) => (need(req, "viewer"), db.runs.find((r) => r.file === m[1]) ?? fail(404, "Dëse Laf gëtt et net.")));
  on("POST", "/scan", (req) => {
    const u = need(req, "approver");
    if (db.scanRunning) fail(409, "De Scan leeft schonn.");
    if (db.progress) fail(409, "Et leeft grad en Update. Scan duerno.");
    db.addAudit(u.username, "scan", "vun Hand gestart");
    void scan(u.username);
    return { ok: true };
  });

  // backups
  on("GET", "/backups", (req, _m, q) => {
    need(req, "viewer");
    const t = q.get("target");
    return db.backups.filter((b) => !t || b.target === t);
  });
  on("POST", "/backups/verify", async (req) => {
    const u = need(req, "admin");
    const p = String(req.body?.prefix ?? "");
    const b = db.backups.find((x) => x.prefix === p) ?? fail(404, "Dëse Backup gëtt et net.");
    await sleep(3500 + Math.random() * 3000);
    db.addAudit(u.username, "verify", p);
    const bad = b.files.length > 2 && Math.random() < 0.3;
    return { ok: !bad, text: bad ? `${b.files[2].name}: sha256 stëmmt net.` : `${b.files.length} Fichieren ok, sha256 stëmmt.` };
  });

  // settings
  on("GET", "/settings", (req) => (need(req, "admin"), db.settings));
  on("PUT", "/settings", (req) => {
    const u = need(req, "admin");
    const patch = req.body as SettingsPatch;
    const s = patch.schedule;
    for (const k of ["scan_time", "night_time", "night_last_start", "night_pve_last_start", "night_unraid_last_start"] as const)
      if (s?.[k] !== undefined && !hhmm.test(s[k]!)) fail(400, `${k}: Zäit als HH:MM aginn.`);
    db.settings = mergeSettings(db.settings, patch);
    db.addAudit(u.username, "settings", Object.keys(patch).join(", "));
    return db.settings;
  });
  on("POST", "/settings/api-token", (req) => {
    const u = need(req, "admin");
    db.settings.api.token_set = true;
    db.addAudit(u.username, "token", "neien Hermes-Token");
    return { token: "pwt_" + Array.from({ length: 40 }, () => "abcdefghijkmnpqrstuvwxyz23456789"[Math.floor(Math.random() * 32)]).join("") };
  });
  const mcp: { id: number; name: string; created: string; last_used: string | null }[] = [{ id: 1, name: "Claude", created: "2026-12-20T10:00:00", last_used: "2026-12-21T08:00:00" }];
  on("GET", "/settings/agents", (req) => {
    need(req, "admin");
    return { server: "https://pw.example.org", agents: [{ name: "nas2", created: "2026-12-20T10:00:00", last_seen: "2026-12-21T08:00:00", version: "1", online: true }] };
  });
  on("GET", "/settings/mcp-tokens", (req) => {
    need(req, "admin");
    return mcp;
  });
  on("POST", "/settings/mcp-tokens", (req) => {
    need(req, "admin");
    mcp.push({ id: Date.now(), name: String((req.body as { name?: string }).name), created: "2026-12-21T09:00:00", last_used: null });
    return { token: "pwmcp_mock" };
  });
  on("POST", "/settings/test-target", async (req) => {
    need(req, "admin");
    await sleep(1200);
    const addr = String(req.body?.addr ?? "");
    if (!addr) fail(400, "Adress feelt.");
    const port = Number(req.body?.port ?? 22) || 22;
    if (!db.hostKeys.some((h) => h.host === hostField(addr, port)) && addr.startsWith("198.51.100.")) return { ok: false, text: "Host-Schlëssel net bekannt – ophuelen.", hostkey_unknown: true, addr, port };
    return addr.includes("203.") ? { ok: false, text: `${addr}: SSH Timeout no 10 s` } : { ok: true, text: `${addr}: SSH ok, Debian 13` };
  });

  // SSH keys and host keys
  const KEYNAME = /^[a-z0-9_-]{1,40}$/;
  const usedBy = (name: string) => {
    const tg = db.settings.targets;
    return [...tg.pve_nodes, ...tg.ssh_hosts, ...tg.unraid].filter((h) => (h.key || "default") === name).map((h) => h.name);
  };
  const fakeFp = () => "SHA256:" + Array.from({ length: 43 }, () => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[Math.floor(Math.random() * 62)]).join("");
  on("GET", "/ssh/keys", (req) => (need(req, "admin"), db.sshKeys.map((k) => ({ ...k, used_by: usedBy(k.name) }))));
  on("POST", "/ssh/keys", async (req) => {
    const a = need(req, "admin");
    const b = req.body ?? {};
    const name = String(b.name ?? "");
    if (!KEYNAME.test(name)) fail(400, "Numm: kleng Buschtawen, Zuelen, - an _ (max. 40).");
    if (db.sshKeys.some((k) => k.name === name)) fail(409, `De Schlëssel „${name}“ gëtt et schonn.`);
    if (!b.generate) {
      const pk = String(b.private_key ?? "");
      if (!pk.includes("PRIVATE KEY")) fail(400, "Dat ass kee private Schlëssel.");
      if (pk.includes("ENCRYPTED") || pk.includes("aes256")) fail(400, "De Schlëssel huet e Passwuert. Patchwarden brauch e Schlëssel ouni Passwuert.");
    }
    await sleep(600);
    const k = { name, type: "ED25519", fingerprint: fakeFp(), comment: String(b.comment || `patchwarden-${name}`), created: now(), source: b.generate ? "generated" : "uploaded",
      readonly: false, public_key: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock${name}KeyOnlyForTheMockMode ${b.comment || `patchwarden-${name}`}`, used_by: [] } as const;
    db.sshKeys.push({ ...k, used_by: [] });
    db.addAudit(a.username, "ssh", `Schlëssel ${name} (${k.source})`);
    return { name, type: k.type, fingerprint: k.fingerprint, public_key: k.public_key };
  });
  on("DELETE", "/ssh/keys/:name", (req, m) => {
    const a = need(req, "admin");
    const name = decodeURIComponent(m[1]);
    if (name === "default") fail(400, "De Standard-Schlëssel kënnt aus /secrets a kann hei net geläscht ginn.");
    const i = db.sshKeys.findIndex((k) => k.name === name);
    if (i < 0) fail(404, "Onbekannte Schlëssel.");
    const used = usedBy(name);
    if (used.length) fail(409, `De Schlëssel gëtt nach gebraucht vun: ${used.join(", ")}`);
    db.sshKeys.splice(i, 1);
    db.addAudit(a.username, "ssh", `Schlëssel ${name} geläscht`);
    return { ok: true };
  });
  const hostField = (addr: string, port: number) => (port === 22 ? addr : `[${addr}]:${port}`);
  on("GET", "/ssh/hostkeys", (req) => (need(req, "admin"), db.hostKeys));
  on("POST", "/ssh/hostkeys/scan", async (req) => {
    need(req, "admin");
    const addr = String(req.body?.addr ?? "").trim();
    const port = Number(req.body?.port ?? 22) || 22;
    if (!addr) fail(400, "Ongëlteg Adress.");
    await sleep(900);
    if (addr.startsWith("203.")) fail(502, "Keng Host-Schlësselen kritt. Adress a Port kontrolléieren.");
    const host = hostField(addr, port);
    const known = new Set(db.hostKeys.filter((h) => h.host === host).map((h) => h.key));
    const keys = [`ssh-ed25519 AAAAmock${addr.replace(/\W/g, "")}ed`, `ecdsa-sha2-nistp256 AAAAmock${addr.replace(/\W/g, "")}ec`, `ssh-rsa AAAAmock${addr.replace(/\W/g, "")}rsa`];
    return { addr, port, host, keys: keys.map((k) => ({ key: k, type: k.split(" ")[0], fingerprint: fakeFp(), known: known.has(k) })) };
  });
  on("POST", "/ssh/hostkeys/trust", (req) => {
    const a = need(req, "admin");
    const addr = String(req.body?.addr ?? "").trim();
    const port = Number(req.body?.port ?? 22) || 22;
    const keys: string[] = Array.isArray(req.body?.keys) ? req.body.keys : [];
    if (!keys.length) fail(400, "Keng Schlësselen ausgewielt.");
    const host = hostField(addr, port);
    db.hostKeys = [...db.hostKeys.filter((h) => !(h.managed && h.host === host)), ...keys.map((k) => ({ host, type: k.split(" ")[0], key: k, fingerprint: fakeFp(), managed: true }))];
    db.addAudit(a.username, "ssh", `Host-Schlëssel ${host} (${keys.length})`);
    return { host, keys: keys.length };
  });
  on("DELETE", "/ssh/hostkeys", (req) => {
    const a = need(req, "admin");
    const host = hostField(String(req.body?.addr ?? ""), Number(req.body?.port ?? 22) || 22);
    const before = db.hostKeys.length;
    db.hostKeys = db.hostKeys.filter((h) => !(h.managed && h.host === host));
    if (db.hostKeys.length === before) fail(404, "Dee Host-Schlëssel steet net an der verwalter Lëscht.");
    db.addAudit(a.username, "ssh", `Host-Schlëssel ${host} ewech`);
    return { host };
  });

  // users
  on("GET", "/users", (req) => (need(req, "admin"), db.users.map(({ password: _p, ...u }) => u)));
  on("POST", "/users", (req) => {
    const a = need(req, "admin");
    const b = req.body ?? {};
    const username = String(b.username ?? "").trim();
    if (!/^[a-z0-9._-]{2,32}$/.test(username)) fail(400, "Benotzernumm: 2–32 Zeechen, kleng Buschtawen, Zuelen, . _ -");
    if (db.users.some((u) => u.username === username)) fail(409, "Dee Benotzer gëtt et schonn.");
    const u: MockUser = { id: "u" + (db.users.length + 1) + Date.now() % 1000, username, display: String(b.display || username), role: (b.role as Role) ?? "viewer", auth: "local", totp: false, disabled: false, last_login: null, created: now(), password: String(b.password ?? "") };
    db.users.push(u);
    db.addAudit(a.username, "users", `${username} ugeluecht (${u.role})`);
    return { ok: true };
  });
  on("PATCH", "/users/:id", (req, m) => {
    const a = need(req, "admin");
    const u = db.users.find((x) => x.id === m[1]) ?? fail(404, "Dee Benotzer gëtt et net.");
    const b = req.body ?? {};
    if (u.id === a.id && (b.disabled === true || (b.role && b.role !== "admin"))) fail(409, "Du kanns dech net selwer ausspären.");
    if (b.role) u.role = b.role as Role;
    if (typeof b.disabled === "boolean") u.disabled = b.disabled;
    if (typeof b.display === "string") u.display = b.display;
    if (typeof b.password === "string") u.password = b.password;
    db.addAudit(a.username, "users", `${u.username}: ${Object.keys(b).join(", ")}`);
    return { ok: true };
  });
  on("DELETE", "/users/:id", (req, m) => {
    const a = need(req, "admin");
    const i = db.users.findIndex((x) => x.id === m[1]);
    if (i < 0) fail(404, "Dee Benotzer gëtt et net.");
    if (db.users[i].id === a.id) fail(409, "Du kanns dech net selwer läschen.");
    db.addAudit(a.username, "users", `${db.users[i].username} geläscht`);
    db.users.splice(i, 1);
    return { ok: true };
  });
  on("POST", "/users/:id/reset-totp", (req, m) => {
    const a = need(req, "admin");
    const u = db.users.find((x) => x.id === m[1]) ?? fail(404, "Dee Benotzer gëtt et net.");
    u.totp = false;
    db.addAudit(a.username, "users", `${u.username}: TOTP zréckgesat`);
    return { ok: true };
  });

  // audit + system
  on("GET", "/audit", (req, _m, q) => {
    need(req, "admin");
    const s = (q.get("q") ?? "").toLowerCase();
    const limit = Number(q.get("limit") ?? 200);
    return db.audit.filter((a) => !s || `${a.user} ${a.ip} ${a.action} ${a.detail}`.toLowerCase().includes(s)).slice(0, limit);
  });
  on("GET", "/system", (req) => {
    need(req, "admin");
    return {
      version: "2.0.0-mock", python: "3.13.1", trivy: "0.77.0", trivy_db: db.meta.trivy_db, data_bytes: 182_331_904, inventory_bytes: 68_641_029,
      uptime_s: Math.round((Date.now() - db.started) / 1000) + 3 * 86400 + 4711,
      threads: { scheduler: true, runner: true, sse: true, hermes: !db.scanRunning || Math.random() > 0.5 },
      log: db.log,
    };
  });

  async function readBody(req: Req): Promise<Record<string, unknown> | undefined> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    if (!chunks.length) return undefined;
    try {
      return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
    } catch {
      return undefined;
    }
  }

  return {
    name: "patchwarden-mock-api",
    apply: "serve",
    configResolved(cfg) {
      db = new MockDb(path.join(cfg.root, "mock", "data"));
      setInterval(() => db.addLog(`sse: ${sse.size} Clienten`), 15_000).unref();
    },
    configureServer(server) {
      server.middlewares.use("/api", async (req: Req, res: ServerResponse) => {
        const url = new URL(req.url ?? "/", "http://mock");
        const method = req.method ?? "GET";
        const json = (status: number, body: Json, cookie?: string) => {
          res.statusCode = status;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          if (cookie) res.setHeader("Set-Cookie", cookie);
          res.end(JSON.stringify(body));
        };

        if (url.pathname === "/events" && method === "GET") {
          if (!user(req)) return json(401, { error: "login" });
          res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
          res.write(`retry: 3000\n\n`);
          res.write(`event: state\ndata: ${JSON.stringify({ busy: !!db.progress, scan_running: db.scanRunning })}\n\n`);
          res.write(`event: progress\ndata: ${JSON.stringify(db.progress)}\n\n`);
          sse.add(res);
          const ka = setInterval(() => res.write(`: keep-alive ${iso(new Date())}\n\n`), 20_000);
          req.on("close", () => {
            clearInterval(ka);
            sse.delete(res);
          });
          return;
        }

        if (method !== "GET" && req.headers["x-patchwarden"] !== "1") return json(403, { error: "Header X-Patchwarden feelt." });
        req.body = method === "GET" ? undefined : await readBody(req);
        await sleep(120 + Math.random() * 280);
        for (const [m, re, h] of routes) {
          if (m !== method) continue;
          const match = re.exec(url.pathname);
          if (!match) continue;
          try {
            const out = (await h(req, match, url.searchParams)) as Record<string, unknown>;
            const cookie = out && typeof out === "object" && "__cookie" in out ? String(out.__cookie) : undefined;
            if (cookie) delete out.__cookie;
            return json(200, out, cookie);
          } catch (e) {
            if (e instanceof HttpError) return json(e.status, e.body);
            console.error(e);
            return json(500, { error: "Interne Feeler am Mock." });
          }
        }
        json(404, { error: "Dësen Endpoint gëtt et net." });
      });
    },
  };
}

export type { Progress };
