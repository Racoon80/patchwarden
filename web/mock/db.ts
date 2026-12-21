// In-memory mock database for `npm run dev` (mode "mock"). Never part of the production build.
import fs from "node:fs";
import path from "node:path";
import type {
  AuditEntry,
  HostKey,
  SshKey,
  Backup,
  CveRow,
  Item,
  Me,
  Progress,
  RunDetail,
  RunItemResult,
  Settings,
  SkippedTarget,
  User,
  Vuln,
  VulnCounts,
  PackageUpgrade,
  TargetKind,
  Severity,
} from "../src/api/types.ts";

export interface RawTarget {
  id: string;
  kind: TargetKind;
  host: string;
  name: string;
  image?: string;
  version?: string;
  latest?: string;
  state?: string;
  compose_project?: string;
  os?: string;
  kernel?: string;
  reboot_required?: boolean;
  size?: number;
  locally_built?: boolean;
  vmid?: number;
  changelog?: string;
  created?: string;
  vulns_count: VulnCounts & Record<string, number>;
  vulns_total: number;
  vulns_sample: Vuln[];
  upgradable: PackageUpgrade[];
  update_available: boolean;
}
interface RawCve {
  cve: string;
  kev?: boolean;
  severity: Severity;
  score: number | null;
  title: string;
  fixable: boolean;
  count: number;
  targets: [string, string, string, string][];
}
interface Meta {
  inventory_at: string;
  trivy_db: string;
  last_scan: string;
  stuck: string[];
  skipped: SkippedTarget[];
}

export interface MockUser extends User {
  password: string;
}

const pad = (n: number) => String(n).padStart(2, "0");
export function iso(d: Date): string {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
export const now = () => iso(new Date());
function at(daysAgo: number, hh: number, mm: number): string {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  d.setHours(hh, mm, Math.floor(Math.random() * 50), 0);
  return iso(d);
}
function nextAt(hhmm: string): string {
  const [h, m] = hhmm.split(":").map(Number);
  const d = new Date();
  d.setHours(h, m, 0, 0);
  if (d.getTime() <= Date.now()) d.setDate(d.getDate() + 1);
  return iso(d);
}
export { nextAt };

function load<T>(dir: string, name: string): T {
  return JSON.parse(fs.readFileSync(path.join(dir, name + ".json"), "utf8")) as T;
}

export class MockDb {
  items: Item[];
  targets: RawTarget[];
  cves: RawCve[];
  meta: Meta;
  runs: RunDetail[];
  backups: Backup[];
  users: MockUser[];
  audit: AuditEntry[];
  log: string[];
  settings: Settings;
  sshKeys: SshKey[] = [
    { name: "default", type: "ED25519", fingerprint: "SHA256:k3Vx9mQe2bN7yT1rZp0aWc8dLf5hJ4sUo6iGvXqRtYc", comment: "patchwarden@tower", created: null, source: "secrets", readonly: true,
      public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockDefaultKeyOnlyForTheMockModeXXXXXXXXXXXX patchwarden@tower", used_by: [] },
    { name: "vps", type: "ED25519", fingerprint: "SHA256:Qm4bT8wZ1nC5vR2xY7kL0pH3sD6fG9jE1aU4iO8tWq", comment: "patchwarden-vps", created: "2026-12-10T09:12:00", source: "generated", readonly: false,
      public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockVpsKeyOnlyForTheMockModeYYYYYYYYYYYYYYYY patchwarden-vps", used_by: [] },
  ];
  hostKeys: HostKey[] = [
    { host: "192.0.2.31", type: "ssh-ed25519", key: "ssh-ed25519 AAAAmockpve1", fingerprint: "SHA256:pve1Xk2mQ9sT4vB7nC1zR8yL5wH3dF6gJ0aE2iU9oPq", managed: false },
    { host: "192.0.2.33", type: "ssh-ed25519", key: "ssh-ed25519 AAAAmockpve2", fingerprint: "SHA256:pve2Ab3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ", managed: false },
    { host: "[198.51.100.7]:2222", type: "ssh-ed25519", key: "ssh-ed25519 AAAAmockvps", fingerprint: "SHA256:vpsZz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8Nn7M", managed: true },
  ];
  history = new Map<string, { at: string; what: string; by: string }[]>();
  progress: Progress | null = null;
  scanRunning = false;
  lastScan: string;
  started = Date.now();
  totpPending = new Map<string, string>();

  constructor(dataDir: string) {
    this.items = load<Item[]>(dataDir, "items").map((i) => ({ ...i, self_host: i.host === "tower", gateway: i.name === "vps-gateway" }));
    this.targets = load<RawTarget[]>(dataDir, "targets");
    this.cves = load<RawCve[]>(dataDir, "cves");
    this.meta = load<Meta>(dataDir, "meta");
    this.lastScan = this.meta.last_scan;
    const rawRuns = load<(RunDetail & { results: RunItemResult[] })[]>(dataDir, "runs");
    this.runs = [...rawRuns, ...this.fakeRuns()].sort((a, b) => b.file.localeCompare(a.file));
    this.decorate();
    this.backups = this.fakeBackups();
    this.users = this.fakeUsers();
    this.audit = this.fakeAudit();
    this.log = this.fakeLog();
    this.settings = defaultSettings();
  }

  /** Make the real sample a bit richer so every UI state can be seen. */
  private decorate() {
    const pg = this.items.find((i) => i.name === "netbox-postgres");
    if (pg) Object.assign(pg, { status: "open", decided: null, decided_by: null, via: null });
    // a few rejected / snoozed / failed for the tabs
    const gone = this.items.filter((i) => i.status === "gone");
    if (gone[0]) Object.assign(gone[0], { status: "rejected", decided: at(2, 9, 12), decided_by: "admin", via: "web", note: "Brauch déi al Versioun fir de Plugin." });
    if (gone[1]) Object.assign(gone[1], { status: "snoozed", snooze_until: iso(new Date(Date.now() + 6 * 864e5)).slice(0, 10), decided: at(1, 18, 2), decided_by: "anna", via: "web", note: "No de Feierdeeg." });
    if (gone[2]) Object.assign(gone[2], { status: "failed", night_note: "Image ze grouss (23 GB > 20 GB)", decided: at(1, 21, 40), decided_by: "admin", via: "hermes" });
    if (gone[3]) Object.assign(gone[3], { status: "done", decided: at(3, 8, 0), decided_by: "admin", via: "web" });
    if (gone[4]) Object.assign(gone[4], { status: "done", decided: at(4, 8, 0), decided_by: "hermes", via: "hermes" });
    const unraid = this.items.find((i) => i.kind === "unraid" && i.host === "nas2");
    if (unraid) Object.assign(unraid, { status: "open", manual: "Unraid OS gëtt nëmmen um Weekend gemaach – mat der Hand" });
    const q = this.items.filter((i) => i.status === "queued");
    if (q[3]) q[3].night_note = "Leschte Laf: Zäitfënster eriwwer, bleift an der Schlaang";
    for (const it of this.items) {
      this.history.set(it.id, [
        { at: it.created, what: "fonnt beim Scan", by: "scan" },
        ...(it.decided ? [{ at: it.decided, what: statusWord(it.status), by: it.decided_by ?? "admin" }] : []),
      ]);
    }
    const err = this.targets.find((t) => t.kind === "lxc" && t.name.includes("CT1"));
    if (err) (err as RawTarget & { error?: string }).error = "SSH: Connection timed out";
    const err2 = this.targets.find((t) => t.kind === "docker" && t.state === "exited");
    if (err2) (err2 as RawTarget & { error?: string }).error = "Trivy: Image net fonnt";
  }

  private fakeRuns(): RunDetail[] {
    const mk = (days: number, hh: number, mm: number, origin: "night" | "web", results: RunItemResult[], skipped: RunDetail["skipped"] = [], stopped: string | null = null): RunDetail => {
      const s = at(days, hh, mm);
      const d = new Date(s);
      d.setMinutes(d.getMinutes() + 4 + results.length * 3);
      return { file: s.slice(0, 10).replaceAll("-", "") + "-" + s.slice(11, 16).replace(":", ""), started: s, finished: iso(d), origin, dry: false, results, skipped, stopped };
    };
    const r = (num: number, name: string, result: RunItemResult["result"], why: string | null, error: string | null = null): RunItemResult => ({
      num, name, result, why, error,
      backup: `docker_tower_${name}/${at(0, 2, 31).slice(0, 10).replaceAll("-", "")}-0231`,
      rollback_tag: result === "done" || result === "rolledback" ? `pw-rollback/${name}:${at(0, 0, 0).slice(0, 10).replaceAll("-", "")}` : null,
      image: `lscr.io/linuxserver/${name}`, old_image: "sha256:4eeff12a15253f750e34efc4207831523c39949a88a19e0b26dceb72558ea189",
      new_image: "sha256:d308b7d0d62eea0d5d90bb180083d3ebd6aeb1b33138d273d44b66a1bcc8cf7f", mode: "template",
    });
    return [
      mk(8, 2, 30, "night", [r(12, "sonarr", "done", "leeft, healthy"), r(13, "radarr", "done", "leeft, healthy"), r(14, "nextcloud-aio-mastercontainer", "rolledback", "Healthcheck 3× rout, al Versioun leeft erëm", "unhealthy nom Update"), r(15, "jellyfin", "done", "leeft, healthy")], [{ num: 16, name: "authentik", why: "keen neit Image" }]),
      mk(9, 14, 12, "web", [r(30, "ROMM", "done", "leeft"), r(31, "ROMM-redis", "done", "leeft")]),
      mk(10, 2, 30, "night", [r(20, "paperless-ngx", "broken", null, "Container start net, Rollback huet och net geschafft – Hand néideg"), r(21, "gotenberg", "done", "leeft, healthy"), r(22, "tika", "unchanged", "Image war schonn um neiste Stand")], [], "Zäitfënster eriwwer um 04:30 – 3 bleiwen an der Schlaang"),
    ];
  }

  private fakeBackups(): Backup[] {
    const out: Backup[] = [];
    const names = this.items.filter((i) => i.kind === "docker").slice(0, 26);
    names.forEach((it, i) => {
      for (let k = 0; k < 1 + (i % 3); k++) {
        const ts = at(k * 2 + (i % 4), 2, 31 + k);
        const stamp = ts.slice(0, 10).replaceAll("-", "") + "-" + ts.slice(11, 19).replaceAll(":", "");
        out.push({
          target: it.target, kind: "docker", at: ts, prefix: `docker_${it.host}_${it.name}/${stamp}`,
          files: [
            { name: "container.json", bytes: 4200 + i * 37, sha256: hash(it.name + k + "c") },
            { name: "appdata.tar.zst", bytes: Math.round(1.2e6 * (i + 1) * (k + 1) * 3.3), sha256: hash(it.name + k + "a") },
            ...(i % 5 === 0 ? [{ name: "image.tar", bytes: 3.1e8 + i * 1e6, sha256: hash(it.name + k + "i") }] : []),
          ],
        });
      }
    });
    for (const n of ["pve1", "pve2", "vps-gateway", "vps-web"]) {
      const ts = at(1, 2, 45);
      out.push({
        target: n.startsWith("pve") ? `pve:${n}` : `vps:${n}`, kind: n.startsWith("pve") ? "pve-node" : "vps", at: ts,
        prefix: `${n.startsWith("pve") ? "pve" : "vps"}_${n}/${ts.slice(0, 10).replaceAll("-", "")}-0245`,
        files: [{ name: "etc.tar.zst", bytes: 2.4e6, sha256: hash(n + "e") }, { name: "dpkg-selections.txt", bytes: 38211, sha256: hash(n + "d") }],
      });
    }
    return out.sort((a, b) => b.at.localeCompare(a.at));
  }

  private fakeUsers(): MockUser[] {
    return [
      { id: "u1", username: "admin", display: "Admin", role: "admin", auth: "local", totp: true, disabled: false, last_login: at(0, 7, 40), created: "2026-12-10T09:00:00", password: "patchwarden" },
      { id: "u2", username: "anna", display: "Anna", role: "approver", auth: "local", totp: false, disabled: false, last_login: at(1, 19, 3), created: "2026-12-12T11:20:00", password: "patchwarden" },
      { id: "u3", username: "tom", display: "Tom", role: "viewer", auth: "local", totp: false, disabled: false, last_login: at(5, 12, 0), created: "2026-12-12T11:22:00", password: "patchwarden" },
      { id: "u4", username: "marie", display: "Marie", role: "viewer", auth: "oidc", totp: false, disabled: false, last_login: at(2, 8, 15), created: "2026-12-13T08:15:00", password: "" },
      { id: "u5", username: "alt-admin", display: "Alen Admin", role: "admin", auth: "local", totp: false, disabled: true, last_login: null, created: "2026-12-10T09:01:00", password: "patchwarden" },
    ];
  }

  private fakeAudit(): AuditEntry[] {
    const acts: [string, string][] = [
      ["login", "lokal, mat TOTP"], ["act", "night: 12 Updaten"], ["act", "reject: plex"], ["scan", "vun Hand gestart"],
      ["settings", "schedule.night_time 02:00 → 02:30"], ["users", "anna: Roll approver"], ["token", "neien Hermes-Token"],
      ["verify", "docker_tower_sonarr/20261214-023101 ok"], ["logout", ""], ["login", "OIDC (Authentik)"], ["act", "now: metube"],
    ];
    const users = ["admin", "anna", "marie", "hermes"];
    const out: AuditEntry[] = [];
    for (let i = 0; i < 180; i++) {
      const [action, detail] = acts[i % acts.length];
      const d = new Date(Date.now() - i * 37 * 60_000 - (i % 7) * 311_000);
      out.push({ at: iso(d), user: users[i % users.length], ip: users[i % users.length] === "hermes" ? "192.0.2.52" : `192.0.2.${20 + (i % 9)}`, action, detail });
    }
    return out;
  }

  private fakeLog(): string[] {
    const lines: string[] = [];
    const base = Date.now() - 300 * 45_000;
    const msgs = ["scan: docker tower 110 Container", "trivy: DB 2026-12-17T01:08:52 ok", "scheduler: nächste Scan 05:30", "inventory: 207 Ziler, 8 iwwersprongen",
      "items: 12 op, 44 fir d'Nuecht", "sse: 2 Clienten", "hermes: GET /status 192.0.2.52", "web: login admin (lokal)", "runner: idle"];
    for (let i = 0; i < 300; i++) lines.push(`${iso(new Date(base + i * 45_000)).replace("T", " ")} ${msgs[i % msgs.length]}`);
    return lines;
  }

  addLog(msg: string) {
    this.log.push(`${now().replace("T", " ")} ${msg}`);
    if (this.log.length > 300) this.log.splice(0, this.log.length - 300);
  }
  addAudit(user: string, action: string, detail: string) {
    this.audit.unshift({ at: now(), user, ip: "127.0.0.1", action, detail });
  }
  addHistory(id: string, what: string, by: string) {
    const h = this.history.get(id) ?? [];
    h.push({ at: now(), what, by });
    this.history.set(id, h);
  }

  me(u: MockUser): Me {
    return { username: u.username, display: u.display, role: u.role, auth: u.auth, totp: u.totp };
  }

  targetError(t: RawTarget): string | null {
    return (t as RawTarget & { error?: string }).error ?? null;
  }

  /** Full vuln list for one target: real sample, padded from the CVE pool up to the real count. */
  targetVulns(t: RawTarget): Vuln[] {
    const out: Vuln[] = [...t.vulns_sample];
    const seen = new Set(out.map((v) => v.cve + v.pkg));
    const want = Math.min(t.vulns_total, 5000);
    let seed = [...t.id].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
    let guard = 0;
    while (out.length < want && guard++ < want * 4) {
      seed = (seed * 1103515245 + 12345) >>> 0;
      const c = this.cves[seed % this.cves.length];
      const tt = c.targets[seed % c.targets.length];
      const key = c.cve + tt[1];
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ cve: c.cve, severity: c.severity, score: c.score, title: c.title, pkg: tt[1], installed: tt[2], fixed: tt[3], kev: !!c.kev });
    }
    return out;
  }

  cveRows(): CveRow[] {
    const tmap = new Map(this.targets.map((t) => [t.id, t]));
    return this.cves.map((c) => ({
      cve: c.cve, severity: c.severity, score: c.score, title: c.title, fixable: c.fixable, count: c.count,
      kev: !!c.kev,
      targets: c.targets.map(([id, pkg, installed, fixed]) => ({ id, pkg, installed, fixed, name: tmap.get(id)?.name ?? id, host: tmap.get(id)?.host ?? "" })),
    }));
  }
}

export function statusWord(s: string): string {
  return ({ open: "erëm op", queued: "fir d'Nuecht", rejected: "net maachen", snoozed: "verschafft", done: "gemaach", failed: "Feeler", gone: "net méi néideg", rebooting: "Neistart" } as Record<string, string>)[s] ?? s;
}

function hash(s: string): string {
  let h = 0x811c9dc5;
  let out = "";
  for (let r = 0; r < 8; r++) {
    for (const c of s + r) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
    out += h.toString(16).padStart(8, "0");
  }
  return out;
}

export function defaultSettings(): Settings {
  return {
    schedule: { scan_time: "05:30", night_time: "02:30", night_last_start: "04:30", night_pve_last_start: "03:45", night_unraid_last_start: "03:30", night_run_enabled: true },
    run: { stable_seconds: 60, rollback_keep_days: 7, min_free_gb: 50, max_image_gb: 20, night_exclude: ["patchwarden", "Hermes-Agent", "rustfs", "authentik-postgresql"] },
    report: { enabled: true, time: "07:30", only_new: true },
    targets: {
      pve_nodes: [
        { name: "pve1", addr: "192.0.2.31" }, { name: "pve2", addr: "192.0.2.33" }, { name: "pve3", addr: "192.0.2.35" },
        { name: "pve4", addr: "192.0.2.37" }, { name: "pve5", addr: "192.0.2.54" },
      ],
      ssh_hosts: [{ name: "vps-gateway", kind: "vps", addr: "gw.example.org", gateway: true }, { name: "vps-web", kind: "vps", addr: "203.0.113.20" }],
      unraid: [{ name: "tower", addr: "192.0.2.100", docker: "local" }, { name: "nas2", addr: "198.51.100.10", docker: "ssh" }],
      libvirt: {
        host: "tower", addr: "192.0.2.100",
        map: { "PBS-1": "192.0.2.40", Ubuntu: "192.0.2.60" },
        note: { "Home Assistant": "mécht seng Updates selwer", "Windows 11": "Windows – net ënnerstëtzt" },
      },
    },
    api: { clients: ["192.0.2.52"], token_set: true },
    oidc: {
      enabled: true, issuer: "https://auth.example.org/application/o/patchwarden/", client_id: "pw-7f3a9c2e1b", secret_set: true,
      label: "Mat Authentik aloggen", role_claim: "groups",
      role_map: { "patchwarden-admin": "admin", "patchwarden-approver": "approver" }, default_role: "viewer",
    },
    web: { public_url: "https://patchwarden.example.org", session_hours: 12 },
  };
}
