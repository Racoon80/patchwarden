// API types – mirror of docs/API.md. Keep in sync with the backend.
// Times are local ISO strings without zone (Europe/Luxembourg), e.g. "2026-12-17T05:30:00".

export type IsoLocal = string;
export type Role = "viewer" | "approver" | "admin";
export type AuthKind = "local" | "oidc";

export interface ApiError {
  error: string;
  totp_required?: boolean;
}

export interface Ok {
  ok: true;
}

// ---------------------------------------------------------------- auth
export interface AuthConfig {
  local: boolean;
  oidc: { enabled: boolean; label: string };
}
export interface LoginBody {
  username: string;
  password: string;
  totp?: string;
}
export interface Me {
  username: string;
  display: string;
  role: Role;
  auth: AuthKind;
  totp: boolean;
}
export interface TotpStart {
  secret: string;
  uri: string;
}

// ---------------------------------------------------------------- shared enums
export type TargetKind = "docker" | "lxc" | "pve-node" | "vps" | "unraid" | "windows" | "linux";
export type ItemStatus = "open" | "queued" | "rejected" | "snoozed" | "done" | "failed" | "gone" | "rebooting";
export type ItemAction = "docker-pull" | "pkg-upgrade" | "unraid-os" | "reboot";
export type Level = 1 | 2 | 3 | 4;
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type Origin = "night" | "web";
export type Via = "web" | "hermes" | "night";
export type RunResult = "done" | "rolledback" | "broken" | "failed" | "unchanged" | "rebooting";

// ---------------------------------------------------------------- dashboard + progress
export interface DashboardCounts {
  open: number;
  queued: number;
  rejected: number;
  snoozed: number;
  manual: number;
  critical: number;
  kev: number;
  reboot: number;
}
export interface RunSummary {
  started: IsoLocal;
  finished: IsoLocal | null;
  done: number;
  failed: number;
  rolledback: number;
  skipped: number;
  stopped: string | null;
}
export interface Progress {
  id: string;
  name: string;
  pos: number;
  total: number;
  origin: Origin;
  started: IsoLocal;
  step: string;
  step_at: IsoLocal;
  done: { name: string; result: RunResult }[];
  waiting: { id: string; name: string }[];
}
export type AttentionLevel = "error" | "warn" | "info";
export interface Attention {
  level: AttentionLevel;
  text: string;
  link?: string | null;
}
export interface Dashboard {
  counts: DashboardCounts;
  targets: { total: number; by_kind: Partial<Record<TargetKind, number>>; skipped: number; errors: number };
  scan: { last: IsoLocal | null; next: IsoLocal | null; trivy_db: IsoLocal | null; running: boolean };
  night: { enabled: boolean; next: IsoLocal | null; window_end: string; last: RunSummary | null };
  busy: boolean;
  progress: Progress | null;
  stuck: string[];
  attention: Attention[];
}

// ---------------------------------------------------------------- items
export interface Vuln {
  cve: string;
  score: number | null;
  severity: Severity;
  pkg: string;
  installed: string;
  fixed: string;
  title: string;
  kev?: boolean;
  epss?: number;
}
export interface PackageUpgrade {
  pkg: string;
  from: string;
  to: string;
  security: boolean;
}
export interface Item {
  id: string;
  num: number;
  status: ItemStatus;
  kind: TargetKind;
  host: string;
  name: string;
  app: string;
  target: string;
  action: ItemAction;
  what: string;
  level: Level;
  epss?: number | null;
  n_crit: number;
  n_high: number;
  n_fix: number;
  kev: string[];
  reboot: boolean;
  manual: string | null;
  night_note: string | null;
  created: IsoLocal;
  decided: IsoLocal | null;
  decided_by: string | null;
  via: Via | null;
  snooze_until: string | null;
  note: string | null;
  top: Vuln[];
  /** the host patchwarden runs on: rebooting it takes this page down too */
  self_host?: boolean;
  /** ssh_hosts entry marked "gateway": outside access drops while it reboots */
  gateway?: boolean;
  packages?: PackageUpgrade[];
  /** "install": queued to install only, the restart stays open */
  stage?: "install" | null;
  /** installing and restarting can be two steps */
  installable?: boolean;
  /** packages already in the target's cache since */
  downloaded?: IsoLocal | null;
}
export interface ItemHistory {
  at: IsoLocal;
  what: string;
  by: string;
}
export interface LastRun {
  result: RunResult;
  why: string | null;
  backup: string | null;
  rollback_tag: string | null;
  error: string | null;
}
export interface ItemDetail extends Item {
  vulns: Vuln[];
  target_info: Partial<InventoryTarget> & { id: string };
  history: ItemHistory[];
  last_run: LastRun | null;
}
export type ActAction = "now" | "install" | "night" | "reject" | "undo" | "snooze";
export interface ActBody {
  action: ActAction;
  ids: string[];
  until?: string;
  note?: string;
}
export interface ActResult {
  ok: true;
  changed: number;
  skipped: number;
  text: string;
}

// ---------------------------------------------------------------- inventory
export interface VulnCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  fixable: number;
  kev: number;
}
export interface InventoryTarget {
  id: string;
  kind: TargetKind;
  host: string;
  name: string;
  version?: string | null;
  image?: string | null;
  state?: string | null;
  update: boolean;
  vulns: VulnCounts;
  open_item: string | null;
  error: string | null;
  compose_project?: string | null;
  os?: string | null;
  kernel?: string | null;
}
export interface SkippedTarget {
  id: string;
  name: string;
  why: string;
}
export interface Inventory {
  at: IsoLocal;
  targets: InventoryTarget[];
  skipped: SkippedTarget[];
}
export interface InventoryDetail extends Omit<InventoryTarget, "vulns"> {
  vulns: Vuln[];
  vuln_counts?: VulnCounts;
  upgradable: PackageUpgrade[];
  items: Item[];
  [extra: string]: unknown;
}

// ---------------------------------------------------------------- CVE view
export interface CveTarget {
  id: string;
  name: string;
  host: string;
  pkg: string;
  installed: string;
  fixed: string;
}
export interface CveRow {
  cve: string;
  severity: Severity;
  score: number | null;
  title: string;
  kev: boolean;
  epss?: number;
  fixable: boolean;
  targets: CveTarget[];
  count: number;
}

export type AgentOs = "unraid" | "windows" | "linux";
/** Agents: hosts that call Patchwarden themselves (GET /api/settings/agents). server = null: no outside address set. */
export interface AgentList {
  server: string | null;
  agents: { name: string; created: IsoLocal; last_seen: IsoLocal | null; version: string | null; online: boolean; os: AgentOs }[];
}

/** An AI that may connect to /mcp (GET /api/settings/mcp-tokens); the token itself is shown once. */
export interface McpToken {
  id: number;
  name: string;
  created: IsoLocal;
  last_used: IsoLocal | null;
}

/** A program version without security fixes (ended) or soon without (GET /api/eol). */
export interface EolRow {
  program: string;
  cycle: string;
  until: string | null;
  type: string;
  ended: boolean;
  targets: { id: string; name: string; host: string; version: string }[];
}

/** One installed package on one target (GET /api/software). type "env" = program version named by the image itself. */
export interface SoftwareRow {
  id: string;
  kind: string;
  host: string;
  target: string;
  pkg: string;
  version: string;
  type: string;
}

// ---------------------------------------------------------------- runs
export interface RunListEntry {
  file: string;
  started: IsoLocal;
  finished: IsoLocal | null;
  origin: Origin;
  dry: boolean;
  done: number;
  failed: number;
  rolledback: number;
  skipped: number;
  stopped: string | null;
}
export interface RunItemResult {
  num: number;
  name: string;
  result: RunResult;
  why: string | null;
  error: string | null;
  backup: string | null;
  rollback_tag: string | null;
  image?: string | null;
  old_image?: string | null;
  new_image?: string | null;
  mode?: string | null;
}
export interface RunDetail {
  file: string;
  started: IsoLocal;
  finished: IsoLocal | null;
  origin: Origin;
  dry: boolean;
  results: RunItemResult[];
  skipped: { num: number; name: string; why: string }[];
  stopped: string | null;
}

// ---------------------------------------------------------------- SSE
export interface StateEvent {
  busy: boolean;
  scan_running: boolean;
}
export type ChangedWhat = "items" | "inventory" | "runs";
export interface ChangedEvent {
  what: ChangedWhat;
}

// ---------------------------------------------------------------- backups
export interface BackupFile {
  name: string;
  bytes: number;
  sha256: string;
}
export interface Backup {
  target: string;
  prefix: string;
  at: IsoLocal;
  files: BackupFile[];
  kind: string;
}
export interface VerifyResult {
  ok: boolean;
  text: string;
}

// ---------------------------------------------------------------- settings
/** Optional SSH settings of a host (defaults: root, 22, no jump, key "default"). */
export interface SshOpts {
  user?: string;
  port?: number;
  /** name of another configured host, or user@addr[:port] */
  jump?: string;
  key?: string;
}
export interface NamedAddr extends SshOpts {
  name: string;
  addr: string;
}
export interface SshHost extends NamedAddr {
  kind: string;
  /** outside access goes through this host: warn before it reboots */
  gateway?: boolean;
  /** own heading on the settings page */
  group?: string;
}
export interface UnraidHost extends NamedAddr {
  docker: "local" | "ssh" | "agent";
}
export interface LibvirtSettings extends SshOpts {
  host: string;
  addr: string;
  map: Record<string, string>;
  note: Record<string, string>;
}
export interface Settings {
  schedule: {
    scan_time: string;
    night_time: string;
    night_last_start: string;
    night_pve_last_start: string;
    night_unraid_last_start: string;
    night_run_enabled: boolean;
  };
  run: { stable_seconds: number; rollback_keep_days: number; min_free_gb: number; max_image_gb: number; night_exclude: string[] };
  report: { enabled: boolean; time: string; only_new: boolean };
  targets: { pve_nodes: NamedAddr[]; ssh_hosts: SshHost[]; unraid: UnraidHost[]; libvirt: LibvirtSettings };
  api: { clients: string[]; token_set: boolean };
  oidc: {
    enabled: boolean;
    issuer: string;
    client_id: string;
    secret_set: boolean;
    label: string;
    role_claim: string;
    role_map: Record<string, Role>;
    default_role: Role;
  };
  web: { public_url: string; session_hours: number };
}
type DeepPartial<T> = { [K in keyof T]?: T[K] extends object ? (T[K] extends unknown[] ? T[K] : DeepPartial<T[K]>) : T[K] };
/** PUT body: partial settings; the OIDC secret is write-only. */
export type SettingsPatch = DeepPartial<Omit<Settings, "oidc">> & {
  oidc?: DeepPartial<Settings["oidc"]> & { client_secret?: string };
};
export interface TestTargetBody extends SshOpts {
  kind: string;
  addr: string;
}
export interface TestTargetResult {
  ok: boolean;
  text: string;
  /** the host key is not trusted yet: offer to fetch it */
  hostkey_unknown?: boolean;
  addr?: string;
  port?: number;
}

// ---------------------------------------------------------------- SSH keys and host keys
export interface SshKey {
  name: string;
  type: string;
  fingerprint: string;
  comment: string;
  created: IsoLocal | null;
  source: "secrets" | "generated" | "uploaded";
  readonly: boolean;
  public_key: string;
  used_by: string[];
}
export interface SshKeyNew {
  name: string;
  generate?: boolean;
  comment?: string;
  private_key?: string;
}
export interface SshKeyCreated {
  name: string;
  type: string;
  fingerprint: string;
  public_key: string;
}
export interface HostKey {
  host: string;
  type: string;
  key: string;
  fingerprint: string;
  managed: boolean;
}
export interface HostKeyScan {
  addr: string;
  port: number;
  host: string;
  keys: { key: string; type: string; fingerprint: string; known: boolean }[];
}

// ---------------------------------------------------------------- users, audit, system
export interface User {
  id: string;
  username: string;
  display: string;
  role: Role;
  auth: AuthKind;
  totp: boolean;
  disabled: boolean;
  last_login: IsoLocal | null;
  created: IsoLocal;
}
export interface NewUser {
  username: string;
  display: string;
  role: Role;
  password: string;
}
export interface UserPatch {
  role?: Role;
  disabled?: boolean;
  display?: string;
  password?: string;
}
export interface AuditEntry {
  at: IsoLocal;
  user: string;
  ip: string;
  action: string;
  detail: string;
}
export interface SystemInfo {
  version: string;
  python: string;
  trivy: string;
  trivy_db: IsoLocal | null;
  data_bytes: number;
  inventory_bytes: number;
  uptime_s: number;
  threads: Record<string, boolean>;
  log: string[];
}
