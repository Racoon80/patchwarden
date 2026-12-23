// All status wording in one place. Texts are marked with tk() and translated when read (translated() proxy).
import { t, tk } from "../i18n";
import type { ActAction, AttentionLevel, ItemStatus, Level, Origin, Role, RunResult, Severity, TargetKind, Via } from "../api/types";

/** Read-time translation: every string value (also nested label/short) goes through t(). */
function translated<T extends object>(o: T): T {
  return new Proxy(o, {
    get(target, key, recv) {
      const v = Reflect.get(target, key, recv);
      if (typeof v === "string") return t(v);
      if (v && typeof v === "object") return translated(v);
      return v;
    },
  });
}

export const KIND: Record<TargetKind, string> = {
  docker: "Docker",
  lxc: "LXC",
  "pve-node": "Proxmox",
  vps: "VPS",
  unraid: "Unraid",
  windows: "Windows",
  linux: "Linux",
};
export const kindLabel = (k: string) => KIND[k as TargetKind] ?? k;

export const STATUS: Record<ItemStatus, string> = translated({
  open: tk("Op"),
  queued: tk("Fir d'Nuecht"),
  rejected: tk("Ofgeleent"),
  snoozed: tk("Verschafft"),
  done: tk("Gemaach"),
  failed: tk("Feeler|Status"),
  gone: tk("Net méi néideg"),
  rebooting: tk("Neistart"),
});

export const LEVEL: Record<Level, { label: string; short: string; tone: string; icon: string }> = translated({
  4: { label: tk("Kritesch"), short: tk("Kritesch"), tone: "crit", icon: "▲" },
  3: { label: tk("Héich"), short: tk("Héich"), tone: "high", icon: "◆" },
  2: { label: tk("Aner Lücken"), short: tk("Mëttel"), tone: "med", icon: "●" },
  1: { label: tk("Just nei Versioun"), short: tk("Versioun"), tone: "info", icon: "○" },
});

export const SEVERITY: Record<Severity, { label: string; tone: string; icon: string }> = translated({
  CRITICAL: { label: tk("Kritesch"), tone: "crit", icon: "▲" },
  HIGH: { label: tk("Héich"), tone: "high", icon: "◆" },
  MEDIUM: { label: tk("Mëttel"), tone: "med", icon: "●" },
  LOW: { label: tk("Niddreg"), tone: "low", icon: "○" },
  UNKNOWN: { label: tk("Onbekannt"), tone: "low", icon: "?" },
});
export const sevOf = (s: string): Severity => (s in SEVERITY ? (s as Severity) : "UNKNOWN");

export const RESULT: Record<RunResult, { label: string; tone: string; icon: string }> = translated({
  done: { label: tk("gemaach"), tone: "ok", icon: "✓" },
  rolledback: { label: tk("zréckgerullt"), tone: "warn", icon: "↩" },
  broken: { label: tk("kaput, Hand néideg"), tone: "bad", icon: "✕" },
  failed: { label: tk("net gemaach"), tone: "warn", icon: "!" },
  unchanged: { label: tk("näischt geännert"), tone: "warn", icon: "=" },
  rebooting: { label: tk("Neistart"), tone: "info", icon: "↻" },
});
export const resultOf = (r: string) => (r in RESULT ? RESULT[r as RunResult] : { label: r, tone: "info", icon: "·" });

export const ORIGIN: Record<Origin, string> = translated({ night: tk("Nuetslaf"), web: tk("Vun hei") });
export const VIA: Record<Via, string> = translated({ web: tk("Web"), hermes: tk("Hermes"), night: tk("Nuetslaf") });

export const ROLE: Record<Role, string> = translated({ viewer: tk("Kucken"), approver: tk("Entscheeden"), admin: tk("Admin") });
export const ROLE_HINT: Record<Role, string> = translated({
  viewer: tk("Gesäit alles, kann näischt änneren."),
  approver: tk("Entscheet iwwer Updaten a start Scans."),
  admin: tk("Alles, och Astellungen a Benotzer."),
});

export const ACT_DONE: Record<ActAction, string> = translated({
  now: tk("Geet lass."),
  install: tk("Gëtt installéiert, Neistart méi spéit."),
  night: tk("Gëtt d'Nuecht gemaach."),
  reject: tk("Gëtt net gemaach."),
  undo: tk("Steet erëm op der Lëscht."),
  snooze: tk("Verschafft."),
});

export const ATTENTION_TONE: Record<AttentionLevel, string> = { error: "bad", warn: "warn", info: "info" };

export const nvd = (cve: string) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
