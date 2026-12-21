import {
  forwardRef,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { Icon, type IconName } from "./Icon";
import { LEVEL, SEVERITY, sevOf } from "../lib/labels";
import { errorText } from "../api/client";
import type { Level, VulnCounts } from "../api/types";
import { num } from "../lib/format";
import { t } from "../i18n";

// ---------------------------------------------------------------- buttons
type Variant = "default" | "sun" | "night" | "primary" | "danger" | "ghost" | "danger-ghost";
interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: "sm" | "md" | "lg";
  icon?: IconName;
  busy?: boolean;
  block?: boolean;
}
export const Button = forwardRef<HTMLButtonElement, BtnProps>(function Button(
  { variant = "default", size = "md", icon, busy, block, className, children, disabled, type = "button", ...rest },
  ref,
) {
  const cls = ["btn", variant !== "default" && variant, size !== "md" && size, block && "block", className].filter(Boolean).join(" ");
  return (
    <button ref={ref} type={type} className={cls} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {busy ? <span className="spinner" aria-hidden /> : icon ? <Icon name={icon} size={size === "sm" ? 14 : 16} /> : null}
      {children}
    </button>
  );
});

export function IconButton({ icon, label, size, className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { icon: IconName; label: string; size?: "sm" }) {
  return (
    <button type="button" className={["icon-btn", size, className].filter(Boolean).join(" ")} aria-label={label} title={label} {...rest}>
      <Icon name={icon} size={size === "sm" ? 14 : 16} />
    </button>
  );
}

// ---------------------------------------------------------------- badges
export function Badge({ tone, children, title, square, icon }: { tone?: string; children: ReactNode; title?: string; square?: boolean; icon?: IconName }) {
  return (
    <span className={["badge", tone, square && "square"].filter(Boolean).join(" ")} title={title}>
      {icon && <Icon name={icon} size={12} />}
      {children}
    </span>
  );
}

export function LevelBadge({ level, compact }: { level: Level; compact?: boolean }) {
  const l = LEVEL[level] ?? LEVEL[1];
  return (
    <span className={`level ${l.tone}`} title={t("Niveau {n}: {label}", { n: level, label: l.label })}>
      <span className="level-dot" aria-hidden>
        {l.icon}
      </span>
      {compact ? <span className="sr-only">{l.label}</span> : l.short}
    </span>
  );
}

export function SeverityBadge({ severity, score }: { severity: string; score?: number | null }) {
  const s = SEVERITY[sevOf(severity)];
  return (
    <span className={`badge square ${s.tone}`} title={s.label}>
      <span className="ic" aria-hidden>
        {s.icon}
      </span>
      {s.label}
      {score != null && <span style={{ opacity: 0.8, fontWeight: 500 }}>{score.toFixed(1)}</span>}
    </span>
  );
}

export function KevBadge({ title }: { title?: string }) {
  return (
    <span className="badge kev square" title={title ?? t("Gëtt aktiv ausgenotzt (CISA KEV oder EUVD)")}>
      KEV
    </span>
  );
}

/** Chance of an attack within 30 days (EPSS); only shown from 10 % on, below it says nothing useful. */
export function EpssBadge({ value }: { value?: number | null }) {
  if (!value || value < 0.1) return null;
  return (
    <Badge tone="warn" title={t("Wahrscheinlechkeet, datt déi Lück an den nächsten 30 Deeg ugegraff gëtt (EPSS)")}>
      EPSS {Math.min(99, Math.round(value * 100))} %
    </Badge>
  );
}

/** Four compact severity counters (C/H/M/L). Text + colour, never colour alone. */
export function VulnCountChips({ v, hideLow }: { v: Pick<VulnCounts, "critical" | "high" | "medium" | "low">; hideLow?: boolean }) {
  const parts: [keyof typeof v, string, string][] = [
    ["critical", "crit", t("K")],
    ["high", "high", t("H")],
    ["medium", "med", t("M")],
    ["low", "low", t("N")],
  ];
  return (
    <span
      className="counts"
      aria-label={t("{c} kritesch, {h} héich, {m} mëttel, {l} niddreg", { c: v.critical, h: v.high, m: v.medium, l: v.low })}
      title={t("Kritesch {c} · Héich {h} · Mëttel {m} · Niddreg {l}", { c: v.critical, h: v.high, m: v.medium, l: v.low })}
    >
      {parts
        .filter(([k]) => !(hideLow && k === "low"))
        .map(([k, tone, letter]) => (
          <span key={k} className={`c ${v[k] ? tone : "zero"}`} aria-hidden>
            {v[k] ? `${letter} ${v[k] > 999 ? Math.round(v[k] / 100) / 10 + "k" : v[k]}` : "–"}
          </span>
        ))}
    </span>
  );
}

// ---------------------------------------------------------------- states
export function Spinner({ large, label }: { large?: boolean; label?: string }) {
  return <span className={large ? "spinner lg" : "spinner"} role="status" aria-label={label ?? t("Gëtt gelueden")} />;
}

export function Loading({ rows = 6 }: { rows?: number }) {
  return (
    <div className="loading" aria-busy="true" aria-label={t("Gëtt gelueden")}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${92 - ((i * 13) % 35)}%` }} />
      ))}
    </div>
  );
}

export function Empty({ icon = "box", title, children, tone }: { icon?: IconName; title: string; children?: ReactNode; tone?: "ok" }) {
  return (
    <div className={["empty", tone].filter(Boolean).join(" ")}>
      <div className="empty-ic">
        <Icon name={icon} size={22} />
      </div>
      <h3>{title}</h3>
      {children && <div>{children}</div>}
    </div>
  );
}

export function Alert({ tone = "info", title, children, icon }: { tone?: "bad" | "warn" | "info" | "ok"; title?: ReactNode; children?: ReactNode; icon?: IconName }) {
  return (
    <div className={`alert ${tone}`} role={tone === "bad" ? "alert" : undefined}>
      <Icon name={icon ?? (tone === "ok" ? "check" : tone === "info" ? "info" : "alert")} />
      <div className="alert-body">
        {title && <strong style={{ display: "block" }}>{title}</strong>}
        {children}
      </div>
    </div>
  );
}

export function ErrorBox({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div style={{ padding: 16 }}>
      <Alert tone="bad" title={t("Konnt net gelueden ginn")}>
        <div className="row wrap" style={{ marginTop: 4 }}>
          <span>{errorText(error)}</span>
          {retry && (
            <Button size="sm" icon="refresh" onClick={retry}>
              {t("Nach eng Kéier")}
            </Button>
          )}
        </div>
      </Alert>
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

// ---------------------------------------------------------------- forms
export function Field({ label, hint, error, children, htmlFor }: { label: ReactNode; hint?: ReactNode; error?: string | null; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="field">
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {error ? (
        <span className="err" role="alert">
          {error}
        </span>
      ) : hint ? (
        <span className="hint">{hint}</span>
      ) : null}
    </div>
  );
}

export function Switch({ checked, onChange, label, disabled, hint }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean; hint?: ReactNode }) {
  return (
    <label className="switch">
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="track" aria-hidden />
      <span>
        <span style={{ fontWeight: 600 }}>{label}</span>
        {hint && <span className="mute" style={{ display: "block", fontSize: 12.5 }}>{hint}</span>}
      </span>
    </label>
  );
}

export function Checkbox({ checked, indeterminate, onChange, label, disabled }: { checked: boolean; indeterminate?: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = !!indeterminate;
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      checked={checked}
      disabled={disabled}
      aria-label={label}
      onChange={(e) => onChange(e.target.checked)}
      onClick={(e) => e.stopPropagation()}
    />
  );
}

/** Search box; `hotkey` makes "/" focus it from anywhere. */
export function SearchInput({ value, onChange, placeholder: ph, hotkey = true, width }: { value: string; onChange: (v: string) => void; placeholder?: string; hotkey?: boolean; width?: number }) {
  const placeholder = ph ?? t("Sichen");
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!hotkey) return;
    const h = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      if (document.querySelector("dialog[open]")) return;
      e.preventDefault();
      ref.current?.focus();
      ref.current?.select();
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [hotkey]);
  return (
    <div className="search" style={width ? { width } : undefined}>
      <Icon name="search" size={15} />
      <input
        ref={ref}
        className="input"
        type="search"
        value={value}
        placeholder={placeholder}
        aria-label={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && value) {
            e.stopPropagation();
            onChange("");
          }
        }}
      />
      {hotkey && <Kbd>/</Kbd>}
    </div>
  );
}

export function Select<T extends string>({ value, onChange, options, label, className, disabled }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string; className?: string; disabled?: boolean }) {
  return (
    <select className={["select", className].filter(Boolean).join(" ")} value={value} aria-label={label} disabled={disabled} onChange={(e) => onChange(e.target.value as T)}>
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[]; label: string }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs, label }: { value: T; onChange: (v: T) => void; tabs: { value: T; label: ReactNode; count?: number }[]; label: string }) {
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const i = tabs.findIndex((t) => t.value === value);
    const n = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    onChange(n.value);
    const btn = e.currentTarget.querySelector<HTMLButtonElement>(`[data-tab="${n.value}"]`);
    btn?.focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={onKey}>
      {tabs.map((t) => (
        <button key={t.value} type="button" role="tab" data-tab={t.value} aria-selected={t.value === value} tabIndex={t.value === value ? 0 : -1} onClick={() => onChange(t.value)}>
          {t.label}
          {t.count !== undefined && <span className="n">{num(t.count)}</span>}
        </button>
      ))}
    </div>
  );
}

/** Free-text tag list (exclude list, IP allow-list …). */
export function TagInput({ value, onChange, placeholder, validate, label }: { value: string[]; onChange: (v: string[]) => void; placeholder?: string; validate?: (s: string) => string | null; label: string }) {
  const [draft, setDraft] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const id = useId();
  const add = () => {
    const parts = draft.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return;
    for (const p of parts) {
      const e = validate?.(p);
      if (e) {
        setErr(e);
        return;
      }
    }
    onChange([...value, ...parts.filter((p) => !value.includes(p))]);
    setDraft("");
    setErr(null);
  };
  return (
    <div className="field">
      <div className="tags" onClick={() => document.getElementById(id)?.focus()}>
        {value.map((tag) => (
          <span key={tag} className="tag">
            {tag}
            <button type="button" aria-label={t("{x} ewechhuelen", { x: tag })} onClick={() => onChange(value.filter((x) => x !== tag))}>
              <Icon name="x" size={12} />
            </button>
          </span>
        ))}
        <input
          id={id}
          value={draft}
          aria-label={label}
          placeholder={value.length ? "" : placeholder}
          onChange={(e) => {
            setDraft(e.target.value);
            setErr(null);
          }}
          onBlur={add}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              add();
            } else if (e.key === "Backspace" && !draft && value.length) {
              onChange(value.slice(0, -1));
            }
          }}
        />
      </div>
      {err ? <span className="err">{err}</span> : <span className="hint">{t("Enter oder Komma fir derbäizesetzen.")}</span>}
    </div>
  );
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      icon={done ? "check" : "copy"}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          const ta = document.createElement("textarea");
          ta.value = text;
          document.body.append(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        setDone(true);
        setTimeout(() => setDone(false), 1800);
      }}
    >
      {done ? t("Kopéiert") : (label ?? t("Kopéieren"))}
    </Button>
  );
}

export function Pager({ page, pages, total, onPage, unit }: { page: number; pages: number; total: number; onPage: (p: number) => void; unit?: string }) {
  if (pages <= 1) return null;
  return (
    <div className="pager">
      <span>
        {num(total)} {unit ?? t("Zeilen")} · {t("Säit {page} vu {pages}", { page: page + 1, pages })}
      </span>
      <span className="spacer" />
      <IconButton icon="chevronLeft" label={t("Virdrun Säit")} disabled={page === 0} onClick={() => onPage(page - 1)} />
      <IconButton icon="chevronRight" label={t("Nächst Säit")} disabled={page >= pages - 1} onClick={() => onPage(page + 1)} />
    </div>
  );
}

export function usePaged<T>(rows: T[], size: number, resetKey: unknown) {
  const [page, setPage] = useState(0);
  const [lastKey, setLastKey] = useState(resetKey);
  if (lastKey !== resetKey) {
    setLastKey(resetKey);
    setPage(0);
  }
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(page, pages - 1);
  return { page: p, pages, setPage, slice: rows.slice(p * size, p * size + size) };
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }>(function Input({ invalid, className, ...rest }, ref) {
  return <input ref={ref} className={["input", invalid && "invalid", className].filter(Boolean).join(" ")} aria-invalid={invalid || undefined} {...rest} />;
});
