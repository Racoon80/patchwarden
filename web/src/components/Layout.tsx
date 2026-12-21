import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Icon, Logo, type IconName } from "./Icon";
import { dropSession, useDashboard } from "../api/hooks";
import { useEventStream, useLive, useProgress } from "../api/live";
import { api } from "../api/client";
import { useCan, useMeCtx } from "../lib/auth";
import { setTheme, useTheme, type ThemeChoice } from "../lib/theme";
import { ROLE } from "../lib/labels";
import { when } from "../lib/format";
import type { Role } from "../api/types";
import { LANGS, t, tk, useLang } from "../i18n";

interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  role: Role;
  count?: "open";
}
const NAV: NavItem[] = [
  { to: "/", label: tk("Iwwersiicht"), icon: "home", role: "viewer" },
  { to: "/updates", label: tk("Updates"), icon: "updates", role: "viewer", count: "open" },
  { to: "/inventory", label: tk("Inventar"), icon: "server", role: "viewer" },
  { to: "/vulns", label: tk("Schwachstellen"), icon: "shield", role: "viewer" },
  { to: "/software", label: tk("Software"), icon: "search", role: "viewer" },
  { to: "/runs", label: tk("Leef"), icon: "play", role: "viewer" },
  { to: "/backups", label: tk("Backups"), icon: "archive", role: "viewer" },
];
const ADMIN: NavItem[] = [
  { to: "/settings", label: tk("Astellungen"), icon: "settings", role: "admin" },
  { to: "/users", label: tk("Benotzer"), icon: "users", role: "admin" },
  { to: "/audit", label: tk("Audit"), icon: "audit", role: "admin" },
  { to: "/system", label: tk("System"), icon: "cpu", role: "admin" },
];

export function Layout() {
  useEventStream(true);
  const [navOpen, setNavOpen] = useState(false);
  const loc = useLocation();
  useEffect(() => setNavOpen(false), [loc.pathname]);
  return (
    <div className={navOpen ? "shell nav-open" : "shell"}>
      <a className="skip" href="#main">
        {t("Direkt bei den Inhalt")}
      </a>
      <Sidebar />
      <div className="scrim" onClick={() => setNavOpen(false)} aria-hidden />
      <div className="main-col">
        <Topbar onMenu={() => setNavOpen((v) => !v)} />
        <OfflineBanner />
        <main id="main" className="content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}

function Sidebar() {
  const isAdmin = useCan("admin");
  const dash = useDashboard();
  const counts = dash.data?.counts;
  const item = (n: NavItem) => (
    <li key={n.to}>
      <NavLink to={n.to} end={n.to === "/"} className="nav-link" title={t(n.label)}>
        <Icon name={n.icon} size={18} />
        <span className="nav-label">{t(n.label)}</span>
        {n.count && counts && counts[n.count] > 0 && <span className="nav-count">{counts[n.count]}</span>}
      </NavLink>
    </li>
  );
  return (
    <nav className="sidebar" aria-label={t("Haaptmenü")}>
      <Link to="/" className="brand">
        <Logo size={30} />
        <span className="brand-txt">
          <strong>Patchwarden</strong>
          <small>{t("Homelab-Updates")}</small>
        </span>
      </Link>
      <ul className="nav">{NAV.map(item)}</ul>
      {isAdmin && (
        <>
          <div className="nav-group">{t("Admin")}</div>
          <ul className="nav">{ADMIN.map(item)}</ul>
        </>
      )}
      <div className="side-foot">
        {dash.data && (
          <>
            <div>
              <span className="side-k">{t("Leschte Scan")}</span> {when(dash.data.scan.last)}
            </div>
            <div>
              <span className="side-k">{t("Ziler")}</span> {dash.data.targets.total}
            </div>
          </>
        )}
      </div>
    </nav>
  );
}

function Topbar({ onMenu }: { onMenu: () => void }) {
  return (
    <header className="topbar">
      <button type="button" className="icon-btn menu-btn" aria-label={t("Menü")} onClick={onMenu}>
        <Icon name="menu" size={18} />
      </button>
      <LiveStatus />
      <span className="spacer" />
      <UserMenu />
    </header>
  );
}

function LiveStatus() {
  const dash = useDashboard();
  const live = useLive();
  const p = useProgress(dash.data);
  const scanning = live.scanRunning ?? dash.data?.scan.running ?? false;
  if (p) {
    const pct = Math.round(((p.pos - 1 + 0.5) / Math.max(1, p.total)) * 100);
    return (
      <Link to="/runs" className="live-pill run" title={t("Update leeft – op d'Leef")}>
        <span className="pulse-dot" aria-hidden />
        <span className="ellipsis">
          <strong>{p.name}</strong> · {p.step}
        </span>
        <span className="live-pos">
          {p.pos}/{p.total}
        </span>
        <span className="mini-bar" aria-hidden>
          <span style={{ width: `${pct}%` }} />
        </span>
      </Link>
    );
  }
  if (scanning)
    return (
      <span className="live-pill scan" role="status">
        <span className="spinner" aria-hidden /> {t("Scan leeft …")}
      </span>
    );
  return (
    <span className={`live-pill idle ${live.status}`} title={live.status === "open" ? t("Live-Verbindung steet") : t("Keng Live-Verbindung")}>
      <span className="dot" aria-hidden />
      {live.status === "open" ? t("Live") : live.status === "connecting" ? t("Verbannen …") : t("Offline")}
      {dash.data && <span className="mute">· {t("Leschte Scan")} {when(dash.data.scan.last)}</span>}
    </span>
  );
}

function OfflineBanner() {
  const live = useLive();
  const [show, setShow] = useState(false);
  useEffect(() => {
    if (live.status !== "down") {
      setShow(false);
      return;
    }
    const tm = setTimeout(() => setShow(true), 4000); // ignore short blips
    return () => clearTimeout(tm);
  }, [live.status]);
  if (!show) return null;
  return (
    <div className="offline" role="alert">
      <Icon name="wifiOff" />
      {t("Keng Live-Verbindung zum Patchwarden. Wann de Server grad nei start, kënnt se vum selwen erëm.")}
    </div>
  );
}

function UserMenu() {
  const me = useMeCtx();
  const theme = useTheme();
  const { lang, setLang } = useLang();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const qc = useQueryClient();
  const nav = useNavigate();
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const k = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", h);
    document.addEventListener("keydown", k);
    return () => {
      document.removeEventListener("mousedown", h);
      document.removeEventListener("keydown", k);
    };
  }, [open]);
  const themes: { v: ThemeChoice; l: string; i: IconName }[] = [
    { v: "system", l: t("System"), i: "monitor" },
    { v: "light", l: t("Hell"), i: "sun" },
    { v: "dark", l: t("Donkel"), i: "moon" },
  ];
  const logout = async () => {
    try {
      await api.post("/auth/logout");
    } catch {
      /* ignore */
    }
    dropSession(qc);
    nav("/");
  };
  const initials = (me.display || me.username).slice(0, 2).toUpperCase();
  return (
    <div className="menu-wrap" ref={ref}>
      <button type="button" className="user-btn" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="avatar" aria-hidden>
          {initials}
        </span>
        <span className="user-name">{me.display || me.username}</span>
        <Icon name="chevronDown" size={14} />
      </button>
      {open && (
        <div className="menu" role="menu">
          <div className="menu-head">
            <strong>{me.display || me.username}</strong>
            <div className="mute" style={{ fontSize: 12.5 }}>
              {me.username} · {ROLE[me.role]} · {me.auth === "oidc" ? "Authentik" : t("lokal")}
            </div>
          </div>
          <Link role="menuitem" to="/account" onClick={() => setOpen(false)}>
            <Icon name="user" /> {t("Mäi Kont")}
          </Link>
          <hr />
          <div className="menu-theme" role="group" aria-label={t("Faarf")}>
            {themes.map((th) => (
              <button key={th.v} type="button" role="menuitemradio" aria-checked={theme === th.v} onClick={() => setTheme(th.v)}>
                <Icon name={th.i} size={15} />
                {th.l}
              </button>
            ))}
          </div>
          <hr />
          <div className="menu-theme menu-lang" role="group" aria-label={t("Sprooch")}>
            {LANGS.map((l) => (
              <button key={l.value} type="button" role="menuitemradio" aria-checked={lang === l.value} title={l.label} lang={l.value} onClick={() => setLang(l.value)}>
                {l.value.toUpperCase()}
              </button>
            ))}
          </div>
          <hr />
          <button role="menuitem" type="button" onClick={logout}>
            <Icon name="logout" /> {t("Ofmellen")}
          </button>
        </div>
      )}
    </div>
  );
}

export function PageHeader({ title, sub, actions, children }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; children?: ReactNode }) {
  useEffect(() => {
    if (typeof title === "string") document.title = `${title} · Patchwarden`;
  }, [title]);
  return (
    <div className="page-h">
      <div className="grow">
        <h1>{title}</h1>
        {sub && <p className="page-sub">{sub}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
      {children}
    </div>
  );
}
