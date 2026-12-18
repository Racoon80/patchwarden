import { Link } from "react-router-dom";
import { useDashboard } from "../api/hooks";
import { useProgress } from "../api/live";
import type { Dashboard, TargetKind } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Icon, type IconName } from "../components/Icon";
import { Button, ErrorBox, Loading, Empty } from "../components/ui";
import { RunProgress } from "../components/RunProgress";
import { Can } from "../lib/auth";
import { ATTENTION_TONE, KIND } from "../lib/labels";
import { clock, countdown, relative, when } from "../lib/format";
import { t, tn } from "../i18n";
import { useNow } from "../lib/useNow";
import { useScanAction } from "../lib/useScanAction";
import { useState } from "react";

export function DashboardPage() {
  const q = useDashboard();
  const scan = useScanAction();
  const progress = useProgress(q.data);
  const d = q.data;

  return (
    <div className="page">
      <PageHeader
        title={t("Iwwersiicht")}
        sub={
          d ? (
            <>
              {tn(d.targets.total, "{n} Zil gepréift", "{n} Ziler gepréift")} · {t("Leschte Scan")} {when(d.scan.last)} · {t("Trivy-DB")} {when(d.scan.trivy_db)}
            </>
          ) : (
            " "
          )
        }
        actions={
          <Can role="approver">
            <Button icon="refresh" onClick={scan.start} disabled={scan.disabled} busy={scan.pending || scan.running}>
              {scan.running ? t("Scan leeft …") : t("Elo scannen")}
            </Button>
          </Can>
        }
      />
      {q.isPending ? (
        <Loading rows={8} />
      ) : q.isError ? (
        <ErrorBox error={q.error} retry={() => void q.refetch()} />
      ) : (
        <>
          {progress && <RunProgress p={progress} link />}
          <Kpis d={d!} />
          <div className="dash-grid">
            <div className="stack">
              <Schedule d={d!} />
              <Attention d={d!} />
            </div>
            <div className="stack">
              <LastNight d={d!} />
              <Targets d={d!} />
              <Stuck stuck={d!.stuck} />
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function Kpis({ d }: { d: Dashboard }) {
  const c = d.counts;
  const tiles: { label: string; value: number; to: string; icon: IconName; tone?: string; hint: string }[] = [
    { label: t("Op"), value: c.open, to: "/updates?status=open", icon: "updates", hint: c.open ? t("waarden op eng Entscheedung") : t("alles entscheet") },
    { label: t("Fir d'Nuecht"), value: c.queued, to: "/updates?status=queued", icon: "moon", tone: "night", hint: d.night.enabled ? t("ëm {time}", { time: clock(d.night.next) }) : t("Nuetslaf ass aus") },
    { label: t("Kritesch"), value: c.critical, to: "/updates?status=open,queued&level=4", icon: "alert", tone: c.critical ? "crit" : undefined, hint: c.kev ? t("{n} gëtt ausgenotzt (KEV)", { n: c.kev }) : t("keng KEV") },
    { label: t("Neistart"), value: c.reboot, to: "/updates?status=open,queued&reboot=1", icon: "reboot", tone: c.reboot ? "warn" : undefined, hint: t("Server start nei") },
    { label: t("Vun Hand"), value: c.manual, to: "/updates?status=open,queued&manual=1", icon: "hand", hint: t("Nuetslaf mécht et net") },
    { label: t("Verschafft / Ofgeleent"), value: c.snoozed + c.rejected, to: "/updates?status=snoozed", icon: "clock", hint: t("{s} verschafft · {r} ofgeleent", { s: c.snoozed, r: c.rejected }) },
  ];
  return (
    <div className="kpis">
      {tiles.map((tile) => (
        <Link key={tile.to} to={tile.to} className={["kpi", tile.tone].filter(Boolean).join(" ")}>
          <div className="kpi-top">
            <span className="kpi-label">{tile.label}</span>
            <Icon name={tile.icon} size={16} />
          </div>
          <div className="kpi-value">{tile.value}</div>
          <div className="kpi-hint">{tile.hint}</div>
        </Link>
      ))}
    </div>
  );
}

function Schedule({ d }: { d: Dashboard }) {
  const now = useNow(1000);
  return (
    <div className="sched">
      <div className="sched-card night-card">
        <div className="sched-k">
          <Icon name="moon" size={15} /> {t("Nuetslaf")}
        </div>
        {d.night.enabled ? (
          <>
            <div className="sched-time">{when(d.night.next)}</div>
            <div className="sched-cd" aria-label={relative(d.night.next, now)}>
              {countdown(d.night.next, now)}
            </div>
            <p className="sched-note">
              {d.counts.queued ? tn(d.counts.queued, "{n} Update geplangt", "{n} Updaten geplangt") : t("Näischt geplangt")}.{" "}
              {t("Leschte Start {time}. Mat Backup; leeft eppes net, gëtt zréckgerullt.", { time: d.night.window_end })}
            </p>
          </>
        ) : (
          <>
            <div className="sched-time">{t("Ausgeschalt")}</div>
            <p className="sched-note">{t("Den Nuetslaf ass an den Astellungen ausgeschalt.")}</p>
          </>
        )}
      </div>
      <div className="sched-card">
        <div className="sched-k">
          <Icon name="refresh" size={15} /> {t("Nächste Scan")}
        </div>
        <div className="sched-time">{when(d.scan.next, "–")}</div>
        <div className="sched-cd">{d.scan.running ? t("leeft elo") : countdown(d.scan.next, now)}</div>
        <p className="sched-note">{t("Leschte Scan")} {when(d.scan.last)} · {t("Trivy-DB")} {when(d.scan.trivy_db)}</p>
      </div>
    </div>
  );
}

function Attention({ d }: { d: Dashboard }) {
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Opgepasst")}</h2>
        <span className="sub">{d.attention.length || ""}</span>
      </div>
      {d.attention.length ? (
        <ul className="attn">
          {d.attention.map((a, i) => {
            const tone = ATTENTION_TONE[a.level];
            const inner = (
              <>
                <span className={`attn-ic ${tone}`}>
                  <Icon name={a.level === "info" ? "info" : "alert"} size={15} />
                  <span className="sr-only">{a.level === "error" ? t("Feeler") : a.level === "warn" ? t("Warnung") : t("Info")}</span>
                </span>
                <span className="grow">{a.text}</span>
                {a.link && <Icon name="chevronRight" size={15} className="faint" />}
              </>
            );
            return <li key={i}>{a.link ? <Link to={a.link}>{inner}</Link> : <div>{inner}</div>}</li>;
          })}
        </ul>
      ) : (
        <Empty icon="check" tone="ok" title={t("Alles an der Rei")}>
          {t("Grad brauch näischt deng Opmierksamkeet.")}
        </Empty>
      )}
    </section>
  );
}

function LastNight({ d }: { d: Dashboard }) {
  const l = d.night.last;
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Leschten Nuetslaf")}</h2>
        {l && <span className="sub">{when(l.started)}</span>}
        <span className="spacer" />
        <Link to="/runs" className="small-link">
          {t("All Leef")}
        </Link>
      </div>
      <div className="card-b">
        {l ? (
          <>
            <div className="night-stats">
              <Stat n={l.done} label={t("gemaach")} tone="ok" icon="✓" />
              <Stat n={l.rolledback} label={t("zréckgerullt")} tone="warn" icon="↩" />
              <Stat n={l.failed} label={t("net gemaach")} tone="bad" icon="!" />
              <Stat n={l.skipped} label={t("iwwersprongen")} tone="mute" icon="–" />
            </div>
            {l.stopped && (
              <p className="night-stop">
                <Icon name="alert" size={14} /> {l.stopped}
              </p>
            )}
            {l.done + l.rolledback + l.failed + l.skipped === 0 && <p className="mute">{t("Et war näischt ze maachen.")}</p>}
          </>
        ) : (
          <p className="mute">{t("Nach keen Nuetslaf.")}</p>
        )}
      </div>
    </section>
  );
}

function Stat({ n, label, tone, icon }: { n: number; label: string; tone: string; icon: string }) {
  return (
    <div className={`nstat ${n ? tone : "zero"}`}>
      <span className="nstat-n">
        <span aria-hidden>{icon}</span> {n}
      </span>
      <span className="nstat-l">{label}</span>
    </div>
  );
}

function Targets({ d }: { d: Dashboard }) {
  const entries = Object.entries(d.targets.by_kind) as [TargetKind, number][];
  const max = Math.max(1, ...entries.map(([, n]) => n));
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Ziler")}</h2>
        <span className="sub">{d.targets.total}</span>
        <span className="spacer" />
        <Link to="/inventory" className="small-link">
          {t("Inventar")}
        </Link>
      </div>
      <div className="card-b">
        <ul className="kind-bars">
          {entries
            .sort((a, b) => b[1] - a[1])
            .map(([k, n]) => (
              <li key={k}>
                <Link to={`/inventory?kind=${k}`}>
                  <span className="kb-l">{KIND[k] ?? k}</span>
                  <span className="kb-bar">
                    <span style={{ width: `${(n / max) * 100}%` }} />
                  </span>
                  <span className="kb-n">{n}</span>
                </Link>
              </li>
            ))}
        </ul>
        <div className="row wrap" style={{ marginTop: 12, gap: 14 }}>
          <Link to="/inventory?errors=1" className={d.targets.errors ? "small-link bad" : "small-link"}>
            {tn(d.targets.errors, "{n} Feeler beim Scan", "{n} Feeler beim Scan|Plural")}
          </Link>
          <Link to="/inventory?tab=skipped" className="small-link">
            {t("{n} net gepréift", { n: d.targets.skipped })}
          </Link>
        </div>
      </div>
    </section>
  );
}

function Stuck({ stuck }: { stuck: string[] }) {
  const [all, setAll] = useState(false);
  if (!stuck.length) return null;
  const shown = all ? stuck : stuck.slice(0, 12);
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Waarden op den Hiersteller")}</h2>
        <span className="sub">{stuck.length}</span>
      </div>
      <div className="card-b">
        <p className="mute" style={{ marginBottom: 10 }}>
          {t("Kritesch Lücken, mee et gëtt nach keen neit Image.")}
        </p>
        <div className="chips">
          {shown.map((s) => (
            <Link key={s} className="chip" to={`/inventory?q=${encodeURIComponent(s)}`}>
              {s}
            </Link>
          ))}
          {stuck.length > 12 && (
            <button type="button" className="chip more" onClick={() => setAll((v) => !v)}>
              {all ? t("Manner weisen") : t("+ {n} weisen", { n: stuck.length - 12 })}
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
