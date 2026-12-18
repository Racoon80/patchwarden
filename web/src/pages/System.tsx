import { useEffect, useMemo, useRef, useState } from "react";
import { useSystem } from "../api/hooks";
import { PageHeader } from "../components/Layout";
import { Badge, ErrorBox, Loading, SearchInput, Switch } from "../components/ui";
import { bytes, duration, when } from "../lib/format";
import { t } from "../i18n";

export default function SystemPage() {
  const [live, setLive] = useState(true);
  const [follow, setFollow] = useState(true);
  const [filter, setFilter] = useState("");
  const q = useSystem(live);
  const logRef = useRef<HTMLPreElement>(null);
  const s = q.data;
  const lines = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (s?.log ?? []).filter((l) => !f || l.toLowerCase().includes(f));
  }, [s?.log, filter]);

  useEffect(() => {
    if (follow && logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [lines, follow]);

  return (
    <div className="page">
      <PageHeader title={t("System")} sub={t("Versiounen, Plaz a wat grad leeft.")} />
      {q.isPending ? (
        <Loading rows={8} />
      ) : q.isError ? (
        <ErrorBox error={q.error} retry={() => void q.refetch()} />
      ) : s ? (
        <div className="stack" style={{ gap: 16 }}>
          <div className="sys-grid">
            <Tile k="Patchwarden" v={s.version} />
            <Tile k="Python" v={s.python} />
            <Tile k="Trivy" v={s.trivy} sub={t("DB {when}", { when: when(s.trivy_db) })} />
            <Tile k={t("Leeft zënter")} v={duration(s.uptime_s, true)} />
            <Tile k={t("Donnéeën")} v={bytes(s.data_bytes)} />
            <Tile k={t("Inventar")} v={bytes(s.inventory_bytes)} />
          </div>
          <section className="card">
            <div className="card-h">
              <h2>{t("Threads")}</h2>
            </div>
            <div className="card-b row wrap" style={{ gap: 10 }}>
              {Object.entries(s.threads).map(([k, ok]) => (
                <Badge key={k} tone={ok ? "ok" : "bad"} icon={ok ? "check" : "alert"}>
                  {k}: {ok ? t("leeft") : t("steet")}
                </Badge>
              ))}
            </div>
          </section>
          <section className="card">
            <div className="card-h log-h">
              <h2>{t("Log")}</h2>
              <span className="sub">{t("{n} Zeilen", { n: lines.length })}</span>
              <span className="spacer" />
              <div style={{ width: 220 }}>
                <SearchInput value={filter} onChange={setFilter} placeholder={t("Log filteren")} hotkey={false} />
              </div>
              <Switch checked={live} onChange={setLive} label={t("Live")} />
              <Switch checked={follow} onChange={setFollow} label={t("Ënnen halen")} />
            </div>
            <pre ref={logRef} className="log" tabIndex={0} aria-label={t("Log")}>
              {lines.map((l, i) => (
                <div key={i} className={/feeler|error|fail|kaput/i.test(l) ? "log-bad" : /warn|timeout/i.test(l) ? "log-warn" : undefined}>
                  {l}
                </div>
              ))}
            </pre>
          </section>
        </div>
      ) : null}
    </div>
  );
}

function Tile({ k, v, sub }: { k: string; v: string; sub?: string }) {
  return (
    <div className="sys-tile card">
      <div className="kpi-label">{k}</div>
      <div className="sys-v mono">{v}</div>
      {sub && <div className="kpi-hint">{sub}</div>}
    </div>
  );
}
