import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { useVulns } from "../api/hooks";
import type { CveRow, Severity } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Badge, Empty, EpssBadge, ErrorBox, KevBadge, Loading, Pager, SearchInput, SeverityBadge, usePaged } from "../components/ui";
import { Icon } from "../components/Icon";
import { SEVERITY, nvd } from "../lib/labels";
import { num } from "../lib/format";
import { useQueryState } from "../lib/useParams";
import { useDebounced } from "../lib/useDebounced";
import { t, tn } from "../i18n";

const SEVS: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function VulnsPage() {
  const qs = useQueryState();
  const sevParam = qs.get("severity", "CRITICAL,HIGH");
  const severity = sevParam === "all" ? SEVS : sevParam.split(",").filter((s): s is Severity => SEVS.includes(s as Severity));
  const fixable = qs.get("fixable", "1") === "1";
  const kev = qs.get("kev") === "1";
  const [search, setSearch] = useState(qs.get("q"));
  const dq = useDebounced(search, 300);
  const q = useVulns({ severity: severity.length === SEVS.length ? [] : severity, fixable, kev, q: dq });
  const rows = q.data ?? [];
  const [open, setOpen] = useState<Set<string>>(new Set());
  const pg = usePaged(rows, 50, `${sevParam}|${fixable}|${kev}|${dq}`);

  const toggleSev = (s: Severity) => {
    const next = severity.includes(s) ? severity.filter((x) => x !== s) : [...severity, s];
    qs.set({ severity: next.length === SEVS.length || !next.length ? "all" : next.join(",") });
  };
  const flip = (cve: string) =>
    setOpen((p) => {
      const n = new Set(p);
      if (n.has(cve)) n.delete(cve);
      else n.add(cve);
      return n;
    });
  const targetsTotal = rows.reduce((s, r) => s + r.count, 0);

  return (
    <div className="page">
      <PageHeader
        title={t("Schwachstellen")}
        sub={q.data ? tn(rows.length, "{n} CVE · {hits} Fonnter · KEV fir d'éischt, dann no Score", "{n} CVEn · {hits} Fonnter · KEV fir d'éischt, dann no Score", { hits: num(targetsTotal) }) : " "}
      />
      <div className="filters">
        <div className="filters-search">
          <SearchInput
            value={search}
            onChange={(v) => {
              setSearch(v);
              qs.set({ q: v });
            }}
            placeholder={t("CVE, Paket, App")}
          />
        </div>
        <div className="filter-chips" role="group" aria-label={t("Gravitéit")}>
          {SEVS.map((s) => {
            const on = severity.includes(s);
            return (
              <button key={s} type="button" className={`chip sev ${SEVERITY[s].tone} ${on ? "on" : ""}`} aria-pressed={on} onClick={() => toggleSev(s)}>
                <span aria-hidden>{SEVERITY[s].icon}</span> {SEVERITY[s].label}
              </button>
            );
          })}
        </div>
        <div className="filter-chips" role="group" aria-label={t("Weider Filteren")}>
          <button type="button" className={`chip ${fixable ? "on" : ""}`} aria-pressed={fixable} onClick={() => qs.set({ fixable: fixable ? "0" : null })}>
            {t("Nëmme mat Fix")}
          </button>
          <button type="button" className={`chip ${kev ? "on" : ""}`} aria-pressed={kev} onClick={() => qs.set({ kev: kev ? null : "1" })}>
            {t("Nëmme KEV")}
          </button>
        </div>
        {q.isFetching && !q.isPending && <span className="spinner" aria-label={t("Gëtt gelueden")} />}
      </div>
      <div className="card table-card">
        {q.isPending ? (
          <div className="card-b">
            <Loading rows={12} />
          </div>
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : !rows.length ? (
          <Empty icon="shield" tone="ok" title={t("Keng Lücken fir dëse Filter")} />
        ) : (
          <>
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th style={{ width: 150 }}>{t("Gravitéit")}</th>
                    <th>CVE</th>
                    <th className="num">{t("Ziler")}</th>
                    <th className="hide-sm">{t("Fix")}</th>
                    <th style={{ width: 36 }}>
                      <span className="sr-only">{t("Opmaachen")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {pg.slice.map((r) => (
                    <CveRowView key={r.cve} r={r} open={open.has(r.cve)} onFlip={() => flip(r.cve)} />
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={t("CVEn")} />
          </>
        )}
      </div>
    </div>
  );
}

function CveRowView({ r, open, onFlip }: { r: CveRow; open: boolean; onFlip: () => void }) {
  return (
    <Fragment>
      <tr
        className={open ? "click active" : "click"}
        tabIndex={0}
        aria-expanded={open}
        onClick={onFlip}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onFlip();
          }
        }}
      >
        <td>
          <div className="row" style={{ gap: 4 }}>
            <SeverityBadge severity={r.severity} score={r.score} />
            {r.kev && <KevBadge />}
            <EpssBadge value={r.epss} />
          </div>
        </td>
        <td>
          <a href={nvd(r.cve)} target="_blank" rel="noreferrer noopener" className="mono" onClick={(e) => e.stopPropagation()}>
            {r.cve} <Icon name="external" size={11} />
          </a>
          <div className="sub">{r.title}</div>
        </td>
        <td className="num">
          <strong>{num(r.count)}</strong>
        </td>
        <td className="hide-sm">{r.fixable ? <Badge tone="ok">{t("mat Fix")}</Badge> : <Badge tone="outline">{t("kee Fix")}</Badge>}</td>
        <td>
          <Icon name={open ? "chevronDown" : "chevronRight"} size={15} className="faint" />
        </td>
      </tr>
      {open && (
        <tr className="expand-row">
          <td colSpan={5}>
            <table className="t compact inner">
              <thead>
                <tr>
                  <th>{t("Zil")}</th>
                  <th>{t("Host")}</th>
                  <th>{t("Paket")}</th>
                  <th>{t("Installéiert → Fix")}</th>
                </tr>
              </thead>
              <tbody>
                {r.targets.map((tg, i) => (
                  <tr key={tg.id + tg.pkg + i} className="hover">
                    <td>
                      <Link to={`/inventory?target=${encodeURIComponent(tg.id)}`}>{tg.name}</Link>
                    </td>
                    <td>{tg.host}</td>
                    <td className="mono">{tg.pkg}</td>
                    <td className="mono">
                      <span className="mute">{tg.installed || "–"}</span> → {tg.fixed ? <span className="ok-t">{tg.fixed}</span> : <span className="faint">{t("kee Fix")}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {r.count > r.targets.length && <p className="mute" style={{ padding: "8px 12px" }}>{t("… an nach {n} Fonnter.", { n: num(r.count - r.targets.length) })}</p>}
          </td>
        </tr>
      )}
    </Fragment>
  );
}
