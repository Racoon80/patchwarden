import { useState } from "react";
import { Link } from "react-router-dom";
import { useEol, useSoftware } from "../api/hooks";
import { PageHeader } from "../components/Layout";
import { Badge, Empty, ErrorBox, Loading, Pager, SearchInput, usePaged } from "../components/ui";
import { num } from "../lib/format";
import type { EolRow } from "../api/types";
import { useQueryState } from "../lib/useParams";
import { useDebounced } from "../lib/useDebounced";
import { t } from "../i18n";

/** Who runs which program version, from the stored software lists (no scan). */
export default function SoftwarePage() {
  const qs = useQueryState();
  const [search, setSearch] = useState(qs.get("q"));
  const dq = useDebounced(search, 300);
  const q = useSoftware(dq);
  const rows = q.data ?? [];
  const pg = usePaged(rows, 50, dq);
  const targets = new Set(rows.map((r) => r.id)).size;

  return (
    <div className="page">
      <PageHeader title={t("Software")} sub={q.data ? t("{n} Fonnter op {m} Ziler", { n: num(rows.length), m: num(targets) }) : t("Wien huet wéi eng Versioun?")} />
      <div className="filters">
        <div className="filters-search">
          <SearchInput
            value={search}
            onChange={(v) => {
              setSearch(v);
              qs.set({ q: v });
            }}
            placeholder={t("Programm a Versioun, z. B. php 8.2")}
          />
        </div>
        {q.isFetching && !q.isPending && <span className="spinner" aria-label={t("Gëtt gelueden")} />}
      </div>
      <div className="card table-card">
        {dq.trim().length < 2 ? (
          <EolTable />
        ) : q.isPending ? (
          <div className="card-b">
            <Loading rows={12} />
          </div>
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : !rows.length ? (
          <Empty icon="search" title={t("Kee Zil huet dat")} />
        ) : (
          <>
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>{t("Zil")}</th>
                    <th className="hide-sm">{t("Host")}</th>
                    <th>{t("Paket")}</th>
                    <th>{t("Versioun")}</th>
                  </tr>
                </thead>
                <tbody>
                  {pg.slice.map((r) => (
                    <tr key={`${r.id}|${r.pkg}|${r.version}|${r.type}`} className="hover">
                      <td>
                        <Link to={`/inventory?target=${encodeURIComponent(r.id)}`}>{r.target}</Link>
                      </td>
                      <td className="hide-sm">{r.host}</td>
                      <td>
                        <span className="mono">{r.pkg}</span>{" "}
                        {r.type === "env" ? (
                          <Badge tone="outline" title={t("Vum Image selwer uginn. CVEn dofir kommen vun OSV an NVD.")}>
                            {t("Image")}
                          </Badge>
                        ) : (
                          <span className="faint">{r.type}</span>
                        )}
                      </td>
                      <td className="mono">{r.version}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={t("Fonnter")} />
          </>
        )}
      </div>
    </div>
  );
}

/** Shown while nothing is searched: versions that get no security fixes any more, or not for much longer. */
function EolTable() {
  const q = useEol();
  if (q.isPending)
    return (
      <div className="card-b">
        <Loading rows={8} />
      </div>
    );
  if (q.isError) return <ErrorBox error={q.error} retry={() => void q.refetch()} />;
  if (!q.data.length) return <Empty icon="shield" tone="ok" title={t("All Programmer kréien nach Sécherheets-Updates")} />;
  return (
    <div className="table-wrap">
      <table className="t">
        <thead>
          <tr>
            <th>{t("Programm")}</th>
            <th>{t("Sécherheets-Updates bis")}</th>
            <th>{t("Ziler")}</th>
          </tr>
        </thead>
        <tbody>
          {q.data.map((r) => (
            <EolRowView key={r.program + r.cycle} r={r} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EolRowView({ r }: { r: EolRow }) {
  const [all, setAll] = useState(false);
  const shown = all ? r.targets : r.targets.slice(0, 6);
  return (
    <tr>
      <td className="nowrap">
        <strong>{r.program === "pg" ? "postgresql" : r.program}</strong> <span className="mono">{r.cycle}</span>
      </td>
      <td className="nowrap">
        <Badge tone={r.ended ? "bad" : "warn"}>{r.until ?? t("ofgelaf")}</Badge>
      </td>
      <td>
        {shown.map((x, i) => (
          <span key={x.id}>
            {i > 0 && ", "}
            <Link to={`/inventory?target=${encodeURIComponent(x.id)}`} title={x.version}>
              {x.name}
            </Link>
          </span>
        ))}
        {r.targets.length > shown.length && (
          <>
            {" "}
            <button type="button" className="link" onClick={() => setAll(true)}>
              {t("+ {n} weisen", { n: num(r.targets.length - shown.length) })}
            </button>
          </>
        )}
      </td>
    </tr>
  );
}
