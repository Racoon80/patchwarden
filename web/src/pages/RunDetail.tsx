import { Link, useParams } from "react-router-dom";
import { useRun } from "../api/hooks";
import { PageHeader } from "../components/Layout";
import { Alert, Badge, Empty, ErrorBox, Loading } from "../components/ui";
import { Icon } from "../components/Icon";
import { ORIGIN, resultOf } from "../lib/labels";
import { clock, dateTime, duration, shortHash, toDate } from "../lib/format";
import { ResultSummary } from "./Runs";
import { t } from "../i18n";

export default function RunDetailPage() {
  const { file } = useParams();
  const q = useRun(file);
  const r = q.data;
  const dur = r && toDate(r.finished) && toDate(r.started) ? duration((toDate(r.finished)!.getTime() - toDate(r.started)!.getTime()) / 1000, true) : null;
  const counts = r && {
    done: r.results.filter((x) => x.result === "done").length,
    rolledback: r.results.filter((x) => x.result === "rolledback").length,
    failed: r.results.filter((x) => ["failed", "broken", "unchanged"].includes(x.result)).length,
    skipped: r.skipped.length,
  };
  const broken = r?.results.filter((x) => x.result === "broken") ?? [];

  return (
    <div className="page">
      <Link to="/runs" className="back-link">
        <Icon name="chevronLeft" size={14} /> {t("All Leef")}
      </Link>
      <PageHeader
        title={r ? t("Laf vum {date}, {time}", { date: dateTime(r.started).slice(0, 10), time: clock(r.started) }) : t("Laf")}
        sub={
          r && (
            <span className="row wrap" style={{ gap: 8 }}>
              <Badge tone={r.origin === "night" ? "night" : "sun"} icon={r.origin === "night" ? "moon" : "bolt"}>
                {ORIGIN[r.origin]}
              </Badge>
              {r.dry && <Badge tone="outline">{t("Probe (näischt geännert)")}</Badge>}
              <span>{dur ? t("Dauer {d}", { d: dur }) : t("leeft nach")}</span>
              {counts && <ResultSummary r={counts} />}
            </span>
          )
        }
      />
      {q.isPending ? (
        <Loading rows={10} />
      ) : q.isError ? (
        <ErrorBox error={q.error} retry={() => void q.refetch()} />
      ) : r ? (
        <div className="stack" style={{ gap: 16 }}>
          {broken.length > 0 && (
            <Alert tone="bad" title={t("Hand néideg")}>
              {t("{names}: Update a Rollback hunn net geschafft. Kuck de Backup an de Feeler hei ënnen.", { names: broken.map((b) => b.name).join(", ") })}
            </Alert>
          )}
          {r.stopped && (
            <Alert tone="warn" title={t("Laf gestoppt")}>
              {r.stopped}
            </Alert>
          )}
          <section className="card table-card">
            <div className="card-h">
              <h2>{t("Resultater")}</h2>
              <span className="sub">{r.results.length}</span>
            </div>
            {r.results.length ? (
              <div className="table-wrap">
                <table className="t">
                  <thead>
                    <tr>
                      <th style={{ width: 170 }}>{t("Resultat")}</th>
                      <th>{t("App")}</th>
                      <th>{t("Firwat")}</th>
                      <th className="hide-md">{t("Backup / Rollback")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.results.map((x, i) => {
                      const res = resultOf(x.result);
                      return (
                        <tr key={x.num + x.name + i} className="hover">
                          <td>
                            <span className={`res-badge ${res.tone}`}>
                              <span aria-hidden>{res.icon}</span> {res.label}
                            </span>
                          </td>
                          <td>
                            <div className="name">{x.name}</div>
                            <div className="sub">
                              #{x.num}
                              {x.mode && ` · ${x.mode}`}
                              {x.image && <span className="mono"> · {x.image}</span>}
                            </div>
                            {(x.old_image || x.new_image) && (
                              <div className="sub mono">
                                {shortHash(x.old_image)} → {shortHash(x.new_image)}
                              </div>
                            )}
                          </td>
                          <td>
                            {x.why && <div>{x.why}</div>}
                            {x.error && <pre className="err-pre">{x.error}</pre>}
                            {!x.why && !x.error && <span className="faint">–</span>}
                          </td>
                          <td className="hide-md">
                            {x.backup && (
                              <div className="mono sub wrap-any">
                                <Link to={`/backups?q=${encodeURIComponent(x.backup)}`}>{x.backup}</Link>
                              </div>
                            )}
                            {x.rollback_tag && <div className="mono sub wrap-any">↩ {x.rollback_tag}</div>}
                            {!x.backup && !x.rollback_tag && <span className="faint">–</span>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty icon="check" title={t("Näischt gemaach")}>
                {t("An dësem Laf war näischt ze maachen.")}
              </Empty>
            )}
          </section>
          {r.skipped.length > 0 && (
            <section className="card table-card">
              <div className="card-h">
                <h2>{t("Iwwersprongen")}</h2>
                <span className="sub">{r.skipped.length}</span>
              </div>
              <div className="table-wrap">
                <table className="t compact">
                  <tbody>
                    {r.skipped.map((s) => (
                      <tr key={s.num + s.name} className="hover">
                        <td className="name" style={{ width: "35%" }}>
                          {s.name}
                        </td>
                        <td className="mute">{s.why}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      ) : null}
    </div>
  );
}
