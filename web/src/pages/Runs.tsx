import { useNavigate } from "react-router-dom";
import { useDashboard, useRuns } from "../api/hooks";
import { useProgress } from "../api/live";
import type { RunListEntry } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Badge, Empty, ErrorBox, Loading, Pager, usePaged } from "../components/ui";
import { RunProgress } from "../components/RunProgress";
import { Icon } from "../components/Icon";
import { ORIGIN } from "../lib/labels";
import { clock, countdown, day, duration, toDate, when } from "../lib/format";
import { useNow } from "../lib/useNow";
import { t } from "../i18n";

export default function RunsPage() {
  const dash = useDashboard();
  const runs = useRuns();
  const progress = useProgress(dash.data);
  const nav = useNavigate();
  const now = useNow(1000);
  const pg = usePaged(runs.data ?? [], 30, runs.data?.length);

  return (
    <div className="page">
      <PageHeader title={t("Leef")} sub={t("Update-Leef vun der Nuecht a vun hei – mat Backup, Kontroll a Rollback.")} />
      {progress ? (
        <RunProgress p={progress} full />
      ) : (
        <div className="idle-run card">
          <Icon name="moon" size={20} />
          <div className="grow">
            <strong>{t("Grad leeft keen Update.")}</strong>
            {dash.data && (
              <div className="mute">
                {dash.data.night.enabled
                  ? t("Nächsten Nuetslaf {when} (an {countdown}) · {n} geplangt", { when: when(dash.data.night.next), countdown: countdown(dash.data.night.next, now), n: dash.data.counts.queued })
                  : t("Den Nuetslaf ass ausgeschalt.")}
              </div>
            )}
          </div>
        </div>
      )}

      <section className="card table-card" style={{ marginTop: 18 }}>
        <div className="card-h">
          <h2>{t("Verlaf")}</h2>
          {runs.data && <span className="sub">{runs.data.length}</span>}
        </div>
        {runs.isPending ? (
          <div className="card-b">
            <Loading rows={8} />
          </div>
        ) : runs.isError ? (
          <ErrorBox error={runs.error} retry={() => void runs.refetch()} />
        ) : !runs.data.length ? (
          <Empty icon="play" title={t("Nach keng Leef")}>
            {t("Wann en Update gelaf ass, steet en hei.")}
          </Empty>
        ) : (
          <>
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>{t("Start")}</th>
                    <th>{t("Wéi")}</th>
                    <th className="hide-sm">{t("Dauer")}</th>
                    <th>{t("Resultat")}</th>
                    <th className="hide-md">{t("Hiweis")}</th>
                    <th style={{ width: 36 }} />
                  </tr>
                </thead>
                <tbody>
                  {pg.slice.map((r) => (
                    <tr key={r.file} className="click" tabIndex={0} onClick={() => nav(`/runs/${r.file}`)} onKeyDown={(e) => e.key === "Enter" && nav(`/runs/${r.file}`)}>
                      <td className="nowrap">
                        <div className="name">{day(r.started)}</div>
                        <div className="sub">{clock(r.started)}</div>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          <Badge tone={r.origin === "night" ? "night" : "sun"} icon={r.origin === "night" ? "moon" : "bolt"}>
                            {ORIGIN[r.origin]}
                          </Badge>
                          {r.dry && <Badge tone="outline">{t("Probe")}</Badge>}
                        </div>
                      </td>
                      <td className="hide-sm nowrap mute">{runDuration(r)}</td>
                      <td>
                        <ResultSummary r={r} />
                      </td>
                      <td className="hide-md">{r.stopped ? <span className="warn-t">{r.stopped}</span> : <span className="faint">–</span>}</td>
                      <td>
                        <Icon name="chevronRight" size={15} className="faint" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={pg.page} pages={pg.pages} total={runs.data.length} onPage={pg.setPage} unit={t("Leef")} />
          </>
        )}
      </section>
    </div>
  );
}

function runDuration(r: { started: string; finished: string | null }) {
  const a = toDate(r.started), b = toDate(r.finished);
  if (!a || !b) return t("leeft …");
  return duration((b.getTime() - a.getTime()) / 1000, true);
}

export function ResultSummary({ r }: { r: Pick<RunListEntry, "done" | "rolledback" | "failed" | "skipped"> }) {
  if (!r.done && !r.rolledback && !r.failed && !r.skipped) return <span className="faint">{t("näischt ze maachen")}</span>;
  return (
    <span className="res-sum">
      {r.done > 0 && (
        <span className="ok-t" title={t("gemaach")}>
          ✓ {r.done}
        </span>
      )}
      {r.rolledback > 0 && (
        <span className="warn-t" title={t("zréckgerullt")}>
          ↩ {r.rolledback}
        </span>
      )}
      {r.failed > 0 && (
        <span className="bad-t" title={t("net gemaach / kaput")}>
          ! {r.failed}
        </span>
      )}
      {r.skipped > 0 && (
        <span className="mute" title={t("iwwersprongen")}>
          – {r.skipped}
        </span>
      )}
    </span>
  );
}
