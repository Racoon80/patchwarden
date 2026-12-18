import { Link } from "react-router-dom";
import type { Progress } from "../api/types";
import { resultOf } from "../lib/labels";
import { clock, duration, toDate } from "../lib/format";
import { useNow } from "../lib/useNow";
import { Icon } from "./Icon";
import { t } from "../i18n";

/** Live card for an update run (data from SSE `progress`). */
export function RunProgress({ p, full, link }: { p: Progress; full?: boolean; link?: boolean }) {
  const now = useNow(1000);
  const pct = Math.min(100, Math.round(((p.pos - 1 + 0.5) / Math.max(1, p.total)) * 100));
  const stepFor = toDate(p.step_at) ? (now - toDate(p.step_at)!.getTime()) / 1000 : 0;
  const since = toDate(p.started) ? (now - toDate(p.started)!.getTime()) / 1000 : 0;
  return (
    <section className="run-card" aria-live="polite" aria-label={t("Update leeft")}>
      <div className="run-card-top">
        <span className="pulse-dot" aria-hidden />
        <span className="run-card-k">{p.origin === "night" ? t("Nuetslaf leeft") : t("Update leeft")}</span>
        <span className="spacer" />
        <span className="run-card-k">
          {t("zënter {time}", { time: clock(p.started) })} · {duration(since, true)}
        </span>
      </div>
      <div className="run-card-main">
        <div className="grow">
          <div className="run-card-name">{p.name}</div>
          <div className="run-card-step">
            <strong>{p.step}</strong> <span>· {duration(stepFor)}</span>
          </div>
        </div>
        <div className="run-card-pos" aria-label={t("{pos} vu {total}", { pos: p.pos, total: p.total })}>
          <strong>{p.pos}</strong>
          <span>/ {p.total}</span>
        </div>
      </div>
      <div className="run-bar" role="progressbar" aria-valuemin={0} aria-valuemax={p.total} aria-valuenow={p.pos} aria-label={t("Fortschrëtt")}>
        <span style={{ width: `${pct}%` }} />
      </div>
      {full ? (
        <div className="run-card-cols">
          <div>
            <div className="run-card-k">{t("Fäerdeg ({n})", { n: p.done.length })}</div>
            {p.done.length ? (
              <ul className="run-list">
                {p.done.map((d, i) => {
                  const r = resultOf(d.result);
                  return (
                    <li key={d.name + i}>
                      <span className={`res-ic ${r.tone}`} aria-hidden>
                        {r.icon}
                      </span>
                      <span className="grow ellipsis">{d.name}</span>
                      <span className={`res-t ${r.tone}`}>{r.label}</span>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="run-card-muted">{t("Nach näischt.")}</p>
            )}
          </div>
          <div>
            <div className="run-card-k">{t("Waarden ({n})", { n: p.waiting.length })}</div>
            {p.waiting.length ? (
              <ul className="run-list">
                {p.waiting.slice(0, 30).map((w) => (
                  <li key={w.id}>
                    <span className="res-ic wait" aria-hidden>
                      ·
                    </span>
                    <span className="grow ellipsis">{w.name}</span>
                  </li>
                ))}
                {p.waiting.length > 30 && <li className="run-card-muted">{t("… an nach {n}", { n: p.waiting.length - 30 })}</li>}
              </ul>
            ) : (
              <p className="run-card-muted">{t("Dat ass dee leschten.")}</p>
            )}
          </div>
        </div>
      ) : (
        <div className="run-card-foot">
          <span>
            {t("{done} fäerdeg · {waiting} waarden", { done: p.done.length, waiting: p.waiting.length })}
          </span>
          <span className="spacer" />
          <span className="run-card-muted">{t("Backup → Update → Kontroll → (Rollback wann néideg)")}</span>
          {link && (
            <Link to="/runs" className="run-card-link">
              {t("Detailer")} <Icon name="chevronRight" size={14} />
            </Link>
          )}
        </div>
      )}
    </section>
  );
}
