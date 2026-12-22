import { Link } from "react-router-dom";
import { useItem } from "../api/hooks";
import type { Item } from "../api/types";
import { Drawer } from "./Overlay";
import { Alert, Badge, Button, EpssBadge, ErrorBox, KevBadge, LevelBadge, Loading } from "./ui";
import { PackageTable, VulnTable } from "./VulnTable";
import { ACTIONS_FOR, canDo, type DialogKind, useActRunner } from "./ActDialogs";
import { useCan } from "../lib/auth";
import { KIND, STATUS, VIA, resultOf } from "../lib/labels";
import { dateTime, day, when } from "../lib/format";
import { t, tk } from "../i18n";

// what the server writes into an update's history (translated when shown)
export const HISTORY_WORDS = [tk("elo maachen"), tk("fir d'Nuecht"), tk("net maachen"), tk("zréck op op")];

export function statusTone(s: Item["status"]): string {
  return { open: "info", queued: "night", rejected: "outline", snoozed: "outline", done: "ok", failed: "bad", gone: "outline", rebooting: "warn" }[s];
}

export function ItemDrawer({ id, onClose, onDialog }: { id: string | null; onClose: () => void; onDialog: (k: DialogKind, items: Item[]) => void }) {
  const q = useItem(id);
  const can = useCan("approver");
  const { run, pending } = useActRunner();
  const it = q.data;

  const actions =
    it && can ? (
      <>
        {canDo(it, "now") && (
          <Button variant="sun" icon="bolt" onClick={() => onDialog("now", [it])}>
            {t("Elo maachen")}
          </Button>
        )}
        {canDo(it, "install") && (
          <Button icon="download" onClick={() => onDialog("install", [it])}>
            {t("Just installéieren")}
          </Button>
        )}
        {canDo(it, "night") && (
          <Button variant="night" icon="moon" busy={pending} onClick={() => run("night", [it.id])}>
            {t("Haut d'Nuecht")}
          </Button>
        )}
        <span className="spacer" />
        {canDo(it, "snooze") && (
          <Button icon="clock" onClick={() => onDialog("snooze", [it])}>
            {t("Verschafen …")}
          </Button>
        )}
        {canDo(it, "reject") && (
          <Button variant="danger-ghost" icon="ban" onClick={() => onDialog("reject", [it])}>
            {t("Net maachen")}
          </Button>
        )}
        {canDo(it, "undo") && (
          <Button icon="undo" busy={pending} onClick={() => run("undo", [it.id])}>
            {t("Zréck")}
          </Button>
        )}
      </>
    ) : undefined;

  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={it ? it.name : "…"}
      subtitle={it && `${it.host} · ${KIND[it.kind]} · ${it.what}`}
      badges={
        it && (
          <>
            <LevelBadge level={it.level} />
            <Badge tone={statusTone(it.status)}>{STATUS[it.status]}</Badge>
            {it.kev.length > 0 && <KevBadge />}
            <EpssBadge value={it.epss} />
            {it.reboot && (
              <Badge tone="warn" icon="reboot">
                {t("Neistart")}
              </Badge>
            )}
            {it.manual && (
              <Badge tone="outline" icon="hand">
                {t("Vun Hand")}
              </Badge>
            )}
            <span className="mute" style={{ fontSize: 12 }}>
              #{it.num}
            </span>
          </>
        )
      }
      footer={actions && ACTIONS_FOR[it!.status].length ? actions : undefined}
    >
      {q.isPending ? (
        <Loading rows={10} />
      ) : q.isError ? (
        <ErrorBox error={q.error} retry={() => void q.refetch()} />
      ) : it ? (
        <>
          {it.manual && (
            <Alert tone="info" icon="hand" title={t("Muss vun Hand gemaach ginn")}>
              {it.manual}
            </Alert>
          )}
          {it.night_note && (
            <Alert tone="warn" title={t("Leschte Laf huet et iwwersprongen")}>
              {it.night_note}
            </Alert>
          )}
          {it.kev.length > 0 && (
            <Alert tone="bad" title={t("Lück gëtt schonn ausgenotzt")}>
              {t("{cves} steet an der CISA-KEV-Lëscht. Sou séier wéi méiglech updaten.", { cves: it.kev.join(", ") })}
            </Alert>
          )}

          <section>
            <div className="section-t">{t("Iwwersiicht")}</div>
            <dl className="kv">
              <dt>{t("Wat")}</dt>
              <dd>{it.what}</dd>
              <dt>{t("Zil")}</dt>
              <dd>
                <Link to={`/inventory?target=${encodeURIComponent(it.target)}`} className="mono">
                  {it.target}
                </Link>
              </dd>
              {it.target_info?.image && (
                <>
                  <dt>{t("Image")}</dt>
                  <dd className="mono">{it.target_info.image}</dd>
                </>
              )}
              {it.target_info?.version && (
                <>
                  <dt>{t("Versioun")}</dt>
                  <dd className="mono">{it.target_info.version}</dd>
                </>
              )}
              {it.target_info?.os && (
                <>
                  <dt>{t("System")}</dt>
                  <dd>
                    {it.target_info.os}
                    {it.target_info.kernel && <span className="mute"> · {t("Kernel")} {it.target_info.kernel}</span>}
                  </dd>
                </>
              )}
              <dt>{t("App")}</dt>
              <dd>{it.app}</dd>
              <dt>{t("Lücken")}</dt>
              <dd>
                {t("{c} kritesch · {h} héich · {f} mat Fix", { c: it.n_crit, h: it.n_high, f: it.n_fix })}
              </dd>
              <dt>{t("Fonnt")}</dt>
              <dd>{dateTime(it.created)}</dd>
              {it.decided && (
                <>
                  <dt>{t("Entscheet")}</dt>
                  <dd>
                    {t("{date} vum {user}", { date: dateTime(it.decided), user: it.decided_by ?? "?" })}
                    {it.via && <span className="mute"> · {VIA[it.via]}</span>}
                  </dd>
                </>
              )}
              {it.snooze_until && (
                <>
                  <dt>{t("Verschafft bis")}</dt>
                  <dd>{day(it.snooze_until)}</dd>
                </>
              )}
              {it.note && (
                <>
                  <dt>{t("Notiz")}</dt>
                  <dd>{it.note}</dd>
                </>
              )}
            </dl>
          </section>

          {it.last_run && (
            <section>
              <div className="section-t">{t("Leschte Laf")}</div>
              <LastRunBox r={it.last_run} />
            </section>
          )}

          {it.packages && it.packages.length > 0 && (
            <section>
              <div className="section-t">{t("Paketen ({n})", { n: it.packages.length })}</div>
              <PackageTable packages={it.packages} />
            </section>
          )}

          <section>
            <div className="section-t">{t("Lücken déi dësen Update zou mécht ({n})", { n: it.vulns.length })}</div>
            <VulnTable vulns={it.vulns} showFixFilter={false} />
          </section>

          {it.history.length > 0 && (
            <section>
              <div className="section-t">{t("Verlaf")}</div>
              <ol className="timeline">
                {[...it.history].reverse().map((h, i) => (
                  <li key={i}>
                    <span className="tl-dot" aria-hidden />
                    <div>
                      <strong>{t(h.what)}</strong> <span className="mute">· {h.by}</span>
                      <div className="mute" style={{ fontSize: 12.5 }}>
                        {when(h.at)}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            </section>
          )}
        </>
      ) : null}
    </Drawer>
  );
}

export function LastRunBox({ r }: { r: { result: string; why: string | null; error: string | null; backup: string | null; rollback_tag: string | null } }) {
  const res = resultOf(r.result);
  return (
    <div className={`lastrun ${res.tone}`}>
      <div className="row">
        <span className={`res-ic ${res.tone}`} aria-hidden>
          {res.icon}
        </span>
        <strong>{res.label}</strong>
        {r.why && <span className="mute">· {r.why}</span>}
      </div>
      {r.error && <pre className="err-pre">{r.error}</pre>}
      <dl className="kv" style={{ marginTop: 8 }}>
        {r.backup && (
          <>
            <dt>{t("Backup")}</dt>
            <dd className="mono">
              <Link to={`/backups?q=${encodeURIComponent(r.backup)}`}>{r.backup}</Link>
            </dd>
          </>
        )}
        {r.rollback_tag && (
          <>
            <dt>{t("Rollback-Tag")}</dt>
            <dd className="mono">{r.rollback_tag}</dd>
          </>
        )}
      </dl>
    </div>
  );
}
