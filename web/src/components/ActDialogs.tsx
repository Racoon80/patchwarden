// Decisions on updates: confirmation for "Elo maachen" / "Net maachen", the snooze dialog,
// and the shared mutation with toasts.
import { useState, type ReactNode } from "react";
import { useAct } from "../api/hooks";
import { errorText } from "../api/client";
import type { ActAction, Item, ItemStatus } from "../api/types";
import { useToast } from "./Toasts";
import { Modal } from "./Overlay";
import { Button, Field, Input, LevelBadge } from "./ui";
import { Icon } from "./Icon";
import { ACT_DONE, KIND } from "../lib/labels";
import { addDays, day } from "../lib/format";
import { t, tn } from "../i18n";

/** Which actions make sense for an item in this status. */
export const ACTIONS_FOR: Record<ItemStatus, ActAction[]> = {
  open: ["now", "install", "night", "reject", "snooze"],
  queued: ["now", "install", "undo", "reject", "snooze"],
  rejected: ["undo"],
  snoozed: ["now", "install", "night", "undo"],
  failed: ["now", "install", "night", "undo", "reject"],
  done: [],
  gone: [],
  rebooting: [],
};
export const canDo = (it: Item, a: ActAction) =>
  ACTIONS_FOR[it.status].includes(a) && !(it.manual && (a === "now" || a === "night" || a === "install")) && (a !== "install" || !!it.installable);

export function useActRunner() {
  const act = useAct();
  const toast = useToast();
  const run = (action: ActAction, ids: string[], extra: { until?: string; note?: string } = {}, done?: () => void) => {
    if (!ids.length) return;
    act.mutate(
      { action, ids, ...extra },
      {
        onSuccess: (r) => {
          toast.push(r.text || ACT_DONE[action], r.skipped ? "warn" : "ok");
          done?.();
        },
        onError: (e) => toast.push(errorText(e), "bad"),
      },
    );
  };
  return { run, pending: act.isPending };
}

/** Plain-language list of what "Elo maachen" will do (v1 wording). */
function nowWarnings(items: Item[]): { text: string; warn: boolean }[] {
  const out: { text: string; warn: boolean }[] = [];
  const of = (k: string) => items.filter((i) => i.kind === k);
  if (of("docker").length)
    out.push({ text: t("All App ass e puer Minutten aus: Backup, Update, Kontroll. Leeft se duerno net, kënnt déi al Versioun zréck."), warn: false });
  if (of("lxc").length) out.push({ text: t("Container kréien e Snapshot. Geet eppes schif, gëtt de Snapshot zréckgesat."), warn: false });
  for (const a of of("vps"))
    out.push({
      text: t("{name}: start nei wann néideg.", { name: a.name }) + (a.gateway ? " " + t("Dann ass den Zougang vu baussen ongeféier eng Minutt ewech.") : ""),
      warn: !!a.gateway,
    });
  if (items.some((a) => a.kind !== "docker" && a.kind !== "lxc"))
    out.push({ text: t("Servere kréien e Backup, mee ginn net vum selwen zréckgerullt. Geet eppes schif, muss een vun Hand drun."), warn: true });
  const pve = of("pve-node");
  if (pve.length)
    out.push({
      text: t("Proxmox: de Server start nei, seng Servicer réckelen op déi aner.") + (pve.length > 1 ? " " + t("Si kommen een nom aneren drun; geet bei engem eppes schif, gëtt gestoppt.") : ""),
      warn: true,
    });
  for (const a of of("unraid"))
    out.push({
      text: a.self_host ? t("{host} start nei: all Appen, VMs an och dës Säit sinn eng Zäit ewech.", { host: a.host }) : t("{host} start nei: all Appen a VMs dorop sinn eng Zäit ewech.", { host: a.host }),
      warn: true,
    });
  return out;
}

function ItemList({ items }: { items: Item[] }) {
  const shown = items.slice(0, 8);
  return (
    <ul className="act-items">
      {shown.map((i) => (
        <li key={i.id}>
          <LevelBadge level={i.level} compact />
          <span className="grow ellipsis">
            <strong>{i.name}</strong> <span className="mute">· {i.host}</span>
          </span>
          <span className="mute nowrap">{KIND[i.kind]}</span>
          {i.reboot && (
            <span className="badge warn square">
              <Icon name="reboot" size={11} /> {t("Neistart")}
            </span>
          )}
        </li>
      ))}
      {items.length > shown.length && <li className="mute">{t("… an nach {n}", { n: items.length - shown.length })}</li>}
    </ul>
  );
}

export type DialogKind = "now" | "install" | "reject" | "snooze" | null;

export function ActDialog({ kind, items, onClose, onDone }: { kind: DialogKind; items: Item[]; onClose: () => void; onDone: () => void }) {
  const { run, pending } = useActRunner();
  const [note, setNote] = useState("");
  const [until, setUntil] = useState(addDays(7));
  const usable = items.filter((i) => kind && canDo(i, kind));
  const skipped = items.length - usable.length;
  const minDate = addDays(1);
  const dateErr = kind === "snooze" && (!/^\d{4}-\d{2}-\d{2}$/.test(until) || until < minDate) ? t("Datum muss an der Zukunft leien.") : null;

  const go = () => {
    if (!kind || dateErr) return;
    const extra = kind === "snooze" ? { until, note: note.trim() || undefined } : kind === "reject" ? { note: note.trim() || undefined } : {};
    run(kind, usable.map((i) => i.id), extra, () => {
      setNote("");
      onDone();
    });
    onClose();
  };

  let title: ReactNode = "";
  let body: ReactNode = null;
  let confirm: ReactNode = null;
  if (kind === "now") {
    title = usable.length === 1 ? t("{name} elo updaten?", { name: usable[0].name }) : t("{n} Updaten elo maachen?", { n: usable.length });
    const warns = nowWarnings(usable);
    body = (
      <>
        <ItemList items={usable} />
        <ul className="act-warn">
          {warns.map((w, i) => (
            <li key={i} className={w.warn ? "warn" : ""}>
              <Icon name={w.warn ? "alert" : "info"} size={15} />
              <span>{w.text}</span>
            </li>
          ))}
        </ul>
      </>
    );
    confirm = (
      <Button variant="sun" icon="bolt" onClick={go} disabled={!usable.length} busy={pending}>
        {t("Elo maachen")}
      </Button>
    );
  } else if (kind === "install") {
    title = usable.length === 1 ? t("{name}: just installéieren?", { name: usable[0].name }) : t("{n} Updaten just installéieren?", { n: usable.length });
    body = (
      <>
        <ItemList items={usable} />
        <ul className="act-warn">
          <li>
            <Icon name="info" size={15} />
            <span>{t("D'Paketer ginn elo installéiert, mat Backup virdrun. De Server start net nei a leeft weider.")}</span>
          </li>
          <li>
            <Icon name="reboot" size={15} />
            <span>{t("Brauch en en Neistart, steet deen duerno als eegent Update an der Lëscht: „Prett fir Neistart“.")}</span>
          </li>
        </ul>
      </>
    );
    confirm = (
      <Button variant="sun" icon="download" onClick={go} disabled={!usable.length} busy={pending}>
        {t("Just installéieren")}
      </Button>
    );
  } else if (kind === "reject") {
    title = usable.length === 1 ? t("{name} net maachen?", { name: usable[0].name }) : t("{n} Updaten net maachen?", { n: usable.length });
    body = (
      <>
        <ItemList items={usable} />
        <p>{t("Dës Versioun gëtt net installéiert. Kënnt vum selwen erëm, wann et eng nei Versioun gëtt.")}</p>
        <Field label={t("Notiz (fräiwëlleg)")} htmlFor="act-note" hint={t("Firwat? Hëlleft spéider.")}>
          <Input id="act-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
        </Field>
      </>
    );
    confirm = (
      <Button variant="danger" icon="ban" onClick={go} disabled={!usable.length} busy={pending}>
        {t("Net maachen")}
      </Button>
    );
  } else if (kind === "snooze") {
    title = usable.length === 1 ? t("{name} verschafen", { name: usable[0].name }) : t("{n} Updaten verschafen", { n: usable.length });
    body = (
      <>
        <ItemList items={usable} />
        <p>{t("Verstoppt bis zum Datum, dann ass et erëm op.")}</p>
        <div className="row wrap">
          {[
            [3, t("3 Deeg")],
            [7, t("1 Woch")],
            [14, t("2 Wochen")],
            [30, t("1 Mount")],
          ].map(([n, l]) => (
            <button key={n} type="button" className={`chip ${until === addDays(n as number) ? "on" : ""}`} onClick={() => setUntil(addDays(n as number))}>
              {l}
            </button>
          ))}
        </div>
        <Field label={t("Bis")} htmlFor="act-until" error={dateErr} hint={!dateErr ? t("Erëm op de {date}", { date: day(until) }) : undefined}>
          <Input id="act-until" type="date" min={minDate} value={until} invalid={!!dateErr} onChange={(e) => setUntil(e.target.value)} style={{ width: 180 }} />
        </Field>
        <Field label={t("Notiz (fräiwëlleg)")} htmlFor="act-note2">
          <Input id="act-note2" value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
        </Field>
      </>
    );
    confirm = (
      <Button variant="primary" icon="clock" onClick={go} disabled={!usable.length || !!dateErr} busy={pending}>
        {t("Verschafen")}
      </Button>
    );
  }

  return (
    <Modal
      open={!!kind}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button onClick={onClose} autoFocus>
            {t("Ofbriechen")}
          </Button>
          {confirm}
        </>
      }
    >
      {body}
      {skipped > 0 && (
        <p className="mute" style={{ fontSize: 13 }}>
          {tn(skipped, "{n} Update gëtt iwwersprongen (vun Hand oder passt net zum Status).", "{n} Updaten ginn iwwersprongen (vun Hand oder passt net zum Status).")}
        </p>
      )}
    </Modal>
  );
}
