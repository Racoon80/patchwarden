import { Fragment, useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { useItems } from "../api/hooks";
import type { ActAction, Item, ItemStatus, Level, TargetKind } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Badge, Button, Checkbox, Empty, EpssBadge, ErrorBox, IconButton, KevBadge, LevelBadge, Loading, SearchInput, Select, Tabs } from "../components/ui";
import { Icon } from "../components/Icon";
import { ActDialog, ACTIONS_FOR, canDo, useActRunner, type DialogKind } from "../components/ActDialogs";
import { ItemDrawer, statusTone } from "../components/ItemDrawer";
import { useCan } from "../lib/auth";
import { KIND, STATUS } from "../lib/labels";
import { day, when } from "../lib/format";
import { t, tk, tn } from "../i18n";
import { useQueryState } from "../lib/useParams";

const FETCH: ItemStatus[] = ["open", "queued", "rejected", "snoozed", "done", "failed", "rebooting"];
type TabKey = "open" | "queued" | "rejected" | "snoozed" | "done" | "failed";
const TABS: { key: TabKey; label: string; statuses: ItemStatus[] }[] = [
  { key: "open", label: tk("Op"), statuses: ["open"] },
  { key: "queued", label: tk("Fir d'Nuecht"), statuses: ["queued"] },
  { key: "rejected", label: tk("Ofgeleent"), statuses: ["rejected"] },
  { key: "snoozed", label: tk("Verschafft"), statuses: ["snoozed"] },
  { key: "done", label: tk("Gemaach"), statuses: ["done"] },
  { key: "failed", label: tk("Feeler|Status"), statuses: ["failed", "rebooting"] },
];
const EMPTY_TEXT: Record<string, [string, string]> = {
  open: [tk("Alles um neiste Stand."), tk("Keen Update waart op eng Entscheedung.")],
  queued: [tk("Näischt fir d'Nuecht geplangt."), tk("Wiel Updaten aus an dréck „Haut d'Nuecht“.")],
  rejected: [tk("Näischt ofgeleent."), ""],
  snoozed: [tk("Näischt verschafft."), ""],
  done: [tk("Nach näischt gemaach."), ""],
  failed: [tk("Keng Feeler."), tk("Alles wat gelaf ass, huet geschafft.")],
};

interface Group {
  key: string;
  app: string;
  items: Item[];
  level: Level;
  crit: number;
  high: number;
  fix: number;
  kev: boolean;
  epss: number;
  reboot: boolean;
  manual: boolean;
  hosts: string[];
}
function groupItems(items: Item[]): Group[] {
  const m = new Map<string, Item[]>();
  for (const it of items) {
    const k = `${it.host}::${it.app}`;
    const l = m.get(k);
    if (l) l.push(it);
    else m.set(k, [it]);
  }
  return [...m.entries()]
    .map(([key, list]) => {
      list.sort((a, b) => b.level - a.level || a.name.localeCompare(b.name));
      return {
        key,
        app: list[0].app,
        items: list,
        level: Math.max(...list.map((i) => i.level)) as Level,
        crit: list.reduce((s, i) => s + i.n_crit, 0),
        high: list.reduce((s, i) => s + i.n_high, 0),
        fix: list.reduce((s, i) => s + i.n_fix, 0),
        kev: list.some((i) => i.kev.length > 0),
        epss: Math.max(...list.map((i) => i.epss ?? 0)),
        reboot: list.some((i) => i.reboot),
        manual: list.every((i) => !!i.manual),
        hosts: [...new Set(list.map((i) => i.host))],
      };
    })
    .sort((a, b) => Number(b.kev) - Number(a.kev) || b.level - a.level || b.epss - a.epss || b.crit - a.crit || b.high - a.high || a.app.localeCompare(b.app));
}

export function UpdatesPage() {
  const qs = useQueryState();
  const can = useCan("approver");
  const q = useItems(FETCH);
  const { run, pending } = useActRunner();

  const statusParam = qs.get("status", "open");
  const tab = TABS.find((t) => t.statuses.join(",") === statusParam || t.key === statusParam);
  const statuses = tab ? tab.statuses : (statusParam.split(",").filter((s) => FETCH.includes(s as ItemStatus)) as ItemStatus[]);
  const host = qs.get("host");
  const kind = qs.get("kind");
  const level = qs.get("level");
  const search = qs.get("q");
  const manualOnly = qs.get("manual") === "1";
  const rebootOnly = qs.get("reboot") === "1";
  const kevOnly = qs.get("kev") === "1";
  const openId = qs.get("item") || null;

  const [sel, setSel] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [dialog, setDialog] = useState<{ kind: DialogKind; items: Item[] }>({ kind: null, items: [] });

  const all = q.data ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const t of TABS) c[t.key] = all.filter((i) => t.statuses.includes(i.status)).length;
    return c;
  }, [all]);
  const hosts = useMemo(() => [...new Set(all.map((i) => i.host))].sort(), [all]);
  const kinds = useMemo(() => [...new Set(all.map((i) => i.kind))].sort() as TargetKind[], [all]);

  const filtered = useMemo(() => {
    const s = search.trim().toLowerCase();
    const minLevel = level ? Number(level) : 0;
    return all.filter(
      (i) =>
        statuses.includes(i.status) &&
        (!host || i.host === host) &&
        (!kind || i.kind === kind) &&
        i.level >= minLevel &&
        (!manualOnly || !!i.manual) &&
        (!rebootOnly || i.reboot) &&
        (!kevOnly || i.kev.length > 0) &&
        (!s || i.name.toLowerCase().includes(s) || i.app.toLowerCase().includes(s) || i.what.toLowerCase().includes(s) || i.top.some((v) => v.cve.toLowerCase().includes(s))),
    );
  }, [all, statuses, host, kind, level, search, manualOnly, rebootOnly, kevOnly]);
  const groups = useMemo(() => groupItems(filtered), [filtered]);

  // drop selections that are no longer visible
  useEffect(() => {
    setSel((prev) => {
      const vis = new Set(filtered.map((i) => i.id));
      const n = new Set([...prev].filter((id) => vis.has(id)));
      return n.size === prev.size ? prev : n;
    });
  }, [filtered]);

  // Esc clears the selection (when no dialog/drawer is open)
  useEffect(() => {
    const h = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape" && !document.querySelector("dialog[open]") && sel.size) setSel(new Set());
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [sel.size]);

  const selected = filtered.filter((i) => sel.has(i.id));
  const avail = (a: ActAction) => selected.filter((i) => canDo(i, a));
  const toggle = (ids: string[], on: boolean) =>
    setSel((prev) => {
      const n = new Set(prev);
      ids.forEach((id) => (on ? n.add(id) : n.delete(id)));
      return n;
    });
  const allIds = filtered.map((i) => i.id);
  const allOn = allIds.length > 0 && allIds.every((id) => sel.has(id));
  const someOn = allIds.some((id) => sel.has(id));

  const setTab = (k: string) => {
    setSel(new Set());
    qs.set({ status: k === "open" ? null : k });
  };
  const openItem = (id: string) => qs.set({ item: id }, true);
  const closeItem = () => qs.set({ item: null });
  const filtersOn = !!(host || kind || level || search || manualOnly || rebootOnly || kevOnly);
  const tabValue: string = tab?.key ?? "custom";

  return (
    <div className="page page-updates">
      <PageHeader
        title={t("Updates")}
        sub={
          q.data
            ? counts.open
              ? tn(counts.open, "{n} Update waart op eng Entscheedung · {q} fir d'Nuecht", "{n} Updaten waarden op eng Entscheedung · {q} fir d'Nuecht", { q: counts.queued })
              : t("Alles entscheet · {q} fir d'Nuecht", { q: counts.queued })
            : " "
        }
      />
      <Tabs
        label={t("Status")}
        value={tabValue}
        onChange={setTab}
        tabs={[
          ...TABS.map((tb) => ({ value: tb.key as string, label: t(tb.label), count: counts[tb.key] })),
          ...(tab ? [] : [{ value: "custom", label: statuses.map((s) => STATUS[s]).join(" + ") || t("Filter"), count: filtered.length }]),
        ]}
      />
      <div className="filters">
        <div className="filters-search">
          <SearchInput value={search} onChange={(v) => qs.set({ q: v })} placeholder={t("App, Container oder CVE sichen")} />
        </div>
        <Select
          label={t("Host")}
          value={host}
          onChange={(v) => qs.set({ host: v })}
          options={[{ value: "", label: t("All Hosten") }, ...hosts.map((h) => ({ value: h, label: h }))]}
        />
        <Select
          label={t("Typ")}
          value={kind}
          onChange={(v) => qs.set({ kind: v })}
          options={[{ value: "", label: t("All Typen") }, ...kinds.map((k) => ({ value: k, label: KIND[k] }))]}
        />
        <Select
          label={t("Niveau")}
          value={level}
          onChange={(v) => qs.set({ level: v })}
          options={[
            { value: "", label: t("All Niveauen") },
            { value: "4", label: "▲ " + t("Nëmme kritesch") },
            { value: "3", label: "◆ " + t("Héich a méi") },
            { value: "2", label: "● " + t("Mat Lücken") },
          ]}
        />
        <div className="filter-chips" role="group" aria-label={t("Weider Filteren")}>
          <button type="button" className={`chip ${kevOnly ? "on" : ""}`} aria-pressed={kevOnly} onClick={() => qs.set({ kev: kevOnly ? null : "1" })}>
            KEV
          </button>
          <button type="button" className={`chip ${rebootOnly ? "on" : ""}`} aria-pressed={rebootOnly} onClick={() => qs.set({ reboot: rebootOnly ? null : "1" })}>
            {t("Neistart")}
          </button>
          <button type="button" className={`chip ${manualOnly ? "on" : ""}`} aria-pressed={manualOnly} onClick={() => qs.set({ manual: manualOnly ? null : "1" })}>
            {t("Vun Hand")}
          </button>
        </div>
        {filtersOn && (
          <Button size="sm" variant="ghost" icon="x" onClick={() => qs.set({ host: null, kind: null, level: null, q: null, manual: null, reboot: null, kev: null })}>
            {t("Filter ewech")}
          </Button>
        )}
      </div>

      <div className="card table-card">
        {q.isPending ? (
          <div className="card-b">
            <Loading rows={10} />
          </div>
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : !filtered.length ? (
          filtersOn ? (
            <Empty icon="filter" title={t("Näischt fonnt")}>
              {t("Keen Update passt op dës Filteren.")}
            </Empty>
          ) : (
            <Empty icon={tabValue === "open" || tabValue === "failed" ? "check" : "box"} tone={tabValue === "open" || tabValue === "failed" ? "ok" : undefined} title={t(EMPTY_TEXT[tabValue]?.[0] ?? "Näischt.")}>
              {EMPTY_TEXT[tabValue]?.[1] ? t(EMPTY_TEXT[tabValue][1]) : null}
            </Empty>
          )
        ) : (
          <div className="table-wrap">
            <table className="t items-t">
              <thead>
                <tr>
                  {can && (
                    <th className="cb">
                      <Checkbox label={t("All auswielen")} checked={allOn} indeterminate={!allOn && someOn} onChange={(v) => toggle(allIds, v)} />
                    </th>
                  )}
                  <th style={{ width: 110 }}>{t("Niveau")}</th>
                  <th>{t("App")}</th>
                  <th>{t("Host")}</th>
                  <th>{t("Lücken")}</th>
                  <th>{t("Hiweis")}</th>
                  <th className="hide-md">{t("Status")}</th>
                  <th style={{ width: 40 }}>
                    <span className="sr-only">{t("Detailer")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => {
                  if (g.items.length === 1) return <ItemRow key={g.key} it={g.items[0]} can={can} sel={sel} toggle={toggle} open={openItem} active={openId === g.items[0].id} />;
                  const isOpen = expanded.has(g.key) || !!search;
                  const ids = g.items.map((i) => i.id);
                  const on = ids.every((id) => sel.has(id));
                  const some = ids.some((id) => sel.has(id));
                  const flip = () =>
                    setExpanded((p) => {
                      const n = new Set(p);
                      if (n.has(g.key)) n.delete(g.key);
                      else n.add(g.key);
                      return n;
                    });
                  return (
                    <Fragment key={g.key}>
                      <tr
                        className={`click group-row ${on ? "sel" : ""}`}
                        tabIndex={0}
                        aria-expanded={isOpen}
                        onClick={flip}
                        onKeyDown={(e: KeyboardEvent) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            flip();
                          }
                        }}
                      >
                        {can && (
                          <td className="cb">
                            <Checkbox label={t("{name} auswielen", { name: g.app })} checked={on} indeterminate={!on && some} onChange={(v) => toggle(ids, v)} />
                          </td>
                        )}
                        <td>
                          <LevelBadge level={g.level} />
                        </td>
                        <td>
                          <div className="row" style={{ gap: 6 }}>
                            <Icon name={isOpen ? "chevronDown" : "chevronRight"} size={14} className="faint" />
                            <span className="name">{g.app}</span>
                            <span className="badge outline">{t("{n} Deeler", { n: g.items.length })}</span>
                          </div>
                          <div className="sub">{g.items.map((i) => i.name).join(", ")}</div>
                        </td>
                        <td className="nowrap">{g.hosts.join(", ")}</td>
                        <td>
                          <CveCell crit={g.crit} high={g.high} fix={g.fix} />
                        </td>
                        <td>
                          <div className="row wrap" style={{ gap: 4 }}>
                            {g.kev && <KevBadge />}
                            <EpssBadge value={g.epss} />
                            {g.reboot && <RebootBadge />}
                            {g.manual && <ManualBadge text={t("All Deeler vun Hand")} />}
                          </div>
                        </td>
                        <td className="hide-md" />
                        <td />
                      </tr>
                      {isOpen &&
                        g.items.map((it) => <ItemRow key={it.id} it={it} can={can} sel={sel} toggle={toggle} open={openItem} child active={openId === it.id} />)}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {can && selected.length > 0 && (
        <div className="bulkbar" role="region" aria-label={t("Auswiel")}>
          <span className="bulk-n">
            <strong>{selected.length}</strong> {t("ausgewielt")}
          </span>
          <IconButton icon="x" label={t("Auswiel ophiewen (Esc)")} onClick={() => setSel(new Set())} />
          <span className="bulk-sep" />
          {avail("now").length > 0 && (
            <Button variant="sun" icon="bolt" onClick={() => setDialog({ kind: "now", items: selected })}>
              {t("Elo maachen")}
            </Button>
          )}
          {avail("install").length > 0 && (
            <Button icon="download" onClick={() => setDialog({ kind: "install", items: selected })}>
              {t("Just installéieren")}
            </Button>
          )}
          {avail("night").length > 0 && (
            <Button variant="night" icon="moon" busy={pending} onClick={() => run("night", avail("night").map((i) => i.id), {}, () => setSel(new Set()))}>
              {t("Haut d'Nuecht")}
            </Button>
          )}
          {avail("snooze").length > 0 && (
            <Button icon="clock" onClick={() => setDialog({ kind: "snooze", items: selected })}>
              {t("Verschafen bis …")}
            </Button>
          )}
          {avail("reject").length > 0 && (
            <Button variant="danger-ghost" icon="ban" onClick={() => setDialog({ kind: "reject", items: selected })}>
              {t("Net maachen")}
            </Button>
          )}
          {avail("undo").length > 0 && (
            <Button icon="undo" busy={pending} onClick={() => run("undo", avail("undo").map((i) => i.id), {}, () => setSel(new Set()))}>
              {t("Zréck")}
            </Button>
          )}
          {!ACTIONS_FOR_ANY(selected) && <span className="mute">{t("Hei kann een näischt maachen.")}</span>}
        </div>
      )}

      <ItemDrawer id={openId} onClose={closeItem} onDialog={(kind, items) => setDialog({ kind, items })} />
      <ActDialog
        kind={dialog.kind}
        items={dialog.items}
        onClose={() => setDialog({ kind: null, items: [] })}
        onDone={() => {
          setSel(new Set());
        }}
      />
    </div>
  );
}

const ACTIONS_FOR_ANY = (items: Item[]) => items.some((i) => ACTIONS_FOR[i.status].some((a) => canDo(i, a)));

function ItemRow({
  it,
  can,
  sel,
  toggle,
  open,
  child,
  active,
}: {
  it: Item;
  can: boolean;
  sel: Set<string>;
  toggle: (ids: string[], on: boolean) => void;
  open: (id: string) => void;
  child?: boolean;
  active?: boolean;
}) {
  const on = sel.has(it.id);
  return (
    <tr
      className={["click", on && "sel", child && "child-row", active && "active"].filter(Boolean).join(" ")}
      tabIndex={0}
      onClick={() => open(it.id)}
      onKeyDown={(e) => {
        if (e.key === "Enter") open(it.id);
        if (e.key === " " && can) {
          e.preventDefault();
          toggle([it.id], !on);
        }
      }}
    >
      {can && (
        <td className="cb">
          <Checkbox label={t("{name} auswielen", { name: it.name })} checked={on} onChange={(v) => toggle([it.id], v)} />
        </td>
      )}
      <td>
        <LevelBadge level={it.level} />
      </td>
      <td className={child ? "child-cell" : undefined}>
        <div className="name wrap-any">{it.name}</div>
        <div className="sub wrap-any">
          {KIND[it.kind]} · {it.what}
        </div>
        {it.manual && <div className="sub manual-why">{t("Vun Hand")}: {it.manual}</div>}
      </td>
      <td className="nowrap">{it.host}</td>
      <td>
        <CveCell crit={it.n_crit} high={it.n_high} fix={it.n_fix} />
      </td>
      <td>
        <div className="row wrap" style={{ gap: 4 }}>
          {it.kev.length > 0 && <KevBadge title={it.kev.join(", ")} />}
          <EpssBadge value={it.epss} />
          {it.action === "reboot" ? (
            <Badge tone="warn" icon="reboot" title={t("Installéiert, waart op en Neistart")}>
              {t("Prett fir Neistart")}
            </Badge>
          ) : (
            it.reboot && <RebootBadge />
          )}
          {it.stage === "install" && it.status === "queued" && (
            <Badge tone="outline" icon="download" title={t("Just installéieren, ouni Neistart")}>
              {t("just installéieren")}
            </Badge>
          )}
          {it.downloaded && it.status !== "done" && (
            <Badge tone="outline" icon="download" title={t("Paketer schonn erofgelueden: {at}", { at: it.downloaded.replace("T", " ").slice(0, 16) })}>
              {t("erofgelueden")}
            </Badge>
          )}
          {it.manual && <ManualBadge text={it.manual} />}
          {it.night_note && (
            <Badge tone="warn" icon="alert" title={it.night_note}>
              {t("iwwersprongen")}
            </Badge>
          )}
          {it.note && (
            <Badge tone="outline" icon="file" title={it.note}>
              {t("Notiz")}
            </Badge>
          )}
        </div>
      </td>
      <td className="hide-md">
        <StatusCell it={it} />
      </td>
      <td>
        <Icon name="chevronRight" size={15} className="faint" />
      </td>
    </tr>
  );
}

function StatusCell({ it }: { it: Item }) {
  if (it.status === "snoozed" && it.snooze_until)
    return (
      <span className="sub nowrap">
        <Icon name="clock" size={12} /> {t("bis {date}", { date: day(it.snooze_until) })}
      </span>
    );
  if (it.status === "open")
    return <span className="sub nowrap">{t("fonnt {when}", { when: when(it.created) })}</span>;
  return (
    <span className="nowrap">
      <Badge tone={statusTone(it.status)}>{STATUS[it.status]}</Badge>
      {it.decided && <span className="sub"> {when(it.decided)}{it.decided_by ? ` · ${it.decided_by}` : ""}</span>}
    </span>
  );
}

function CveCell({ crit, high, fix }: { crit: number; high: number; fix: number }) {
  if (!crit && !high && !fix) return <span className="faint">–</span>;
  return (
    <span className="counts" aria-label={t("{c} kritesch · {h} héich · {f} mat Fix", { c: crit, h: high, f: fix })}>
      <span className={`c ${crit ? "crit" : "zero"}`} aria-hidden title={t("Kritesch")}>
        {crit ? `${t("K")} ${crit}` : "–"}
      </span>
      <span className={`c ${high ? "high" : "zero"}`} aria-hidden title={t("Héich")}>
        {high ? `${t("H")} ${high}` : "–"}
      </span>
      <span className="c low" aria-hidden title={t("Lücken mat Fix")}>
        {t("{n} fix", { n: fix })}
      </span>
    </span>
  );
}

const RebootBadge = () => (
  <Badge tone="warn" icon="reboot" title={t("Neistart néideg")}>
    {t("Neistart")}
  </Badge>
);
const ManualBadge = ({ text }: { text: string }) => (
  <Badge tone="outline" icon="hand" title={text}>
    {t("vun Hand")}
  </Badge>
);
