import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useInventory, useTarget } from "../api/hooks";
import type { InventoryTarget, TargetKind, VulnCounts } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Alert, Badge, Button, Empty, ErrorBox, KevBadge, Loading, Pager, SearchInput, Select, Tabs, VulnCountChips, usePaged, LevelBadge } from "../components/ui";
import { Drawer } from "../components/Overlay";
import { PackageTable, VulnTable } from "../components/VulnTable";
import { Icon } from "../components/Icon";
import { Can } from "../lib/auth";
import { KIND, STATUS } from "../lib/labels";
import { bytes, num, when, dateTime } from "../lib/format";
import { t as tr, tn } from "../i18n";
import { useQueryState } from "../lib/useParams";
import { useScanAction } from "../lib/useScanAction";

type SortKey = "name" | "kind" | "host" | "vulns" | "fixable";

export default function InventoryPage() {
  const qs = useQueryState();
  const inv = useInventory();
  const scan = useScanAction();
  const tab = qs.get("tab", "targets");
  const kind = qs.get("kind");
  const host = qs.get("host");
  const search = qs.get("q");
  const errorsOnly = qs.get("errors") === "1";
  const updOnly = qs.get("update") === "1";
  const critOnly = qs.get("crit") === "1";
  const targetId = qs.get("target") || null;
  const [sort, setSort] = useState<{ k: SortKey; desc: boolean }>({ k: "vulns", desc: true });

  const targets = inv.data?.targets ?? [];
  const hosts = useMemo(() => [...new Set(targets.map((t) => t.host))].sort(), [targets]);
  const kinds = useMemo(() => [...new Set(targets.map((t) => t.kind))].sort() as TargetKind[], [targets]);
  const rows = useMemo(() => {
    const s = search.trim().toLowerCase();
    const score = (v: VulnCounts) => v.kev * 1e9 + v.critical * 1e6 + v.high * 1e3 + v.medium;
    const list = targets.filter(
      (t) =>
        (!kind || t.kind === kind) &&
        (!host || t.host === host) &&
        (!errorsOnly || !!t.error) &&
        (!updOnly || t.update) &&
        (!critOnly || t.vulns.critical > 0) &&
        (!s || t.name.toLowerCase().includes(s) || (t.image ?? "").toLowerCase().includes(s) || (t.compose_project ?? "").toLowerCase().includes(s) || t.id.toLowerCase().includes(s)),
    );
    const dir = sort.desc ? -1 : 1;
    return list.sort((a, b) => {
      let c = 0;
      if (sort.k === "name") c = a.name.localeCompare(b.name);
      else if (sort.k === "kind") c = a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name);
      else if (sort.k === "host") c = a.host.localeCompare(b.host) || a.name.localeCompare(b.name);
      else if (sort.k === "vulns") c = score(a.vulns) - score(b.vulns);
      else c = a.vulns.fixable - b.vulns.fixable;
      return c * dir;
    });
  }, [targets, kind, host, search, errorsOnly, updOnly, critOnly, sort]);
  const pg = usePaged(rows, 100, `${kind}|${host}|${search}|${errorsOnly}|${updOnly}|${critOnly}|${sort.k}${sort.desc}`);
  const errCount = targets.filter((t) => t.error).length;
  const filtersOn = !!(kind || host || search || errorsOnly || updOnly || critOnly);

  const th = (k: SortKey, label: string, cls?: string) => (
    <th className={cls} aria-sort={sort.k === k ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="sort" onClick={() => setSort((s) => ({ k, desc: s.k === k ? !s.desc : k === "vulns" || k === "fixable" }))}>
        {label}
        {sort.k === k && <Icon name="chevronDown" size={12} className={sort.desc ? undefined : "flip"} />}
      </button>
    </th>
  );

  return (
    <div className="page">
      <PageHeader
        title={tr("Inventar")}
        sub={inv.data ? tn(targets.length, "{n} Zil · Stand {when}", "{n} Ziler · Stand {when}", { when: when(inv.data.at) }) : " "}
        actions={
          <Can role="approver">
            <Button icon="refresh" onClick={scan.start} disabled={scan.disabled} busy={scan.pending || scan.running}>
              {scan.running ? tr("Scan leeft …") : tr("Elo scannen")}
            </Button>
          </Can>
        }
      />
      <Tabs
        label={tr("Inventar")}
        value={tab}
        onChange={(v) => qs.set({ tab: v === "targets" ? null : v })}
        tabs={[
          { value: "targets", label: tr("Ziler"), count: targets.length },
          { value: "skipped", label: tr("Net gepréift"), count: inv.data?.skipped.length ?? 0 },
        ]}
      />
      {inv.isPending ? (
        <div className="card card-b" style={{ marginTop: 14 }}>
          <Loading rows={12} />
        </div>
      ) : inv.isError ? (
        <ErrorBox error={inv.error} retry={() => void inv.refetch()} />
      ) : tab === "skipped" ? (
        <div className="card table-card" style={{ marginTop: 14 }}>
          {inv.data.skipped.length ? (
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>{tr("Zil")}</th>
                    <th>{tr("Firwat net")}</th>
                  </tr>
                </thead>
                <tbody>
                  {inv.data.skipped.map((s) => (
                    <tr key={s.id} className="hover">
                      <td>
                        <div className="name">{s.name}</div>
                        <div className="sub mono">{s.id}</div>
                      </td>
                      <td>{s.why}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty icon="check" tone="ok" title={tr("Alles gëtt gepréift")} />
          )}
        </div>
      ) : (
        <>
          <div className="filters">
            <div className="filters-search">
              <SearchInput value={search} onChange={(v) => qs.set({ q: v })} placeholder={tr("Numm, Image oder Compose-Projet")} />
            </div>
            <Select label={tr("Typ")} value={kind} onChange={(v) => qs.set({ kind: v })} options={[{ value: "", label: tr("All Typen") }, ...kinds.map((k) => ({ value: k, label: KIND[k] }))]} />
            <Select label={tr("Host")} value={host} onChange={(v) => qs.set({ host: v })} options={[{ value: "", label: tr("All Hosten") }, ...hosts.map((h) => ({ value: h, label: h }))]} />
            <div className="filter-chips" role="group" aria-label={tr("Weider Filteren")}>
              <button type="button" className={`chip ${updOnly ? "on" : ""}`} aria-pressed={updOnly} onClick={() => qs.set({ update: updOnly ? null : "1" })}>
                {tr("Mat Update")}
              </button>
              <button type="button" className={`chip ${critOnly ? "on" : ""}`} aria-pressed={critOnly} onClick={() => qs.set({ crit: critOnly ? null : "1" })}>
                {tr("Kritesch Lücken")}
              </button>
              <button type="button" className={`chip ${errorsOnly ? "on" : ""}`} aria-pressed={errorsOnly} onClick={() => qs.set({ errors: errorsOnly ? null : "1" })}>
                {tr("Feeler")} {errCount > 0 && <span className="chip-n">{errCount}</span>}
              </button>
            </div>
            {filtersOn && (
              <Button size="sm" variant="ghost" icon="x" onClick={() => qs.set({ kind: null, host: null, q: null, errors: null, update: null, crit: null })}>
                {tr("Filter ewech")}
              </Button>
            )}
          </div>
          <div className="card table-card">
            {!rows.length ? (
              <Empty icon="filter" title={tr("Näischt fonnt")}>
                {tr("Keen Zil passt op dës Filteren.")}
              </Empty>
            ) : (
              <>
                <div className="table-wrap">
                  <table className="t">
                    <thead>
                      <tr>
                        {th("name", tr("Numm"))}
                        {th("kind", tr("Typ"))}
                        {th("host", tr("Host"), "hide-sm")}
                        {th("vulns", tr("Lücken"))}
                        {th("fixable", tr("Mat Fix"), "num hide-md")}
                        <th>{tr("Update")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pg.slice.map((t) => (
                        <TargetRow key={t.id} t={t} active={t.id === targetId} onOpen={() => qs.set({ target: t.id }, true)} />
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={tr("Ziler")} />
              </>
            )}
          </div>
        </>
      )}
      <TargetDrawer id={targetId} onClose={() => qs.set({ target: null })} />
    </div>
  );
}

function TargetRow({ t, onOpen, active }: { t: InventoryTarget; onOpen: () => void; active: boolean }) {
  return (
    <tr className={active ? "click active" : "click"} tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>
      <td>
        <div className="row" style={{ gap: 6 }}>
          <span className="name wrap-any">{t.name}</span>
          {t.vulns.kev > 0 && <KevBadge />}
          {t.error && (
            <Badge tone="bad" icon="alert" title={t.error}>
              {tr("Feeler")}
            </Badge>
          )}
        </div>
        <div className="sub mono wrap-any">{t.image ?? t.version ?? t.os ?? t.id}</div>
      </td>
      <td className="nowrap">
        {KIND[t.kind] ?? t.kind}
        {t.state && t.state !== "running" && <div className="sub">{t.state}</div>}
      </td>
      <td className="nowrap hide-sm">{t.host}</td>
      <td>
        <VulnCountChips v={t.vulns} />
      </td>
      <td className="num hide-md">{t.vulns.fixable ? num(t.vulns.fixable) : <span className="faint">–</span>}</td>
      <td>
        {t.open_item ? (
          <Link to={`/updates?status=open,queued&item=${t.open_item}`} onClick={(e) => e.stopPropagation()} className="badge info">
            {tr("Update")} <Icon name="chevronRight" size={11} />
          </Link>
        ) : t.update ? (
          <Badge tone="outline">{tr("Update")}</Badge>
        ) : (
          <span className="faint">–</span>
        )}
      </td>
    </tr>
  );
}

function TargetDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const q = useTarget(id);
  const t = q.data;
  const counts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const v of t?.vulns ?? []) {
      const k = v.severity.toLowerCase() as keyof typeof c;
      if (k in c) c[k]++;
    }
    return c;
  }, [t]);
  const extra = (k: string): string | null => {
    const v = t?.[k];
    return typeof v === "string" || typeof v === "number" ? String(v) : null;
  };
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={t?.name ?? "…"}
      subtitle={t && `${KIND[t.kind] ?? t.kind} · ${t.host}`}
      badges={t && <VulnCountChips v={counts} />}
    >
      {q.isPending ? (
        <Loading rows={10} />
      ) : q.isError ? (
        <ErrorBox error={q.error} retry={() => void q.refetch()} />
      ) : t ? (
        <>
          {t.error && (
            <Alert tone="bad" title={tr("Feeler beim Scan")}>
              {t.error}
            </Alert>
          )}
          <section>
            <div className="section-t">{tr("Detailer")}</div>
            <dl className="kv">
              <dt>{tr("ID")}</dt>
              <dd className="mono">{t.id}</dd>
              {t.image && (
                <>
                  <dt>{tr("Image")}</dt>
                  <dd className="mono">{t.image}</dd>
                </>
              )}
              {t.version && (
                <>
                  <dt>{tr("Versioun")}</dt>
                  <dd className="mono">
                    {t.version}
                    {extra("latest") && extra("latest") !== t.version && <span className="mute"> → {extra("latest")}</span>}
                  </dd>
                </>
              )}
              {t.state && (
                <>
                  <dt>{tr("Zoustand")}</dt>
                  <dd>{t.state}</dd>
                </>
              )}
              {t.compose_project && (
                <>
                  <dt>{tr("Compose")}</dt>
                  <dd>{t.compose_project}</dd>
                </>
              )}
              {t.os && (
                <>
                  <dt>{tr("System")}</dt>
                  <dd>{t.os}</dd>
                </>
              )}
              {t.kernel && (
                <>
                  <dt>{tr("Kernel")}</dt>
                  <dd className="mono">{t.kernel}</dd>
                </>
              )}
              {extra("size") && (
                <>
                  <dt>{tr("Gréisst")}</dt>
                  <dd>{bytes(Number(extra("size")))}</dd>
                </>
              )}
              {extra("created") && (
                <>
                  <dt>{tr("Erstallt")}</dt>
                  <dd>{dateTime(extra("created")!.slice(0, 19))}</dd>
                </>
              )}
              {t["reboot_required"] === true && (
                <>
                  <dt>{tr("Neistart")}</dt>
                  <dd>
                    <Badge tone="warn" icon="reboot">
                      {tr("néideg")}
                    </Badge>
                  </dd>
                </>
              )}
              {extra("changelog") && (
                <>
                  <dt>{tr("Changelog")}</dt>
                  <dd>
                    <a href={/^https:\/\//.test(extra("changelog")!) ? extra("changelog")! : undefined} target="_blank" rel="noreferrer noopener">
                      {extra("changelog")} <Icon name="external" size={11} />
                    </a>
                  </dd>
                </>
              )}
            </dl>
          </section>
          {t.items?.length > 0 && (
            <section>
              <div className="section-t">{tr("Updates fir dëst Zil")}</div>
              <ul className="rel-items">
                {t.items.map((i) => (
                  <li key={i.id}>
                    <Link to={`/updates?status=${i.status}&item=${i.id}`}>
                      <LevelBadge level={i.level} compact />
                      <span className="grow">{i.what}</span>
                      <Badge tone="outline">{STATUS[i.status]}</Badge>
                      <Icon name="chevronRight" size={14} className="faint" />
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {t.upgradable?.length > 0 && (
            <section>
              <div className="section-t">{tr("Paketen mat Update ({n})", { n: t.upgradable.length })}</div>
              <PackageTable packages={t.upgradable} />
            </section>
          )}
          <section>
            <div className="section-t">{tr("Lücken ({n})", { n: num(t.vulns.length) })}</div>
            <VulnTable vulns={t.vulns} />
          </section>
        </>
      ) : null}
    </Drawer>
  );
}
