import { Fragment, useMemo, useState } from "react";
import { useBackups } from "../api/hooks";
import { api, errorText } from "../api/client";
import type { Backup, VerifyResult } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Badge, Button, CopyButton, Empty, ErrorBox, Loading, Pager, SearchInput, Select, usePaged } from "../components/ui";
import { Icon } from "../components/Icon";
import { useToast } from "../components/Toasts";
import { useCan } from "../lib/auth";
import { kindLabel } from "../lib/labels";
import { bytes, duration, plural, when, dateTime } from "../lib/format";
import { useQueryState } from "../lib/useParams";
import { useNow } from "../lib/useNow";
import { t, tn } from "../i18n";

type VState = { state: "running"; since: number } | { state: "done"; ok: boolean; text: string };

export default function BackupsPage() {
  const qs = useQueryState();
  const q = useBackups();
  const isAdmin = useCan("admin");
  const toast = useToast();
  const search = qs.get("q");
  const kind = qs.get("kind");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [verify, setVerify] = useState<Record<string, VState>>({});

  const all = q.data ?? [];
  const kinds = useMemo(() => [...new Set(all.map((b) => b.kind))].sort(), [all]);
  const groups = useMemo(() => {
    const s = search.trim().toLowerCase();
    const list = all.filter((b) => (!kind || b.kind === kind) && (!s || b.target.toLowerCase().includes(s) || b.prefix.toLowerCase().includes(s)));
    const m = new Map<string, Backup[]>();
    for (const b of list) m.set(b.target, [...(m.get(b.target) ?? []), b]);
    return [...m.entries()]
      .map(([target, bs]) => ({ target, backups: bs.sort((a, b) => b.at.localeCompare(a.at)) }))
      .sort((a, b) => b.backups[0].at.localeCompare(a.backups[0].at));
  }, [all, search, kind]);
  const pg = usePaged(groups, 25, `${search}|${kind}|${groups.length}`);
  const totalBytes = all.reduce((s, b) => s + b.files.reduce((x, f) => x + f.bytes, 0), 0);

  const runVerify = async (prefix: string) => {
    setVerify((v) => ({ ...v, [prefix]: { state: "running", since: Date.now() } }));
    try {
      const r = await api.post<VerifyResult>("/backups/verify", { prefix });
      setVerify((v) => ({ ...v, [prefix]: { state: "done", ok: r.ok, text: r.text } }));
      toast.push(r.text || (r.ok ? t("Backup ass an der Rei.") : t("Backup huet Feeler.")), r.ok ? "ok" : "bad");
    } catch (e) {
      setVerify((v) => ({ ...v, [prefix]: { state: "done", ok: false, text: errorText(e) } }));
      toast.push(errorText(e), "bad");
    }
  };
  const flip = (p: string) =>
    setOpen((s) => {
      const n = new Set(s);
      if (n.has(p)) n.delete(p);
      else n.add(p);
      return n;
    });

  return (
    <div className="page">
      <PageHeader
        title={t("Backups")}
        sub={q.data ? tn(all.length, "{n} Backup vu {targets} Ziler · {size} am Bucket „hermes“", "{n} Backups vu {targets} Ziler · {size} am Bucket „hermes“", { targets: groups.length, size: bytes(totalBytes) }) : " "}
      />
      <div className="filters">
        <div className="filters-search">
          <SearchInput value={search} onChange={(v) => qs.set({ q: v })} placeholder={t("Zil oder Pfad sichen")} />
        </div>
        <Select label={t("Typ")} value={kind} onChange={(v) => qs.set({ kind: v })} options={[{ value: "", label: t("All Typen") }, ...kinds.map((k) => ({ value: k, label: kindLabel(k) }))]} />
      </div>
      <div className="card table-card">
        {q.isPending ? (
          <div className="card-b">
            <Loading rows={10} />
          </div>
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : !groups.length ? (
          <Empty icon="archive" title={all.length ? t("Näischt fonnt") : t("Nach keng Backups")}>
            {all.length ? t("Kee Backup passt op dës Filteren.") : t("Virun all Update gëtt e Backup gemaach.")}
          </Empty>
        ) : (
          <>
            <div className="table-wrap">
              <table className="t backups-t">
                <thead>
                  <tr>
                    <th>{t("Zäit")}</th>
                    <th className="hide-sm">{t("Fichieren")}</th>
                    <th className="num">{t("Gréisst")}</th>
                    <th style={{ width: 220 }}>{t("Kontroll")}</th>
                  </tr>
                </thead>
                <tbody>
                  {pg.slice.map((g) => (
                    <Fragment key={g.target}>
                      <tr className="group-head">
                        <td colSpan={4}>
                          <span className="name mono">{g.target}</span>
                          <span className="mute"> · {kindLabel(g.backups[0].kind)} · {plural(g.backups.length, "Backup", "Backups")}</span>
                        </td>
                      </tr>
                      {g.backups.map((b) => {
                        const size = b.files.reduce((s, f) => s + f.bytes, 0);
                        const isOpen = open.has(b.prefix);
                        return (
                          <Fragment key={b.prefix}>
                            <tr className="click" tabIndex={0} aria-expanded={isOpen} onClick={() => flip(b.prefix)} onKeyDown={(e) => e.key === "Enter" && flip(b.prefix)}>
                              <td>
                                <div className="row" style={{ gap: 6 }}>
                                  <Icon name={isOpen ? "chevronDown" : "chevronRight"} size={14} className="faint" />
                                  <span title={dateTime(b.at)}>{when(b.at)}</span>
                                </div>
                                <div className="sub mono wrap-any" style={{ paddingLeft: 20 }}>
                                  {b.prefix}
                                </div>
                              </td>
                              <td className="hide-sm mute">{b.files.length}</td>
                              <td className="num nowrap">{bytes(size)}</td>
                              <td onClick={(e) => e.stopPropagation()}>
                                <VerifyCell state={verify[b.prefix]} admin={isAdmin} onVerify={() => runVerify(b.prefix)} />
                              </td>
                            </tr>
                            {isOpen && (
                              <tr className="expand-row">
                                <td colSpan={4}>
                                  <table className="t compact inner">
                                    <thead>
                                      <tr>
                                        <th>{t("Fichier")}</th>
                                        <th className="num">{t("Gréisst")}</th>
                                        <th>sha256</th>
                                      </tr>
                                    </thead>
                                    <tbody>
                                      {b.files.map((f) => (
                                        <tr key={f.name}>
                                          <td className="mono">{f.name}</td>
                                          <td className="num nowrap">{bytes(f.bytes)}</td>
                                          <td>
                                            <div className="row" style={{ gap: 6 }}>
                                              <code className="mute" title={f.sha256}>
                                                {f.sha256.slice(0, 16)}…
                                              </code>
                                              <CopyButton text={f.sha256} label={t("Kopéieren")} />
                                            </div>
                                          </td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={pg.page} pages={pg.pages} total={groups.length} onPage={pg.setPage} unit={t("Ziler")} />
          </>
        )}
      </div>
    </div>
  );
}

function VerifyCell({ state, admin, onVerify }: { state?: VState; admin: boolean; onVerify: () => void }) {
  if (state?.state === "running") return <VerifyRunning since={state.since} />;
  return (
    <div className="row" style={{ gap: 8 }}>
      {state?.state === "done" && (
        <Badge tone={state.ok ? "ok" : "bad"} icon={state.ok ? "check" : "alert"} title={state.text}>
          {state.ok ? t("ok") : t("Feeler")}
        </Badge>
      )}
      {admin ? (
        <Button size="sm" icon="shield" onClick={onVerify}>
          {t("Préiwen")}
        </Button>
      ) : (
        !state && <span className="faint">–</span>
      )}
    </div>
  );
}

function VerifyRunning({ since }: { since: number }) {
  const now = useNow(1000);
  return (
    <span className="row mute" role="status" style={{ gap: 8 }}>
      <span className="spinner" aria-hidden /> {t("Gëtt gepréift …")} {duration((now - since) / 1000)}
    </span>
  );
}
