import { useMemo, useState } from "react";
import { useAudit } from "../api/hooks";
import { PageHeader } from "../components/Layout";
import { Badge, Empty, ErrorBox, Loading, Pager, SearchInput, Select, usePaged } from "../components/ui";
import { dateTime } from "../lib/format";
import { useDebounced } from "../lib/useDebounced";
import { t, tk } from "../i18n";

const ACTION_LABEL: Record<string, string> = {
  login: tk("Login"),
  logout: tk("Logout"),
  act: tk("Entscheedung"),
  items: tk("Entscheedung"),
  password: tk("Passwuert"),
  totp: tk("2FA"),
  backup: tk("Backup"),
  scan: tk("Scan"),
  settings: tk("Astellungen"),
  users: tk("Benotzer"),
  token: tk("Token"),
  verify: tk("Backup préiwen"),
};
// older servers sent the detail as an object: never hand an object to React
function detailText(d: unknown): string {
  if (d == null) return "";
  return typeof d === "string" ? d : JSON.stringify(d);
}
function actionKey(a: string): string {
  return a.split(".")[0];
}
const ACTION_TONE: Record<string, string> = { act: "info", items: "info", password: "warn", totp: "warn", login: "outline", settings: "warn", users: "warn", token: "bad", verify: "ok", scan: "outline" };

export default function AuditPage() {
  const [q, setQ] = useState("");
  const [action, setAction] = useState("");
  const dq = useDebounced(q, 300);
  const audit = useAudit(dq);
  const rows = useMemo(() => (audit.data ?? []).filter((a) => !action || a.action === action), [audit.data, action]);
  const actions = useMemo(() => [...new Set((audit.data ?? []).map((a) => a.action))].sort(), [audit.data]);
  const pg = usePaged(rows, 100, `${dq}|${action}|${rows.length}`);

  return (
    <div className="page">
      <PageHeader title={t("Audit")} sub={t("Wien huet wéini wat gemaach.")} />
      <div className="filters">
        <div className="filters-search">
          <SearchInput value={q} onChange={setQ} placeholder={t("Benotzer, IP, Detail")} />
        </div>
        <Select label={t("Aktioun")} value={action} onChange={setAction} options={[{ value: "", label: t("All Aktiounen") }, ...actions.map((a) => ({ value: a, label: t(ACTION_LABEL[a] ?? a) }))]} />
        {audit.isFetching && !audit.isPending && <span className="spinner" aria-label={t("Gëtt gelueden")} />}
      </div>
      <div className="card table-card">
        {audit.isPending ? (
          <div className="card-b">
            <Loading rows={12} />
          </div>
        ) : audit.isError ? (
          <ErrorBox error={audit.error} retry={() => void audit.refetch()} />
        ) : !rows.length ? (
          <Empty icon="audit" title={t("Näischt fonnt")} />
        ) : (
          <>
            <div className="table-wrap">
              <table className="t compact">
                <thead>
                  <tr>
                    <th style={{ width: 170 }}>{t("Zäit")}</th>
                    <th>{t("Benotzer")}</th>
                    <th className="hide-sm">{t("IP")}</th>
                    <th>{t("Aktioun")}</th>
                    <th>{t("Detail")}</th>
                  </tr>
                </thead>
                <tbody>
                  {pg.slice.map((a, i) => (
                    <tr key={a.at + a.user + i} className="hover">
                      <td className="nowrap mute">{dateTime(a.at)}</td>
                      <td className="name">{a.user}</td>
                      <td className="hide-sm mono mute">{a.ip}</td>
                      <td>
                        <Badge tone={ACTION_TONE[actionKey(a.action)] ?? "outline"}>{ACTION_LABEL[a.action] ? t(ACTION_LABEL[a.action]) : ACTION_LABEL[actionKey(a.action)] ? `${t(ACTION_LABEL[actionKey(a.action)])} · ${a.action.split(".").slice(1).join(".")}` : a.action}</Badge>
                      </td>
                      <td className="wrap-any">{detailText(a.detail) || <span className="faint">–</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={t("Andréi")} />
          </>
        )}
      </div>
    </div>
  );
}
