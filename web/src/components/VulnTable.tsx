import { useMemo, useState } from "react";
import type { PackageUpgrade, Severity, Vuln } from "../api/types";
import { EpssBadge, KevBadge, Pager, SearchInput, Segmented, SeverityBadge, usePaged, Empty } from "./ui";
import { Icon } from "./Icon";
import { nvd, sevOf } from "../lib/labels";
import { num } from "../lib/format";
import { t } from "../i18n";

const SEV_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
type SevFilter = "all" | "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

/** Paginated vuln list – targets can have thousands. */
export function VulnTable({ vulns, pageSize = 50, showFixFilter = true }: { vulns: Vuln[]; pageSize?: number; showFixFilter?: boolean }) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<SevFilter>("all");
  const [fix, setFix] = useState<"all" | "fix">("all");
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const v of vulns) c[sevOf(v.severity)] = (c[sevOf(v.severity)] ?? 0) + 1;
    return c;
  }, [vulns]);
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return vulns
      .filter((v) => (sev === "all" || sevOf(v.severity) === sev) && (fix === "all" || !!v.fixed))
      .filter((v) => !s || v.cve.toLowerCase().includes(s) || v.pkg.toLowerCase().includes(s) || (v.title ?? "").toLowerCase().includes(s))
      .sort(
        (a, b) =>
          Number(!!b.kev) - Number(!!a.kev) ||
          SEV_ORDER.indexOf(sevOf(a.severity)) - SEV_ORDER.indexOf(sevOf(b.severity)) ||
          (b.score ?? 0) - (a.score ?? 0) ||
          (b.epss ?? 0) - (a.epss ?? 0) ||
          a.cve.localeCompare(b.cve),
      );
  }, [vulns, q, sev, fix]);
  const pg = usePaged(rows, pageSize, `${q}|${sev}|${fix}|${vulns.length}`);

  if (!vulns.length) return <Empty icon="shield" tone="ok" title={t("Keng Lücken fonnt")} />;
  return (
    <div className="vt">
      <div className="vt-tools">
        <Segmented
          label={t("Gravitéit")}
          value={sev}
          onChange={setSev}
          options={[
            { value: "all", label: t("All {n}", { n: num(vulns.length) }) },
            ...(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((s) => ({
              value: s,
              label: `${{ CRITICAL: t("K"), HIGH: t("H"), MEDIUM: t("M"), LOW: t("N") }[s]} ${num(counts[s] ?? 0)}`,
            })),
          ]}
        />
        {showFixFilter && (
          <Segmented
            label={t("Fixbar")}
            value={fix}
            onChange={setFix}
            options={[
              { value: "all", label: t("All") },
              { value: "fix", label: t("Mat Fix") },
            ]}
          />
        )}
        <div className="grow" style={{ minWidth: 160 }}>
          <SearchInput value={q} onChange={setQ} placeholder={t("CVE oder Paket")} hotkey={false} />
        </div>
      </div>
      <div className="table-wrap bordered">
        <table className="t compact">
          <thead>
            <tr>
              <th>{t("Gravitéit")}</th>
              <th>CVE</th>
              <th>{t("Paket")}</th>
              <th>{t("Installéiert → Fix")}</th>
            </tr>
          </thead>
          <tbody>
            {pg.slice.map((v, i) => (
              <tr key={v.cve + v.pkg + i} className="hover">
                <td className="nowrap">
                  <div className="row" style={{ gap: 4 }}>
                    <SeverityBadge severity={v.severity} score={v.score} />
                    {v.kev && <KevBadge />}
                    <EpssBadge value={v.epss} />
                  </div>
                </td>
                <td>
                  <a href={nvd(v.cve)} target="_blank" rel="noreferrer noopener" className="mono nowrap">
                    {v.cve} <Icon name="external" size={11} />
                  </a>
                  {v.title && <div className="sub vt-title">{v.title}</div>}
                </td>
                <td className="mono wrap-any">{v.pkg}</td>
                <td className="mono wrap-any vt-ver">
                  <span className="mute">{v.installed || "–"}</span>
                  {" → "}
                  {v.fixed ? <span className="ok-t">{v.fixed}</span> : <span className="faint">{t("kee Fix")}</span>}
                </td>
              </tr>
            ))}
            {!pg.slice.length && (
              <tr>
                <td colSpan={4} className="mute" style={{ textAlign: "center", padding: 20 }}>
                  {t("Näischt fir dëse Filter.")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={t("Lücken")} />
      </div>
    </div>
  );
}

export function PackageTable({ packages, pageSize = 60 }: { packages: PackageUpgrade[]; pageSize?: number }) {
  const [onlySec, setOnlySec] = useState<"all" | "sec">("all");
  const [q, setQ] = useState("");
  const sec = packages.filter((p) => p.security).length;
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return packages
      .filter((p) => (onlySec === "all" || p.security) && (!s || p.pkg.toLowerCase().includes(s)))
      .sort((a, b) => Number(b.security) - Number(a.security) || a.pkg.localeCompare(b.pkg));
  }, [packages, onlySec, q]);
  const pg = usePaged(rows, pageSize, `${q}|${onlySec}|${packages.length}`);
  if (!packages.length) return <p className="mute">{t("Keng Paketen.")}</p>;
  return (
    <div className="vt">
      <div className="vt-tools">
        <Segmented
          label={t("Paketen")}
          value={onlySec}
          onChange={setOnlySec}
          options={[
            { value: "all", label: t("All {n}", { n: num(packages.length) }) },
            { value: "sec", label: t("Sécherheet {n}", { n: num(sec) }) },
          ]}
        />
        <div className="grow" style={{ minWidth: 160 }}>
          <SearchInput value={q} onChange={setQ} placeholder={t("Paket sichen")} hotkey={false} />
        </div>
      </div>
      <div className="table-wrap bordered">
        <table className="t compact">
          <thead>
            <tr>
              <th>{t("Paket")}</th>
              <th>{t("Vun|Versioun")}</th>
              <th>{t("Op|Versioun")}</th>
            </tr>
          </thead>
          <tbody>
            {pg.slice.map((p) => (
              <tr key={p.pkg} className="hover">
                <td className="mono wrap-any">
                  {p.pkg}{" "}
                  {p.security && (
                    <span className="badge crit square" title={t("Sécherheets-Update")}>
                      {t("Sécherheet")}
                    </span>
                  )}
                </td>
                <td className="mono mute wrap-any">{p.from || "–"}</td>
                <td className="mono wrap-any">{p.to}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <Pager page={pg.page} pages={pg.pages} total={rows.length} onPage={pg.setPage} unit={t("Paketen")} />
      </div>
    </div>
  );
}
