import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useNewApiToken, useSaveSettings, useSettings, useTestTarget } from "../api/hooks";
import { errorText } from "../api/client";
import type { Role, Settings, SettingsPatch, SshHost, SshOpts, TestTargetResult } from "../api/types";
import { HostKeyDialog, SshFields, SshTab, sshSummary } from "./SettingsSsh";
import { PageHeader } from "../components/Layout";
import { Alert, Badge, Button, CopyButton, ErrorBox, Field, IconButton, Input, Loading, Select, Switch, Tabs, TagInput } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { AgentsPanel } from "./SettingsAgents";
import { McpPanel } from "./SettingsMcp";
import { ROLE } from "../lib/labels";
import { t, tk } from "../i18n";

type TabKey = "schedule" | "run" | "report" | "targets" | "ssh" | "agents" | "api" | "oidc" | "web";
const TABS: { value: TabKey; label: string; sections: (keyof Settings)[] }[] = [
  { value: "schedule", label: tk("Zäitplang"), sections: ["schedule"] },
  { value: "run", label: tk("Nuecht-Laf"), sections: ["run"] },
  { value: "report", label: tk("Rapport"), sections: ["report"] },
  { value: "targets", label: tk("Ziler"), sections: ["targets"] },
  { value: "ssh", label: tk("SSH"), sections: [] },
  { value: "agents", label: tk("Agenten"), sections: [] },
  { value: "api", label: tk("Hermes-API"), sections: ["api"] },
  { value: "oidc", label: tk("Login / OIDC"), sections: ["oidc"] },
  { value: "web", label: tk("Web"), sections: ["web"] },
];

// ---------------------------------------------------------------- validation
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
const IP_OR_CIDR = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$|^[0-9a-f:]+(\/\d{1,3})?$/i;
const HOST = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i;
const timeErr = (v: string) => (HHMM.test(v) ? null : t("Zäit als HH:MM, z. B. 02:30"));
const intErr = (v: number, min: number, max: number) => (Number.isInteger(v) && v >= min && v <= max ? null : t("Ganz Zuel tëscht {min} an {max}", { min, max }));
const urlErr = (v: string, required = true) => {
  if (!v) return required ? t("Feelt") : null;
  try {
    const u = new URL(v);
    return u.protocol === "https:" || u.protocol === "http:" ? null : t("Muss mat https:// ufänken");
  } catch {
    return t("Keng gülteg URL");
  }
};
const addrErr = (v: string) => (!v.trim() ? t("Adress feelt") : HOST.test(v.trim()) || IP_OR_CIDR.test(v.trim()) ? null : t("IP oder Hostnumm"));
const minutes = (hm: string) => (HHMM.test(hm) ? Number(hm.slice(0, 2)) * 60 + Number(hm.slice(3)) : NaN);

function validate(s: Settings): Record<string, string> {
  const e: Record<string, string> = {};
  const put = (k: string, v: string | null) => {
    if (v) e[k] = v;
  };
  for (const k of ["scan_time", "night_time", "night_last_start", "night_pve_last_start", "night_unraid_last_start"] as const) put(`schedule.${k}`, timeErr(s.schedule[k]));
  if (!e["schedule.night_time"] && !e["schedule.night_last_start"]) {
    const a = minutes(s.schedule.night_time), b = minutes(s.schedule.night_last_start);
    const span = (b - a + 1440) % 1440;
    if (span === 0 || span > 6 * 60) put("schedule.night_last_start", t("Muss bannent 6 Stonne nom Start sinn"));
  }
  put("run.stable_seconds", intErr(s.run.stable_seconds, 10, 900));
  put("run.rollback_keep_days", intErr(s.run.rollback_keep_days, 1, 90));
  put("run.min_free_gb", intErr(s.run.min_free_gb, 1, 10000));
  put("run.max_image_gb", intErr(s.run.max_image_gb, 1, 200));
  put("report.time", timeErr(s.report.time));
  s.targets.pve_nodes.forEach((h, i) => {
    put(`targets.pve_nodes.${i}.name`, h.name.trim() ? null : t("Numm feelt"));
    put(`targets.pve_nodes.${i}.addr`, addrErr(h.addr));
  });
  s.targets.ssh_hosts.forEach((h, i) => {
    put(`targets.ssh_hosts.${i}.name`, h.name.trim() ? null : t("Numm feelt"));
    put(`targets.ssh_hosts.${i}.addr`, addrErr(h.addr));
  });
  s.targets.unraid.forEach((h, i) => {
    put(`targets.unraid.${i}.name`, h.name.trim() ? null : t("Numm feelt"));
    put(`targets.unraid.${i}.addr`, addrErr(h.addr));
  });
  if (s.targets.libvirt.addr) put("targets.libvirt.addr", addrErr(s.targets.libvirt.addr));
  if (s.oidc.enabled) {
    put("oidc.issuer", urlErr(s.oidc.issuer));
    put("oidc.client_id", s.oidc.client_id.trim() ? null : t("Client-ID feelt"));
    put("oidc.role_claim", s.oidc.role_claim.trim() ? null : t("Feelt"));
  }
  Object.keys(s.oidc.role_map).forEach((g, i) => put(`oidc.role_map.${i}`, g.trim() ? null : t("Grupp feelt")));
  put("web.public_url", urlErr(s.web.public_url, false));
  put("web.session_hours", intErr(s.web.session_hours, 1, 720));
  return e;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// ---------------------------------------------------------------- page
export default function SettingsPage() {
  const { tab: tabParam } = useParams();
  const nav = useNavigate();
  const tab = (TABS.find((tb) => tb.value === tabParam)?.value ?? "schedule") as TabKey;
  const q = useSettings();
  const save = useSaveSettings();
  const toast = useToast();
  const [draft, setDraft] = useState<Settings | null>(null);
  const [secret, setSecret] = useState("");

  useEffect(() => {
    if (q.data && !draft) setDraft(structuredClone(q.data));
  }, [q.data, draft]);

  const base = q.data;
  const dirtySections = useMemo(() => {
    if (!draft || !base) return [] as (keyof Settings)[];
    const out = (Object.keys(base) as (keyof Settings)[]).filter((k) => !same(base[k], draft[k]));
    if (secret && !out.includes("oidc")) out.push("oidc");
    return out;
  }, [draft, base, secret]);
  const dirty = dirtySections.length > 0;
  const errors = useMemo(() => (draft ? validate(draft) : {}), [draft]);
  const errCount = Object.keys(errors).length;

  useEffect(() => {
    if (!dirty) return;
    const h = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [dirty]);

  if (q.isPending || (!draft && !q.isError))
    return (
      <div className="page">
        <PageHeader title={t("Astellungen")} />
        <Loading rows={10} />
      </div>
    );
  if (q.isError || !draft || !base) return <ErrorBox error={q.error} retry={() => void q.refetch()} />;

  const upd = <K extends keyof Settings>(sec: K, patch: Partial<Settings[K]>) => setDraft((d) => (d ? { ...d, [sec]: { ...d[sec], ...patch } } : d));
  const err = (k: string) => errors[k] ?? null;

  const doSave = () => {
    if (errCount) {
      toast.push(t("{n} Feld(er) sinn net korrekt.", { n: errCount }), "bad");
      return;
    }
    const patch: SettingsPatch = {};
    for (const sec of dirtySections) {
      if (sec === "oidc") {
        const { secret_set: _s, ...rest } = draft.oidc;
        patch.oidc = { ...rest, ...(secret ? { client_secret: secret } : {}) };
      } else if (sec === "api") {
        patch.api = { clients: draft.api.clients };
      } else (patch as Record<string, unknown>)[sec] = draft[sec];
    }
    save.mutate(patch, {
      onSuccess: (s) => {
        setDraft(structuredClone(s));
        setSecret("");
        toast.push(t("Gespäichert."));
      },
      onError: (e) => toast.push(errorText(e), "bad"),
    });
  };
  const discard = () => {
    setDraft(structuredClone(base));
    setSecret("");
  };

  const tabHasErr = (tb: (typeof TABS)[number]) => Object.keys(errors).some((k) => tb.sections.some((s) => k.startsWith(s + ".")));
  const tabDirty = (tb: (typeof TABS)[number]) => tb.sections.some((s) => dirtySections.includes(s));

  return (
    <div className="page page-settings">
      <PageHeader title={t("Astellungen")} sub={t("Gëllen direkt nom Späicheren. Geheimnisser ginn ni erëm ugewisen.")} />
      <Tabs
        label={t("Astellungen")}
        value={tab}
        onChange={(v) => nav(`/settings/${v}`, { replace: true })}
        tabs={TABS.map((tb) => ({
          value: tb.value,
          label: (
            <>
              {t(tb.label)}
              {tabHasErr(tb) ? (
                <span className="tab-mark bad" aria-label={t("Feeler")}>
                  !
                </span>
              ) : tabDirty(tb) ? (
                <span className="tab-mark" aria-label={t("geännert")}>
                  •
                </span>
              ) : null}
            </>
          ),
        }))}
      />
      <div className="settings-body">
        {tab === "schedule" && (
          <Panel title={t("Zäitplang")} desc={t("Wéini gescannt gëtt a wéini den Nuetslaf leeft. Alles Lëtzebuerger Zäit.")}>
            <Switch
              checked={draft.schedule.night_run_enabled}
              onChange={(v) => upd("schedule", { night_run_enabled: v })}
              label={t("Nuetslaf un")}
              hint={t("Ausgeschalt: Updates ginn nëmme gemaach, wann een „Elo maachen“ dréckt.")}
            />
            <div className="form-grid">
              <TimeField id="t-scan" label={t("Scan all Dag")} value={draft.schedule.scan_time} onChange={(v) => upd("schedule", { scan_time: v })} error={err("schedule.scan_time")} hint={t("Inventar + Trivy")} />
              <TimeField id="t-night" label={t("Nuetslaf Start")} value={draft.schedule.night_time} onChange={(v) => upd("schedule", { night_time: v })} error={err("schedule.night_time")} />
              <TimeField
                id="t-last"
                label={t("Leschte Start")}
                value={draft.schedule.night_last_start}
                onChange={(v) => upd("schedule", { night_last_start: v })}
                error={err("schedule.night_last_start")}
                hint={t("Duerno fänkt keen neien Update méi un")}
              />
              <TimeField
                id="t-pve"
                label={t("Proxmox leschte Start")}
                value={draft.schedule.night_pve_last_start}
                onChange={(v) => upd("schedule", { night_pve_last_start: v })}
                error={err("schedule.night_pve_last_start")}
                hint={t("Server mat Neistart")}
              />
              <TimeField
                id="t-unraid"
                label={t("Unraid leschte Start")}
                value={draft.schedule.night_unraid_last_start}
                onChange={(v) => upd("schedule", { night_unraid_last_start: v })}
                error={err("schedule.night_unraid_last_start")}
              />
            </div>
          </Panel>
        )}

        {tab === "run" && (
          <Panel title={t("Nuecht-Laf")} desc={t("Wéi en Update gemaach a kontrolléiert gëtt.")}>
            <div className="form-grid">
              <NumField id="n-stable" label={t("Stabil-Zäit (Sekonnen)")} value={draft.run.stable_seconds} onChange={(v) => upd("run", { stable_seconds: v })} error={err("run.stable_seconds")} hint={t("Sou laang muss eng App nom Update gesond lafen")} />
              <NumField id="n-keep" label={t("Rollback halen (Deeg)")} value={draft.run.rollback_keep_days} onChange={(v) => upd("run", { rollback_keep_days: v })} error={err("run.rollback_keep_days")} hint={t("Al Imagen a Snapshots")} />
              <NumField id="n-free" label={t("Fräi Plaz op d'mannst (GB)")} value={draft.run.min_free_gb} onChange={(v) => upd("run", { min_free_gb: v })} error={err("run.min_free_gb")} hint={t("Bei manner fänkt keen Update un, an du kriss en Alarm. Méi wéi „Minimum free space“ am Unraid huelen.")} />
              <NumField id="n-maxgb" label={t("Max. Image-Gréisst (GB)")} value={draft.run.max_image_gb} onChange={(v) => upd("run", { max_image_gb: v })} error={err("run.max_image_gb")} hint={t("Méi grouss = net an der Nuecht")} />
            </div>
            <Field label={t("Ni an der Nuecht")} hint="">
              <TagInput label={t("Ausnamen")} value={draft.run.night_exclude} onChange={(v) => upd("run", { night_exclude: v })} placeholder={t("Container- oder Zil-Numm")} />
            </Field>
          </Panel>
        )}

        {tab === "report" && (
          <Panel title={t("Rapport")} desc={t("De Moiesrapport iwwer WhatsApp (via Hermes).")}>
            <Switch checked={draft.report.enabled} onChange={(v) => upd("report", { enabled: v })} label={t("Rapport schécken")} />
            <div className="form-grid">
              <TimeField id="t-report" label={t("Ëm")} value={draft.report.time} onChange={(v) => upd("report", { time: v })} error={err("report.time")} disabled={!draft.report.enabled} />
            </div>
            <Switch
              checked={draft.report.only_new}
              onChange={(v) => upd("report", { only_new: v })}
              label={t("Nëmmen dat Neit")}
              hint={t("Just Updates déi nach net am Rapport stoungen, an d'Resultater vun der Nuecht.")}
              disabled={!draft.report.enabled}
            />
          </Panel>
        )}

        {tab === "targets" && <TargetsTab draft={draft} upd={upd} err={err} />}
        {tab === "agents" && <AgentsPanel />}
        {tab === "ssh" && <SshTab />}

        {tab === "api" && <ApiTab draft={draft} upd={upd} />}
        {tab === "api" && <McpPanel />}

        {tab === "oidc" && <OidcTab draft={draft} upd={upd} err={err} secret={secret} setSecret={setSecret} />}

        {tab === "web" && (
          <Panel title={t("Web")} desc={t("Adress a Sessiounen.")}>
            <div className="form-grid wide">
              <Field label={t("Ëffentlech URL")} htmlFor="s-url" error={err("web.public_url")} hint={t("Fir OIDC-Redirect a Links am Rapport")}>
                <Input id="s-url" value={draft.web.public_url} invalid={!!err("web.public_url")} onChange={(e) => upd("web", { public_url: e.target.value.trim() })} placeholder="https://patchwarden.example.org" />
              </Field>
              <NumField id="n-session" label={t("Sessioun (Stonnen)")} value={draft.web.session_hours} onChange={(v) => upd("web", { session_hours: v })} error={err("web.session_hours")} hint={t("Duerno nei aloggen")} />
            </div>
          </Panel>
        )}
      </div>

      <div className={`savebar ${dirty ? "show" : ""}`} role="region" aria-label={t("Ännerungen")} aria-hidden={!dirty}>
        <span className="grow">
          {errCount ? (
            <span className="bad-t">
              <strong>{errCount}</strong> {t("Feld(er) mat Feeler")}
            </span>
          ) : (
            <>
              <strong>{t("Ongespäichert Ännerungen")}</strong>
              <span className="mute"> · {dirtySections.map((s) => t(TABS.find((tb) => tb.sections.includes(s))?.label ?? s)).join(", ")}</span>
            </>
          )}
        </span>
        <Button onClick={discard} disabled={!dirty || save.isPending} tabIndex={dirty ? 0 : -1}>
          {t("Verwerfen")}
        </Button>
        <Button variant="primary" icon="check" onClick={doSave} busy={save.isPending} disabled={!dirty || errCount > 0} tabIndex={dirty ? 0 : -1}>
          {t("Späicheren")}
        </Button>
      </div>
    </div>
  );
}

type Upd = <K extends keyof Settings>(sec: K, patch: Partial<Settings[K]>) => void;
type Err = (k: string) => string | null;

function Panel({ title, desc, children, actions }: { title: string; desc?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card settings-panel">
      <div className="card-h">
        <div className="grow">
          <h2>{title}</h2>
          {desc && <div className="sub">{desc}</div>}
        </div>
        {actions}
      </div>
      <div className="card-b stack" style={{ gap: 18 }}>
        {children}
      </div>
    </section>
  );
}

function TimeField({ id, label, value, onChange, error, hint, disabled }: { id: string; label: string; value: string; onChange: (v: string) => void; error: string | null; hint?: string; disabled?: boolean }) {
  return (
    <Field label={label} htmlFor={id} error={error} hint={hint}>
      <Input
        id={id}
        className="time mono"
        value={value}
        inputMode="numeric"
        placeholder="HH:MM"
        maxLength={5}
        invalid={!!error}
        disabled={disabled}
        onChange={(e) => {
          let v = e.target.value.replace(/[^\d:]/g, "");
          if (/^\d{3,4}$/.test(v)) v = v.padStart(4, "0").replace(/^(\d\d)(\d\d)$/, "$1:$2");
          onChange(v);
        }}
      />
    </Field>
  );
}

function NumField({ id, label, value, onChange, error, hint }: { id: string; label: string; value: number; onChange: (v: number) => void; error: string | null; hint?: string }) {
  return (
    <Field label={label} htmlFor={id} error={error} hint={hint}>
      <Input id={id} className="short" type="number" inputMode="numeric" value={Number.isNaN(value) ? "" : value} invalid={!!error} onChange={(e) => onChange(e.target.value === "" ? NaN : Number(e.target.value))} />
    </Field>
  );
}

// ---------------------------------------------------------------- targets tab
const sshOf = (h: SshOpts): SshOpts => ({ user: h.user, port: h.port, jump: h.jump, key: h.key });

function TestButton({ kind, addr, ssh = {} }: { kind: string; addr: string; ssh?: SshOpts }) {
  const tt = useTestTarget();
  const [res, setRes] = useState<TestTargetResult | null>(null);
  const [hk, setHk] = useState(false);
  useEffect(() => setRes(null), [addr]);
  const run = () =>
    tt.mutate(
      { kind, addr: addr.trim(), ...sshOf(ssh) },
      { onSuccess: setRes, onError: (e) => setRes({ ok: false, text: errorText(e) }) },
    );
  return (
    <div className="test-cell">
      <Button size="sm" icon="pulse" busy={tt.isPending} disabled={!addr.trim()} onClick={run}>
        {t("Test")}
      </Button>
      {res && (
        <Badge tone={res.ok ? "ok" : "bad"} icon={res.ok ? "check" : "alert"} title={res.text}>
          {res.ok ? t("ok") : t("Feeler")}
        </Badge>
      )}
      {res && <span className={`test-text ${res.ok ? "ok-t" : "bad-t"}`}>{res.text}</span>}
      {res?.hostkey_unknown && (
        <Button size="sm" icon="key" onClick={() => setHk(true)}>
          {t("Ophuelen")}
        </Button>
      )}
      <HostKeyDialog open={hk} onClose={() => setHk(false)} addr={res?.addr ?? addr.trim()} port={res?.port ?? ssh.port ?? 22} onTrusted={run} />
    </div>
  );
}

function TargetsTab({ draft, upd, err }: { draft: Settings; upd: Upd; err: Err }) {
  const tg = draft.targets;
  const set = (patch: Partial<Settings["targets"]>) => upd("targets", patch);
  const hostNames = [...tg.pve_nodes, ...tg.ssh_hosts, ...tg.unraid].map((h) => h.name).filter(Boolean);
  const clean = (v: SshOpts): SshOpts => ({ user: v.user || undefined, port: v.port || undefined, jump: v.jump || undefined, key: v.key || undefined });
  return (
    <div className="stack" style={{ gap: 16 }}>
      <Panel
        title={t("Proxmox-Noden")}
        desc={t("Ee Node pro Laf; d'VMs a Container réckelen virum Neistart op déi aner.")}
        actions={
          <Button size="sm" icon="plus" onClick={() => set({ pve_nodes: [...tg.pve_nodes, { name: "", addr: "" }] })}>
            {t("Derbäi")}
          </Button>
        }
      >
        <HostTable
          rows={tg.pve_nodes}
          hosts={hostNames}
          nameOf={(h) => h.name}
          onSsh={(i, v) => set({ pve_nodes: tg.pve_nodes.map((x, j) => (j === i ? { ...x, ...clean(v) } : x)) })}
          empty={t("Keng Proxmox-Noden.")}
          cols={[t("Numm"), t("Adress")]}
          render={(h, i) => (
            <>
              <td>
                <Input aria-label={t("Numm")} value={h.name} invalid={!!err(`targets.pve_nodes.${i}.name`)} onChange={(e) => set({ pve_nodes: tg.pve_nodes.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)) })} />
              </td>
              <td>
                <Input aria-label={t("Adress")} className="mono" value={h.addr} invalid={!!err(`targets.pve_nodes.${i}.addr`)} onChange={(e) => set({ pve_nodes: tg.pve_nodes.map((x, j) => (j === i ? { ...x, addr: e.target.value } : x)) })} />
                <RowErr e={err(`targets.pve_nodes.${i}.name`) ?? err(`targets.pve_nodes.${i}.addr`)} />
              </td>
              <td>
                <TestButton kind="pve-node" addr={h.addr} ssh={h} />
              </td>
              <td>
                <IconButton icon="trash" label={t("{x} ewechhuelen", { x: h.name || "Node" })} onClick={() => set({ pve_nodes: tg.pve_nodes.filter((_, j) => j !== i) })} />
              </td>
            </>
          )}
        />
      </Panel>

      <SshGroups draft={draft} upd={upd} err={err} hostNames={hostNames} clean={clean} />

      <Panel
        title="Unraid"
        desc={t("Unraid OS an d'Docker-Container dorop.")}
        actions={
          <Button size="sm" icon="plus" onClick={() => set({ unraid: [...tg.unraid, { name: "", addr: "", docker: "ssh" }] })}>
            {t("Derbäi")}
          </Button>
        }
      >
        <HostTable
          rows={tg.unraid}
          hosts={hostNames}
          nameOf={(h) => h.name}
          onSsh={(i, v) => set({ unraid: tg.unraid.map((x, j) => (j === i ? { ...x, ...clean(v) } : x)) })}
          empty={t("Keen Unraid.")}
          cols={[t("Numm"), t("Adress"), "Docker"]}
          render={(h, i) => (
            <>
              <td>
                <Input aria-label={t("Numm")} value={h.name} invalid={!!err(`targets.unraid.${i}.name`)} onChange={(e) => set({ unraid: tg.unraid.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)) })} />
              </td>
              <td>
                <Input aria-label={t("Adress")} className="mono" value={h.addr} invalid={!!err(`targets.unraid.${i}.addr`)} onChange={(e) => set({ unraid: tg.unraid.map((x, j) => (j === i ? { ...x, addr: e.target.value } : x)) })} />
                <RowErr e={err(`targets.unraid.${i}.name`) ?? err(`targets.unraid.${i}.addr`)} />
              </td>
              <td>
                <Select
                  label="Docker"
                  value={h.docker}
                  onChange={(v) => set({ unraid: tg.unraid.map((x, j) => (j === i ? { ...x, docker: v } : x)) })}
                  options={[
                    { value: "local", label: t("lokal (Socket)") },
                    { value: "ssh", label: t("iwwer SSH") },
                    { value: "agent", label: t("iwwer Agent") },
                  ]}
                />
              </td>
              <td>
                {h.docker !== "agent" && <TestButton kind="unraid" addr={h.addr} ssh={h} />}
              </td>
              <td>
                <IconButton icon="trash" label={t("{x} ewechhuelen", { x: h.name || "Unraid" })} onClick={() => set({ unraid: tg.unraid.filter((_, j) => j !== i) })} />
              </td>
            </>
          )}
        />
      </Panel>

      <Panel title={t("VMs (libvirt)")} desc={t("VMs um Unraid: wéi Patchwarden se erreecht, a firwat verschidder net gepréift ginn.")}>
        <div className="form-grid">
          <Field label={t("Host")} htmlFor="lv-host">
            <Input id="lv-host" value={tg.libvirt.host} onChange={(e) => set({ libvirt: { ...tg.libvirt, host: e.target.value } })} />
          </Field>
          <Field label={t("Adress")} htmlFor="lv-addr" error={err("targets.libvirt.addr")}>
            <Input id="lv-addr" className="mono" value={tg.libvirt.addr} invalid={!!err("targets.libvirt.addr")} onChange={(e) => set({ libvirt: { ...tg.libvirt, addr: e.target.value } })} />
          </Field>
        </div>
        {tg.libvirt.addr && (
          <details className="ssh-block">
            <summary>
              <span className="ssh-tag">SSH</span> <span className="mono faint">{sshSummary(tg.libvirt)}</span>
            </summary>
            <SshFields value={sshOf(tg.libvirt)} onChange={(v) => set({ libvirt: { ...tg.libvirt, ...clean(v) } })} hosts={hostNames} self={tg.libvirt.host} />
            <TestButton kind="libvirt" addr={tg.libvirt.addr} ssh={tg.libvirt} />
          </details>
        )}
        <KvEditor
          title={t("VM → SSH-Adress")}
          keyLabel={t("VM-Numm")}
          valLabel={t("Adress")}
          value={tg.libvirt.map}
          mono
          onChange={(map) => set({ libvirt: { ...tg.libvirt, map } })}
        />
        <KvEditor
          title={t("Notizen (firwat net gepréift)")}
          keyLabel={t("VM-Numm")}
          valLabel={t("Firwat")}
          value={tg.libvirt.note}
          onChange={(note) => set({ libvirt: { ...tg.libvirt, note } })}
        />
      </Panel>
    </div>
  );
}

/** SSH hosts under their own headings: the ones without a group first, then every group the admin made. */
function SshGroups({ draft, upd, err, hostNames, clean }: { draft: Settings; upd: Upd; err: Err; hostNames: string[]; clean: (v: SshOpts) => SshOpts }) {
  const hosts = draft.targets.ssh_hosts;
  const set = (next: SshHost[]) => upd("targets", { ssh_hosts: next });
  // a new group is empty: it lives here until its first host carries the name
  const [empty, setEmpty] = useState<string[]>([]);
  const [order, setOrder] = useState<string[]>([]);
  const used = hosts.map((h) => h.group).filter((g): g is string => !!g);
  const all = [...new Set([...order, ...used, ...empty])].filter((g) => used.includes(g) || empty.includes(g));
  const add = () => {
    let n = 1;
    while (all.includes(`${t("Grupp")} ${n}`)) n++;
    setEmpty([...empty, `${t("Grupp")} ${n}`]);
  };
  const rename = (from: string, to: string) => {
    if (!to || to === from) return;
    setOrder([...new Set(all.map((g) => (g === from ? to : g)))]);
    setEmpty([...new Set(empty.map((g) => (g === from ? to : g)))]);
    if (used.includes(from)) set(hosts.map((h) => (h.group === from ? { ...h, group: to } : h)));
  };
  const dissolve = (g: string) => {
    setEmpty(empty.filter((x) => x !== g));
    if (used.includes(g)) set(hosts.map((h) => (h.group === g ? { ...h, group: undefined } : h)));
  };
  return (
    <>
      {["", ...all].map((g, n) => (
        <Panel
          key={g || n}
          title={g || t("SSH-Hosten")}
          desc={g ? "" : t("VPS an aner Debian/Ubuntu-Maschinnen iwwer SSH.")}
          actions={
            <div className="row" style={{ gap: 6 }}>
              {g ? (
                <>
                  <GroupName value={g} onDone={(v) => rename(g, v)} />
                  <IconButton icon="trash" label={t("Grupp {x} opléisen, d'Hoste bleiwen", { x: g })} onClick={() => dissolve(g)} />
                </>
              ) : (
                <Button size="sm" icon="plus" onClick={add}>
                  {t("Grupp derbäi")}
                </Button>
              )}
              <Button size="sm" icon="plus" onClick={() => set([...hosts, { name: "", kind: "vps", addr: "", ...(g ? { group: g } : {}) }])}>
                {t("Derbäi")}
              </Button>
            </div>
          }
        >
          <HostTable
            rows={hosts.map((h, i) => ({ h, i, ...sshOf(h) })).filter((r) => (r.h.group ?? "") === g)}
            hosts={hostNames}
            nameOf={(r) => r.h.name}
            onSsh={(row, v) => {
              const i = hosts.map((h, k) => ({ h, k })).filter((r) => (r.h.group ?? "") === g)[row].k;
              set(hosts.map((x, j) => (j === i ? { ...x, ...clean(v) } : x)));
            }}
            empty={t("Keng SSH-Hosten.")}
            cols={[t("Numm"), t("Typ"), t("Adress"), ...(all.length > 0 ? [t("Grupp")] : [])]}
            render={({ h, i }) => (
              <>
                <td>
                  <Input aria-label={t("Numm")} value={h.name} invalid={!!err(`targets.ssh_hosts.${i}.name`)} onChange={(e) => set(hosts.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} />
                </td>
                <td>
                  <Select
                    label={t("Typ")}
                    value={h.kind}
                    onChange={(v) => set(hosts.map((x, j) => (j === i ? { ...x, kind: v } : x)))}
                    options={[
                      { value: "vps", label: "VPS" },
                                          { value: "vm", label: "VM" },
                      { value: "server", label: "Server" },
                    ]}
                  />
                </td>
                <td>
                  <Input aria-label={t("Adress")} className="mono" value={h.addr} invalid={!!err(`targets.ssh_hosts.${i}.addr`)} onChange={(e) => set(hosts.map((x, j) => (j === i ? { ...x, addr: e.target.value } : x)))} />
                  <RowErr e={err(`targets.ssh_hosts.${i}.name`) ?? err(`targets.ssh_hosts.${i}.addr`)} />
                </td>
                {all.length > 0 && (
                  <td>
                    <Select
                      label={t("Grupp")}
                      value={h.group ?? ""}
                      onChange={(v) => {
                        if (h.group && !empty.includes(h.group)) setEmpty([...empty, h.group]); // the group stays when its last host leaves
                        set(hosts.map((x, j) => (j === i ? { ...x, group: v || undefined } : x)));
                      }}
                      options={[{ value: "", label: "–" }, ...all.map((x) => ({ value: x, label: x }))]}
                    />
                  </td>
                )}
                <td>
                  <TestButton kind={h.kind} addr={h.addr} ssh={h} />
                </td>
                <td>
                  <IconButton icon="trash" label={t("{x} ewechhuelen", { x: h.name || "Host" })} onClick={() => set(hosts.filter((_, j) => j !== i))} />
                </td>
              </>
            )}
          />
        </Panel>
      ))}
    </>
  );
}

/** Takes the new name when the field is left, so a half-typed name never runs into another group. */
function GroupName({ value, onDone }: { value: string; onDone: (v: string) => void }) {
  const [v, setV] = useState(value);
  return (
    <Input
      aria-label={t("Numm vun der Grupp")}
      value={v}
      maxLength={40}
      onChange={(e) => setV(e.target.value)}
      onBlur={() => (v.trim() ? onDone(v.trim()) : setV(value))}
      onKeyDown={(e) => {
        if (e.key === "Enter") e.currentTarget.blur();
      }}
    />
  );
}

function RowErr({ e }: { e: string | null }) {
  return e ? <div className="err small-err">{e}</div> : null;
}

function HostTable<T extends SshOpts>({ rows, cols, render, empty, onSsh, hosts, nameOf }: { rows: T[]; cols: string[]; render: (r: T, i: number) => ReactNode; empty: string; onSsh?: (i: number, v: SshOpts) => void; hosts?: string[]; nameOf?: (r: T) => string }) {
  if (!rows.length) return <p className="mute">{empty}</p>;
  const span = cols.length + 2;
  return (
    <div className="table-wrap bordered">
      <table className="t compact edit-t">
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c}>{c}</th>
            ))}
            <th>{t("Verbindung")}</th>
            <th style={{ width: 44 }}>
              <span className="sr-only">{t("Ewechhuelen")}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <Fragment key={i}>
              <tr className={onSsh ? "has-ssh" : undefined}>{render(r, i)}</tr>
              {onSsh && (
                <tr className="ssh-row">
                  <td colSpan={span}>
                    <details>
                      <summary>
                        <span className="ssh-tag">SSH</span> <span className="mono faint">{sshSummary(r)}</span>
                      </summary>
                      <SshFields value={sshOf(r)} onChange={(v) => onSsh(i, v)} hosts={hosts ?? []} self={nameOf ? nameOf(r) : ""} />
                    </details>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Edits a Record<string,string> as rows; keeps row order while typing. */
function KvEditor({ title, keyLabel, valLabel, value, onChange, mono }: { title: string; keyLabel: string; valLabel: string; value: Record<string, string>; onChange: (v: Record<string, string>) => void; mono?: boolean }) {
  const rows = Object.entries(value);
  const write = (r: [string, string][]) => onChange(Object.fromEntries(r));
  return (
    <div className="field">
      <div className="row">
        <span className="field-label grow">{title}</span>
        <Button size="sm" icon="plus" onClick={() => write([...rows, [nextKey(value), ""]])}>
          {t("Derbäi")}
        </Button>
      </div>
      {rows.length ? (
        <div className="kv-edit">
          {rows.map(([k, v], i) => (
            <div key={i} className="kv-row">
              <Input aria-label={keyLabel} placeholder={keyLabel} value={k} onChange={(e) => write(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} />
              <Input aria-label={valLabel} placeholder={valLabel} className={mono ? "mono" : undefined} value={v} onChange={(e) => write(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))} />
              <IconButton icon="trash" label={t("{x} ewechhuelen", { x: k })} onClick={() => write(rows.filter((_, j) => j !== i))} />
            </div>
          ))}
        </div>
      ) : (
        <p className="mute">{t("Keng.")}</p>
      )}
    </div>
  );
}
function nextKey(obj: Record<string, unknown>): string {
  let i = 1;
  while (`neu-${i}` in obj) i++;
  return `neu-${i}`;
}

// ---------------------------------------------------------------- API tab
function ApiTab({ draft, upd }: { draft: Settings; upd: Upd }) {
  const tok = useNewApiToken();
  const toast = useToast();
  const [ask, setAsk] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  return (
    <Panel title={t("Hermes-API")} desc={t("Déi al API (Bearer-Token + IP-Lëscht) fir Hermes a WhatsApp.")}>
      <Field label={t("Erlaabt IP-Adressen")} hint="">
        <TagInput
          label={t("IP-Adress")}
          value={draft.api.clients}
          onChange={(v) => upd("api", { clients: v })}
          placeholder="192.0.2.10"
          validate={(s) => (IP_OR_CIDR.test(s) ? null : t("{x}: keng IP-Adress oder CIDR", { x: s }))}
        />
      </Field>
      <div className="token-box">
        <div className="grow">
          <div className="field-label">{t("Token")}</div>
          <div className="mute">
            {draft.api.token_set ? (
              <>
                <Badge tone="ok" icon="check">
                  {t("gesat")}
                </Badge>{" "}
                {t("De Token gëtt net méi ugewisen.")}
              </>
            ) : (
              <Badge tone="warn">{t("kee Token")}</Badge>
            )}
          </div>
        </div>
        <Button icon="key" onClick={() => setAsk(true)} busy={tok.isPending}>
          {t("Neien Token")}
        </Button>
      </div>
      <Confirm
        open={ask}
        onClose={() => setAsk(false)}
        title={t("Neien Hermes-Token maachen?")}
        confirmLabel={t("Neien Token")}
        danger={draft.api.token_set}
        busy={tok.isPending}
        onConfirm={() => {
          setAsk(false);
          tok.mutate(undefined, {
            onSuccess: (r) => setToken(r.token),
            onError: (e) => toast.push(errorText(e), "bad"),
          });
        }}
      >
        {draft.api.token_set ? <p>{t("Den ale Token geet direkt net méi. Hermes brauch duerno den neien.")}</p> : <p>{t("Den Token gëtt just eng Kéier gewisen.")}</p>}
      </Confirm>
      <Modal
        open={!!token}
        onClose={() => setToken(null)}
        title={t("Neien Hermes-Token")}
        footer={
          <Button variant="primary" onClick={() => setToken(null)}>
            {t("Ech hunn en")}
          </Button>
        }
      >
        <Alert tone="warn">{t("Dësen Token gëtt just elo gewisen. Kopéier en an d'Hermes-Konfiguratioun.")}</Alert>
        <div className="secret-box">
          <code>{token}</code>
          {token && <CopyButton text={token} />}
        </div>
      </Modal>
    </Panel>
  );
}

// ---------------------------------------------------------------- OIDC tab
function OidcTab({ draft, upd, err, secret, setSecret }: { draft: Settings; upd: Upd; err: Err; secret: string; setSecret: (s: string) => void }) {
  const o = draft.oidc;
  const rows = Object.entries(o.role_map);
  const writeMap = (r: [string, Role][]) => upd("oidc", { role_map: Object.fromEntries(r) });
  const roles: { value: Role; label: string }[] = (["viewer", "approver", "admin"] as Role[]).map((r) => ({ value: r, label: ROLE[r] }));
  return (
    <Panel title={t("Login / OIDC")} desc={t("Aloggen iwwer Authentik (OpenID Connect). Lokal Benotzer ginn ëmmer.")}>
      <Switch checked={o.enabled} onChange={(v) => upd("oidc", { enabled: v })} label={t("OIDC-Login un")} />
      <div className="form-grid wide">
        <Field label={t("Issuer")} htmlFor="o-iss" error={err("oidc.issuer")}>
          <Input id="o-iss" className="mono" value={o.issuer} invalid={!!err("oidc.issuer")} disabled={!o.enabled} onChange={(e) => upd("oidc", { issuer: e.target.value.trim() })} placeholder="https://auth.example.lu/application/o/patchwarden/" />
        </Field>
        <Field label={t("Client-ID")} htmlFor="o-cid" error={err("oidc.client_id")}>
          <Input id="o-cid" className="mono" value={o.client_id} invalid={!!err("oidc.client_id")} disabled={!o.enabled} onChange={(e) => upd("oidc", { client_id: e.target.value.trim() })} />
        </Field>
        <Field label={t("Client-Secret")} htmlFor="o-sec" hint={o.secret_set ? t("Gesat. Eidel loossen fir et ze halen.") : t("Nach net gesat.")}>
          <Input id="o-sec" type="password" autoComplete="new-password" className="mono" value={secret} disabled={!o.enabled} placeholder={o.secret_set ? "••••••••" : ""} onChange={(e) => setSecret(e.target.value)} />
        </Field>
        <Field label={t("Knäppchen-Text")} htmlFor="o-lbl">
          <Input id="o-lbl" value={o.label} disabled={!o.enabled} onChange={(e) => upd("oidc", { label: e.target.value })} />
        </Field>
        <Field label={t("Rollen-Claim")} htmlFor="o-claim" error={err("oidc.role_claim")} hint={t("Meeschtens „groups“")}>
          <Input id="o-claim" className="mono" value={o.role_claim} invalid={!!err("oidc.role_claim")} disabled={!o.enabled} onChange={(e) => upd("oidc", { role_claim: e.target.value.trim() })} />
        </Field>
        <Field label={t("Standard-Roll")} htmlFor="o-def" hint={t("Wann keng Grupp passt")}>
          <Select label={t("Standard-Roll")} value={o.default_role} onChange={(v) => upd("oidc", { default_role: v })} options={roles} />
        </Field>
      </div>
      <div className="field">
        <div className="row">
          <span className="field-label grow">{t("Gruppen → Roll")}</span>
          <Button size="sm" icon="plus" onClick={() => writeMap([...rows, [nextKey(o.role_map), "viewer"]])}>
            {t("Derbäi")}
          </Button>
        </div>
        {rows.length ? (
          <div className="table-wrap bordered">
            <table className="t compact edit-t">
              <thead>
                <tr>
                  <th>{t("Grupp am Authentik")}</th>
                  <th style={{ width: 200 }}>{t("Roll")}</th>
                  <th style={{ width: 44 }}>
                    <span className="sr-only">{t("Ewechhuelen")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map(([g, r], i) => (
                  <tr key={i}>
                    <td>
                      <Input aria-label={t("Grupp")} className="mono" value={g} invalid={!!err(`oidc.role_map.${i}`)} onChange={(e) => writeMap(rows.map((x, j) => (j === i ? [e.target.value, x[1]] : x)))} />
                    </td>
                    <td>
                      <Select label={t("Roll")} value={r} onChange={(v) => writeMap(rows.map((x, j) => (j === i ? [x[0], v] : x)))} options={roles} />
                    </td>
                    <td>
                      <IconButton icon="trash" label={t("{x} ewechhuelen", { x: g })} onClick={() => writeMap(rows.filter((_, j) => j !== i))} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="mute">{t("Keng Gruppen: jidderee kritt d'Standard-Roll.")}</p>
        )}
      </div>
    </Panel>
  );
}
