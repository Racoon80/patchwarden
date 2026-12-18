// Settings -> SSH: SSH keys (make, upload, delete) and trusted host keys (fetch, trust, delete),
// plus the per-host SSH fields and the host key dialog used on the "Ziler" tab.
import { useEffect, useState } from "react";
import { useAddSshKey, useDeleteHostKey, useDeleteSshKey, useHostKeys, useScanHostKey, useSshKeys, useTrustHostKey } from "../api/hooks";
import { errorText } from "../api/client";
import type { HostKeyScan, SshKey, SshKeyCreated, SshOpts } from "../api/types";
import { Alert, Badge, Button, Checkbox, CopyButton, ErrorBox, Field, IconButton, Input, Loading, Select } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { dateTime } from "../lib/format";
import { t } from "../i18n";

const KEY_NAME = /^[a-z0-9_-]{1,40}$/;

function Section({ title, desc, actions, children }: { title: string; desc?: string; actions?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="card settings-panel">
      <div className="card-h">
        <div className="grow">
          <h2>{title}</h2>
          {desc && <div className="sub">{desc}</div>}
        </div>
        {actions}
      </div>
      <div className="card-b stack" style={{ gap: 14 }}>
        {children}
      </div>
    </section>
  );
}

/** "[addr]:port" or "addr" (known_hosts host field) -> addr + port */
export function splitHost(h: string): { addr: string; port: number } {
  const m = /^\[(.+)\]:(\d+)$/.exec(h);
  return m ? { addr: m[1], port: Number(m[2]) } : { addr: h, port: 22 };
}

// ---------------------------------------------------------------- host key dialog
export function HostKeyDialog({ open, onClose, addr: addr0 = "", port: port0 = 22, onTrusted }: { open: boolean; onClose: () => void; addr?: string; port?: number; onTrusted?: () => void }) {
  const scan = useScanHostKey();
  const trust = useTrustHostKey();
  const toast = useToast();
  const [addr, setAddr] = useState(addr0);
  const [port, setPort] = useState(String(port0));
  const [res, setRes] = useState<HostKeyScan | null>(null);
  const [pick, setPick] = useState<Record<string, boolean>>({});
  const [err, setErr] = useState<string | null>(null);

  const run = (a: string, p: string) => {
    setRes(null);
    setErr(null);
    scan.mutate(
      { addr: a.trim(), port: Number(p) || 22 },
      {
        onSuccess: (r) => {
          setRes(r);
          setPick(Object.fromEntries(r.keys.map((k) => [k.key, true])));
        },
        onError: (e) => setErr(errorText(e)),
      },
    );
  };
  useEffect(() => {
    if (!open) return;
    setAddr(addr0);
    setPort(String(port0));
    setRes(null);
    setErr(null);
    if (addr0) run(addr0, String(port0));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, addr0, port0]);

  const chosen = res ? res.keys.filter((k) => pick[k.key]).map((k) => k.key) : [];
  const doTrust = () =>
    res &&
    trust.mutate(
      { addr: res.addr, port: res.port, keys: chosen },
      {
        onSuccess: () => {
          toast.push(t("Host-Schlëssel fir {host} gespäichert.", { host: res.host }), "ok");
          onTrusted?.();
          onClose();
        },
        onError: (e) => setErr(errorText(e)),
      },
    );

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t("Host-Schlëssel ophuelen")}
      icon="key"
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("Ofbriechen")}
          </Button>
          <Button variant="primary" icon="check" busy={trust.isPending} disabled={!chosen.length} onClick={doTrust}>
            {t("Vertrauen")}
          </Button>
        </>
      }
    >
      <div className="stack" style={{ gap: 14 }}>
        <div className="row" style={{ gap: 8, alignItems: "flex-end" }}>
          <Field label={t("Adress")} htmlFor="hk-addr">
            <Input id="hk-addr" className="mono" value={addr} onChange={(e) => setAddr(e.target.value)} />
          </Field>
          <Field label={t("Port")} htmlFor="hk-port">
            <Input id="hk-port" className="short" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
          </Field>
          <Button icon="refresh" busy={scan.isPending} disabled={!addr.trim()} onClick={() => run(addr, port)}>
            {t("Ophuelen")}
          </Button>
        </div>
        {err && <Alert tone="bad">{err}</Alert>}
        {res && (
          <>
            <Alert tone="warn" title={t("Fangerofdrock vergläichen")}>
              {t("Vergläich de Fangerofdrock mat deem um Server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), ier s de vertraus.")}
            </Alert>
            <div className="table-wrap bordered">
              <table className="t compact">
                <thead>
                  <tr>
                    <th style={{ width: 40 }}>
                      <span className="sr-only">{t("Auswielen")}</span>
                    </th>
                    <th>{t("Typ")}</th>
                    <th>{t("Fangerofdrock")}</th>
                    <th>{t("Status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {res.keys.map((k) => (
                    <tr key={k.key}>
                      <td>
                        <Checkbox checked={!!pick[k.key]} label={k.type} onChange={(v) => setPick((p) => ({ ...p, [k.key]: v }))} />
                      </td>
                      <td className="mono">{k.type}</td>
                      <td className="mono wrap-any">{k.fingerprint}</td>
                      <td>{k.known ? <Badge tone="ok">{t("schonn bekannt")}</Badge> : <Badge tone="outline">{t("nei")}</Badge>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- per-host SSH fields (Ziler tab)
export function SshFields({ value, onChange, hosts, self }: { value: SshOpts; onChange: (v: SshOpts) => void; hosts: string[]; self: string }) {
  const keysQ = useSshKeys();
  const keyOpts = [{ value: "default", label: t("Standard (default)") }, ...(keysQ.data ?? []).filter((k) => k.name !== "default").map((k) => ({ value: k.name, label: k.name }))];
  if (value.key && !keyOpts.some((o) => o.value === value.key)) keyOpts.push({ value: value.key, label: value.key });
  const listId = `jump-hosts-${self.replace(/[^a-z0-9]/gi, "_")}`;
  const set = (p: SshOpts) => onChange({ ...value, ...p });
  return (
    <div className="ssh-fields">
      <Field label={t("Benotzer")}>
        <Input className="mono" placeholder="root" value={value.user ?? ""} onChange={(e) => set({ user: e.target.value || undefined })} />
      </Field>
      <Field label={t("Port")}>
        <Input className="mono short" inputMode="numeric" placeholder="22" value={value.port ?? ""} onChange={(e) => set({ port: e.target.value ? Number(e.target.value) : undefined })} />
      </Field>
      <Field label={t("Sprong-Host")} hint={t("Numm vun engem Host hei oder user@adress:port")}>
        <Input className="mono" list={listId} placeholder={t("keen")} value={value.jump ?? ""} onChange={(e) => set({ jump: e.target.value || undefined })} />
        <datalist id={listId}>
          {hosts
            .filter((h) => h && h !== self)
            .map((h) => (
              <option key={h} value={h} />
            ))}
        </datalist>
      </Field>
      <Field label={t("Schlëssel")}>
        <Select label={t("Schlëssel")} value={value.key || "default"} onChange={(v) => set({ key: v === "default" ? undefined : v })} options={keyOpts} />
      </Field>
    </div>
  );
}

export function sshSummary(o: SshOpts): string {
  const parts = [`${o.user || "root"}${o.port && o.port !== 22 ? ` :${o.port}` : ""}`];
  if (o.jump) parts.push(t("iwwer {jump}", { jump: o.jump }));
  parts.push(o.key && o.key !== "default" ? t("Schlëssel {key}", { key: o.key }) : t("Standard-Schlëssel"));
  return parts.join(" · ");
}

// ---------------------------------------------------------------- SSH tab
export function SshTab() {
  const keysQ = useSshKeys();
  const hkQ = useHostKeys();
  const del = useDeleteSshKey();
  const delHk = useDeleteHostKey();
  const toast = useToast();
  const [mode, setMode] = useState<"generate" | "upload" | null>(null);
  const [created, setCreated] = useState<SshKeyCreated | null>(null);
  const [toDelete, setToDelete] = useState<SshKey | null>(null);
  const [hkOpen, setHkOpen] = useState(false);
  const [hkDelete, setHkDelete] = useState<string | null>(null);

  return (
    <div className="stack" style={{ gap: 16 }}>
      <Section
        title={t("SSH-Schlësselen")}
        desc={t("Mat dëse Schlësselen mellt Patchwarden sech op den Hosten un. De private Schlëssel gëtt ni ugewisen.")}
        actions={
          <div className="row" style={{ gap: 8 }}>
            <Button size="sm" icon="plus" onClick={() => setMode("generate")}>
              {t("Schlëssel maachen")}
            </Button>
            <Button size="sm" icon="download" onClick={() => setMode("upload")}>
              {t("Schlëssel eroplueden")}
            </Button>
          </div>
        }
      >
        {keysQ.isPending ? (
          <Loading rows={3} />
        ) : keysQ.isError ? (
          <ErrorBox error={keysQ.error} retry={() => void keysQ.refetch()} />
        ) : !keysQ.data.length ? (
          <p className="mute">{t("Nach keng Schlësselen.")}</p>
        ) : (
          <div className="table-wrap bordered">
            <table className="t compact">
              <thead>
                <tr>
                  <th>{t("Numm")}</th>
                  <th>{t("Typ")}</th>
                  <th>{t("Fangerofdrock")}</th>
                  <th>{t("Gebraucht vun")}</th>
                  <th style={{ width: 150 }}>
                    <span className="sr-only">{t("Aktiounen")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {keysQ.data.map((k) => (
                  <tr key={k.name}>
                    <td className="name">
                      {k.name} {k.readonly && <Badge tone="outline">/secrets</Badge>}
                      {k.created && <div className="faint small">{dateTime(k.created)}</div>}
                    </td>
                    <td className="mono">{k.type}</td>
                    <td className="mono wrap-any">{k.fingerprint}</td>
                    <td>{k.used_by.length ? k.used_by.join(", ") : <span className="faint">–</span>}</td>
                    <td>
                      <div className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
                        {k.public_key && <CopyButton text={k.public_key} label={t("Ëffentleche Schlëssel")} />}
                        {!k.readonly && (
                          <IconButton icon="trash" label={t("{x} ewechhuelen", { x: k.name })} disabled={k.used_by.length > 0} title={k.used_by.length ? t("Nach am Gebrauch") : undefined} onClick={() => setToDelete(k)} />
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section
        title={t("Host-Schlësselen")}
        desc={t("Patchwarden verbënnt sech nëmme mat Hosten, deenen hire Schlëssel hei bestätegt ass (kee blannt Vertrauen).")}
        actions={
          <Button size="sm" icon="key" onClick={() => setHkOpen(true)}>
            {t("Host-Schlëssel ophuelen")}
          </Button>
        }
      >
        {hkQ.isPending ? (
          <Loading rows={3} />
        ) : hkQ.isError ? (
          <ErrorBox error={hkQ.error} retry={() => void hkQ.refetch()} />
        ) : !hkQ.data.length ? (
          <p className="mute">{t("Nach keng Host-Schlësselen.")}</p>
        ) : (
          <div className="table-wrap bordered">
            <table className="t compact">
              <thead>
                <tr>
                  <th>{t("Host")}</th>
                  <th>{t("Typ")}</th>
                  <th>{t("Fangerofdrock")}</th>
                  <th>{t("Quell")}</th>
                  <th style={{ width: 44 }}>
                    <span className="sr-only">{t("Ewechhuelen")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {hkQ.data.map((h, i) => (
                  <tr key={h.host + h.key + i}>
                    <td className="mono">{h.host}</td>
                    <td className="mono">{h.type}</td>
                    <td className="mono wrap-any">{h.fingerprint}</td>
                    <td>{h.managed ? <Badge tone="info">{t("verwalt")}</Badge> : <Badge tone="outline">/secrets</Badge>}</td>
                    <td>{h.managed && <IconButton icon="trash" label={t("{x} ewechhuelen", { x: h.host })} onClick={() => setHkDelete(h.host)} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <NewKeyDialog
        mode={mode}
        onClose={() => setMode(null)}
        onCreated={(k) => {
          setMode(null);
          setCreated(k);
        }}
      />
      <Modal
        open={!!created}
        onClose={() => setCreated(null)}
        title={t("Schlëssel „{name}“ ass prett", { name: created?.name ?? "" })}
        icon="key"
        wide
        footer={
          <Button variant="primary" onClick={() => setCreated(null)}>
            {t("Fäerdeg")}
          </Button>
        }
      >
        {created && (
          <div className="stack" style={{ gap: 12 }}>
            <p>{t("Setz dësen ëffentleche Schlëssel op all Host, deen en benotze soll, an ~/.ssh/authorized_keys:")}</p>
            <pre className="mono wrap-any code-box">{created.public_key}</pre>
            <div className="row" style={{ gap: 8 }}>
              <CopyButton text={created.public_key} label={t("Kopéieren")} />
              <span className="faint mono small">{created.fingerprint}</span>
            </div>
          </div>
        )}
      </Modal>
      <Confirm
        open={!!toDelete}
        onClose={() => setToDelete(null)}
        danger
        busy={del.isPending}
        title={t("Schlëssel läschen?")}
        confirmLabel={t("Läschen")}
        onConfirm={() =>
          toDelete &&
          del.mutate(toDelete.name, {
            onSuccess: () => {
              toast.push(t("Schlëssel „{name}“ geläscht.", { name: toDelete.name }), "ok");
              setToDelete(null);
            },
            onError: (e) => toast.push(errorText(e), "bad"),
          })
        }
      >
        {t("De Schlëssel „{name}“ gëtt definitiv geläscht. Dat kann een net réckgängeg maachen.", { name: toDelete?.name ?? "" })}
      </Confirm>
      <Confirm
        open={!!hkDelete}
        onClose={() => setHkDelete(null)}
        danger
        busy={delHk.isPending}
        title={t("Host-Schlëssel ewechhuelen?")}
        confirmLabel={t("Ewechhuelen")}
        onConfirm={() =>
          hkDelete &&
          delHk.mutate(splitHost(hkDelete), {
            onSuccess: () => setHkDelete(null),
            onError: (e) => toast.push(errorText(e), "bad"),
          })
        }
      >
        {t("Patchwarden verbënnt sech duerno net méi mat {host}, bis de Schlëssel nei bestätegt ass.", { host: hkDelete ?? "" })}
      </Confirm>
      <HostKeyDialog open={hkOpen} onClose={() => setHkOpen(false)} />
    </div>
  );
}

function NewKeyDialog({ mode, onClose, onCreated }: { mode: "generate" | "upload" | null; onClose: () => void; onCreated: (k: SshKeyCreated) => void }) {
  const add = useAddSshKey();
  const [name, setName] = useState("");
  const [comment, setComment] = useState("");
  const [priv, setPriv] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (mode) {
      setName("");
      setComment("");
      setPriv("");
      setErr(null);
    }
  }, [mode]);
  const nameErr = name && !KEY_NAME.test(name) ? t("Kleng Buschtawen, Zuelen, - an _ (max. 40)") : null;
  const ok = !!name && !nameErr && (mode === "generate" || priv.trim().length > 0);
  const submit = () =>
    add.mutate(mode === "generate" ? { name, generate: true, comment: comment || undefined } : { name, private_key: priv }, {
      onSuccess: (k) => {
        setPriv("");
        onCreated(k);
      },
      onError: (e) => setErr(errorText(e)),
    });
  return (
    <Modal
      open={!!mode}
      onClose={onClose}
      title={mode === "upload" ? t("Schlëssel eroplueden") : t("Schlëssel maachen")}
      icon="key"
      wide={mode === "upload"}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("Ofbriechen")}
          </Button>
          <Button variant="primary" busy={add.isPending} disabled={!ok} onClick={submit}>
            {mode === "upload" ? t("Eroplueden") : t("Maachen")}
          </Button>
        </>
      }
    >
      <div className="stack" style={{ gap: 14 }}>
        <Field label={t("Numm")} htmlFor="key-name" error={nameErr} hint={t("z. B. proxmox oder vps")}>
          <Input id="key-name" className="mono" value={name} invalid={!!nameErr} onChange={(e) => setName(e.target.value.trim())} />
        </Field>
        {mode === "generate" ? (
          <>
            <Field label={t("Kommentar")} htmlFor="key-comment" hint={t("Steet um Enn vum ëffentleche Schlëssel")}>
              <Input id="key-comment" value={comment} onChange={(e) => setComment(e.target.value)} />
            </Field>
            <p className="mute">{t("Et gëtt en ed25519-Schlëssel ouni Passwuert gemaach.")}</p>
          </>
        ) : (
          <>
            <Field label={t("Private Schlëssel")} htmlFor="key-priv" hint={t("OpenSSH-Format, ouni Passwuert. Gëtt no dem Späicheren ni méi ugewisen.")}>
              <textarea id="key-priv" className="input mono" rows={8} spellCheck={false} autoComplete="off" value={priv} onChange={(e) => setPriv(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
            </Field>
            <input
              type="file"
              aria-label={t("Datei wielen")}
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (f && f.size <= 16384) setPriv(await f.text());
                else if (f) setErr(t("D'Datei ass ze grouss (max. 16 KB)."));
                e.target.value = "";
              }}
            />
          </>
        )}
        {err && <Alert tone="bad">{err}</Alert>}
      </div>
    </Modal>
  );
}
