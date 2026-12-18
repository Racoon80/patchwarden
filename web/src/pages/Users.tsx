import { useState } from "react";
import { useCreateUser, useDeleteUser, usePatchUser, useResetTotp, useUsers } from "../api/hooks";
import { errorText } from "../api/client";
import type { Role, User } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Badge, Button, CopyButton, Empty, ErrorBox, Field, Input, Loading, Select } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { useMeCtx } from "../lib/auth";
import { ROLE, ROLE_HINT } from "../lib/labels";
import { when } from "../lib/format";
import { t } from "../i18n";

const ROLES: Role[] = ["viewer", "approver", "admin"];
const roleOptions = () => ROLES.map((r) => ({ value: r, label: ROLE[r] }));

export function genPassword(len = 20): string {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.";
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (n) => abc[n % abc.length]).join("");
}

type Pending = { kind: "delete" | "disable" | "totp" | "password"; user: User } | null;

export default function UsersPage() {
  const me = useMeCtx();
  const q = useUsers();
  const patch = usePatchUser();
  const del = useDeleteUser();
  const reset = useResetTotp();
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const [newPw, setNewPw] = useState("");

  const done = (text: string) => ({
    onSuccess: () => toast.push(text),
    onError: (e: unknown) => toast.push(errorText(e), "bad"),
    onSettled: () => setPending(null),
  });

  const isMe = (u: User) => u.username === me.username;

  return (
    <div className="page">
      <PageHeader
        title={t("Benotzer")}
        sub={t("Lokal Benotzer an déi, déi iwwer Authentik komm sinn.")}
        actions={
          <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>
            {t("Benotzer derbäi")}
          </Button>
        }
      />
      <div className="role-legend">
        {ROLES.map((r) => (
          <div key={r}>
            <Badge tone={r === "admin" ? "night" : r === "approver" ? "info" : "outline"}>{ROLE[r]}</Badge>
            <span className="mute">{ROLE_HINT[r]}</span>
          </div>
        ))}
      </div>
      <div className="card table-card">
        {q.isPending ? (
          <div className="card-b">
            <Loading rows={6} />
          </div>
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : !q.data.length ? (
          <Empty icon="users" title={t("Nach keng Benotzer")} />
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr>
                  <th>{t("Benotzer")}</th>
                  <th>{t("Login")}</th>
                  <th style={{ width: 170 }}>{t("Roll")}</th>
                  <th className="hide-sm">{t("Leschte Login")}</th>
                  <th style={{ textAlign: "right" }}>{t("Aktiounen")}</th>
                </tr>
              </thead>
              <tbody>
                {q.data.map((u) => (
                  <tr key={u.id} className={u.disabled ? "hover dim" : "hover"}>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        <span className="avatar sm" aria-hidden>
                          {(u.display || u.username).slice(0, 2).toUpperCase()}
                        </span>
                        <div>
                          <div className="name">
                            {u.display || u.username} {isMe(u) && <span className="mute">{t("(du)")}</span>}
                          </div>
                          <div className="sub mono">{u.username}</div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <div className="row wrap" style={{ gap: 4 }}>
                        <Badge tone="outline">{u.auth === "oidc" ? "Authentik" : t("lokal")}</Badge>
                        {u.totp && (
                          <Badge tone="ok" icon="lock">
                            TOTP
                          </Badge>
                        )}
                        {u.disabled && <Badge tone="bad">{t("gespaart")}</Badge>}
                      </div>
                    </td>
                    <td>
                      <Select
                        label={t("Roll vum {user}", { user: u.username })}
                        value={u.role}
                        options={roleOptions()}
                        disabled={isMe(u)}
                        onChange={(role) => {
                          patch.mutate({ id: u.id, role }, done(t("{user} ass elo {role}.", { user: u.username, role: ROLE[role] })));
                        }}
                      />
                    </td>
                    <td className="hide-sm mute nowrap">{when(u.last_login)}</td>
                    <td>
                      <div className="row" style={{ gap: 4, justifyContent: "flex-end", flexWrap: "wrap" }}>
                        {u.auth === "local" && (
                          <Button size="sm" variant="ghost" onClick={() => setPending({ kind: "password", user: u })}>
                            {t("Passwuert")}
                          </Button>
                        )}
                        {u.auth === "local" && u.totp && (
                          <Button size="sm" variant="ghost" onClick={() => setPending({ kind: "totp", user: u })}>
                            {t("TOTP zrécksetzen")}
                          </Button>
                        )}
                        {!isMe(u) &&
                          (u.disabled ? (
                            <Button size="sm" variant="ghost" onClick={() => patch.mutate({ id: u.id, disabled: false }, done(t("{user} ass erëm fräi.", { user: u.username })))}>
                              {t("Fräiginn")}
                            </Button>
                          ) : (
                            <Button size="sm" variant="ghost" onClick={() => setPending({ kind: "disable", user: u })}>
                              {t("Spären")}
                            </Button>
                          ))}
                        {!isMe(u) && (
                          <Button size="sm" variant="danger-ghost" icon="trash" onClick={() => setPending({ kind: "delete", user: u })}>
                            {t("Läschen")}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AddUser open={adding} onClose={() => setAdding(false)} />

      <Confirm
        open={pending?.kind === "delete"}
        onClose={() => setPending(null)}
        title={t("{user} läschen?", { user: pending?.user.username ?? "" })}
        confirmLabel={t("Läschen")}
        danger
        busy={del.isPending}
        onConfirm={() => pending && del.mutate(pending.user.id, done(t("{user} ass geläscht.", { user: pending.user.username })))}
      >
        <p>{t("Dat geet net zréck. Am Audit bleift alles stoen.")}</p>
        {pending?.user.auth === "oidc" && <p className="mute">{t("Iwwer Authentik kann e sech nees aloggen, da gëtt en nei ugeluecht. Fir dat ze verhënneren: spären.")}</p>}
      </Confirm>
      <Confirm
        open={pending?.kind === "disable"}
        onClose={() => setPending(null)}
        title={t("{user} spären?", { user: pending?.user.username ?? "" })}
        confirmLabel={t("Spären")}
        danger
        busy={patch.isPending}
        onConfirm={() => pending && patch.mutate({ id: pending.user.id, disabled: true }, done(t("{user} ass gespaart.", { user: pending.user.username })))}
      >
        <p>{t("Kann sech net méi aloggen. Lafend Sessioune ginn ofgebrach.")}</p>
      </Confirm>
      <Confirm
        open={pending?.kind === "totp"}
        onClose={() => setPending(null)}
        title={t("TOTP vum {user} zrécksetzen?", { user: pending?.user.username ?? "" })}
        confirmLabel={t("Zrécksetzen")}
        busy={reset.isPending}
        onConfirm={() => pending && reset.mutate(pending.user.id, done(t("TOTP ass zréckgesat.")))}
      >
        <p>{t("Beim nächsten Aloggen brauch en nëmmen d'Passwuert a kann TOTP nei ariichten.")}</p>
      </Confirm>
      <Modal
        open={pending?.kind === "password"}
        onClose={() => {
          setPending(null);
          setNewPw("");
        }}
        title={t("Neit Passwuert fir {user}", { user: pending?.user.username ?? "" })}
        footer={
          <>
            <Button onClick={() => setPending(null)}>{t("Ofbriechen")}</Button>
            <Button
              variant="primary"
              busy={patch.isPending}
              disabled={newPw.length < 12}
              onClick={() =>
                pending &&
                patch.mutate(
                  { id: pending.user.id, password: newPw },
                  {
                    ...done(t("Passwuert gesat.")),
                    onSettled: () => {
                      setPending(null);
                      setNewPw("");
                    },
                  },
                )
              }
            >
              {t("Setzen")}
            </Button>
          </>
        }
      >
        <PasswordField value={newPw} onChange={setNewPw} id="pw-reset" />
      </Modal>
    </div>
  );
}

function PasswordField({ value, onChange, id }: { value: string; onChange: (v: string) => void; id: string }) {
  const [show, setShow] = useState(false);
  return (
    <Field label={t("Passwuert")} htmlFor={id} error={value && value.length < 12 ? t("Op d'mannst 12 Zeechen") : null} hint={t("Op d'mannst 12 Zeechen.")}>
      <div className="row">
        <Input id={id} className="mono grow" type={show ? "text" : "password"} autoComplete="new-password" value={value} onChange={(e) => onChange(e.target.value)} />
        <Button
          size="sm"
          icon="sparkle"
          onClick={() => {
            onChange(genPassword());
            setShow(true);
          }}
        >
          {t("Generéieren")}
        </Button>
        {show && value && <CopyButton text={value} />}
      </div>
    </Field>
  );
}

function AddUser({ open, onClose }: { open: boolean; onClose: () => void }) {
  const create = useCreateUser();
  const toast = useToast();
  const [username, setUsername] = useState("");
  const [display, setDisplay] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [password, setPassword] = useState("");
  const userErr = username && !/^[a-z0-9._-]{2,32}$/.test(username) ? t("2–32 Zeechen: kleng Buschtawen, Zuelen, . _ -") : null;
  const valid = !!username && !userErr && password.length >= 12;
  const close = () => {
    setUsername("");
    setDisplay("");
    setRole("viewer");
    setPassword("");
    onClose();
  };
  return (
    <Modal
      open={open}
      onClose={close}
      title={t("Neie lokale Benotzer")}
      footer={
        <>
          <Button onClick={close}>{t("Ofbriechen")}</Button>
          <Button
            variant="primary"
            icon="plus"
            busy={create.isPending}
            disabled={!valid}
            onClick={() =>
              create.mutate(
                { username, display: display.trim() || username, role, password },
                {
                  onSuccess: () => {
                    toast.push(t("{user} ass ugeluecht.", { user: username }));
                    close();
                  },
                  onError: (e) => toast.push(errorText(e), "bad"),
                },
              )
            }
          >
            {t("Uleeën")}
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label={t("Benotzernumm")} htmlFor="nu-user" error={userErr}>
          <Input id="nu-user" autoComplete="off" className="mono" value={username} invalid={!!userErr} onChange={(e) => setUsername(e.target.value.toLowerCase())} />
        </Field>
        <Field label={t("Numm")} htmlFor="nu-disp" hint={t("Wéi e gewise gëtt")}>
          <Input id="nu-disp" value={display} onChange={(e) => setDisplay(e.target.value)} />
        </Field>
      </div>
      <Field label={t("Roll")} htmlFor="nu-role" hint={ROLE_HINT[role]}>
        <Select label={t("Roll")} value={role} onChange={setRole} options={roleOptions()} />
      </Field>
      <PasswordField value={password} onChange={setPassword} id="nu-pass" />
    </Modal>
  );
}
