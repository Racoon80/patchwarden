import { useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { keys, useChangePassword, useTotpConfirm, useTotpDisable, useTotpStart } from "../api/hooks";
import { errorText } from "../api/client";
import type { TotpStart } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Alert, Badge, Button, CopyButton, Field, Input, Select } from "../components/ui";
import { QrCode } from "../components/QrCode";
import { useToast } from "../components/Toasts";
import { useMeCtx } from "../lib/auth";
import { ROLE, ROLE_HINT } from "../lib/labels";
import { LANGS, t, useLang, type Lang } from "../i18n";

export default function AccountPage() {
  const me = useMeCtx();
  return (
    <div className="page page-narrow">
      <PageHeader title={t("Mäi Kont")} />
      <section className="card">
        <div className="card-b account-head">
          <span className="avatar lg" aria-hidden>
            {(me.display || me.username).slice(0, 2).toUpperCase()}
          </span>
          <div className="grow">
            <div className="account-name">{me.display || me.username}</div>
            <div className="mute">
              <span className="mono">{me.username}</span> · {me.auth === "oidc" ? "Authentik" : t("lokale Benotzer")}
            </div>
          </div>
          <div style={{ textAlign: "right" }}>
            <Badge tone={me.role === "admin" ? "night" : me.role === "approver" ? "info" : "outline"}>{ROLE[me.role]}</Badge>
            <div className="mute" style={{ fontSize: 12.5, marginTop: 4 }}>
              {ROLE_HINT[me.role]}
            </div>
          </div>
        </div>
      </section>
      <LanguageCard />
      {me.auth === "oidc" ? (
        <Alert tone="info" title={t("Login iwwer Authentik")}>
          {t("Passwuert an zweete Facteur gi beim Authentik geréiert, net hei.")}
        </Alert>
      ) : (
        <>
          <PasswordCard />
          <TotpCard enabled={me.totp} />
        </>
      )}
    </div>
  );
}

function LanguageCard() {
  const { lang, setLang } = useLang();
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Sprooch")}</h2>
      </div>
      <div className="card-b">
        <Field label={t("Sprooch vun der Säit")} htmlFor="acc-lang" hint={t("Gëllt an dësem Browser.")}>
          <Select<Lang> className="acc-lang" label={t("Sprooch")} value={lang} onChange={setLang} options={LANGS} />
        </Field>
      </div>
    </section>
  );
}

function PasswordCard() {
  const m = useChangePassword();
  const toast = useToast();
  const [old, setOld] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const short = pw.length > 0 && pw.length < 12;
  const mismatch = pw2.length > 0 && pw !== pw2;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    m.mutate(
      { old, new: pw },
      {
        onSuccess: () => {
          toast.push(t("Passwuert geännert."));
          setOld("");
          setPw("");
          setPw2("");
        },
        onError: (x) => toast.push(errorText(x), "bad"),
      },
    );
  };
  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Passwuert änneren")}</h2>
      </div>
      <form className="card-b stack" onSubmit={submit}>
        <input type="text" autoComplete="username" hidden readOnly />
        <Field label={t("Aalt Passwuert")} htmlFor="pw-old">
          <Input id="pw-old" type="password" autoComplete="current-password" value={old} onChange={(e) => setOld(e.target.value)} />
        </Field>
        <div className="form-grid">
          <Field label={t("Neit Passwuert")} htmlFor="pw-new" error={short ? t("Op d'mannst 12 Zeechen") : null} hint={t("Op d'mannst 12 Zeechen")}>
            <Input id="pw-new" type="password" autoComplete="new-password" value={pw} invalid={short} onChange={(e) => setPw(e.target.value)} />
          </Field>
          <Field label={t("Nach eng Kéier")} htmlFor="pw-new2" error={mismatch ? t("Stëmmt net iwwereneen") : null}>
            <Input id="pw-new2" type="password" autoComplete="new-password" value={pw2} invalid={mismatch} onChange={(e) => setPw2(e.target.value)} />
          </Field>
        </div>
        <div>
          <Button type="submit" variant="primary" busy={m.isPending} disabled={!old || pw.length < 12 || pw !== pw2}>
            {t("Passwuert änneren")}
          </Button>
        </div>
      </form>
    </section>
  );
}

function TotpCard({ enabled }: { enabled: boolean }) {
  const start = useTotpStart();
  const confirm = useTotpConfirm();
  const disable = useTotpDisable();
  const toast = useToast();
  const qc = useQueryClient();
  const [enrol, setEnrol] = useState<TotpStart | null>(null);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  const [off, setOff] = useState(false);

  return (
    <section className="card">
      <div className="card-h">
        <h2>{t("Zweete Facteur (TOTP)")}</h2>
        {enabled ? (
          <Badge tone="ok" icon="lock">
            {t("un")}
          </Badge>
        ) : (
          <Badge tone="outline">{t("aus")}</Badge>
        )}
      </div>
      <div className="card-b stack">
        {enabled && !off && (
          <>
            <p>{t("Beim Aloggen frot Patchwarden no engem Code aus denger Authenticator-App.")}</p>
            <div>
              <Button variant="danger-ghost" onClick={() => setOff(true)}>
                {t("TOTP ausschalten")}
              </Button>
            </div>
          </>
        )}
        {enabled && off && (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              disable.mutate(
                { password: pw },
                {
                  onSuccess: () => {
                    toast.push(t("TOTP ass aus."));
                    setOff(false);
                    setPw("");
                  },
                  onError: (x) => toast.push(errorText(x), "bad"),
                },
              );
            }}
          >
            <Field label={t("Passwuert fir ze bestätegen")} htmlFor="totp-pw">
              <Input id="totp-pw" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
            </Field>
            <div className="row">
              <Button onClick={() => setOff(false)}>{t("Ofbriechen")}</Button>
              <Button type="submit" variant="danger" busy={disable.isPending} disabled={!pw}>
                {t("Ausschalten")}
              </Button>
            </div>
          </form>
        )}
        {!enabled && !enrol && (
          <>
            <p>{t("Mat enger App wéi Aegis, 2FAS oder Google Authenticator. Duerno brauchs de beim Aloggen och e Code.")}</p>
            <div>
              <Button
                variant="primary"
                icon="lock"
                busy={start.isPending}
                onClick={() =>
                  start.mutate({}, {
                    onSuccess: (r) => {
                      setEnrol(r);
                      void qc.invalidateQueries({ queryKey: keys.me });
                    },
                    onError: (x) => toast.push(errorText(x), "bad"),
                  })
                }
              >
                {t("TOTP ariichten")}
              </Button>
            </div>
          </>
        )}
        {!enabled && enrol && (
          <form
            className="totp-enrol"
            onSubmit={(e) => {
              e.preventDefault();
              confirm.mutate(
                { code: code.replace(/\s/g, "") },
                {
                  onSuccess: () => {
                    toast.push(t("TOTP ass un."));
                    setEnrol(null);
                    setCode("");
                  },
                  onError: (x) => toast.push(errorText(x), "bad"),
                },
              );
            }}
          >
            <QrCode text={enrol.uri} size={196} label={t("QR-Code fir d'Authenticator-App")} />
            <div className="stack">
              <ol className="steps">
                <li>{t("QR-Code mat der App scannen.")}</li>
                <li>{t("Oder de Schlëssel vun Hand aginn:")}</li>
              </ol>
              <div className="secret-box">
                <code>{enrol.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
                <CopyButton text={enrol.secret} />
              </div>
              <Field label={t("Code aus der App")} htmlFor="totp-code" hint={t("6 Zifferen")}>
                <Input id="totp-code" className="mono totp-input" inputMode="numeric" autoComplete="one-time-code" maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} autoFocus />
              </Field>
              <div className="row">
                <Button onClick={() => setEnrol(null)}>{t("Ofbriechen")}</Button>
                <Button type="submit" variant="primary" busy={confirm.isPending} disabled={code.replace(/\s/g, "").length < 6}>
                  {t("Bestätegen")}
                </Button>
              </div>
            </div>
          </form>
        )}
      </div>
    </section>
  );
}
