import { useEffect, useRef, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, HttpError } from "../api/client";
import { keys, useAuthConfig } from "../api/hooks";
import type { LoginBody } from "../api/types";
import { Logo, Icon } from "../components/Icon";
import { Alert, Button, Field, Input, Select } from "../components/ui";
import { LANGS, t, useLang, type Lang } from "../i18n";

export function LoginPage() {
  const cfg = useAuthConfig();
  const { lang, setLang } = useLang();
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [err, setErr] = useState<string | null>(() => new URLSearchParams(location.search).get("login_error"));
  const [busy, setBusy] = useState(false);
  const totpRef = useRef<HTMLInputElement>(null);
  const userRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (needTotp) totpRef.current?.focus();
  }, [needTotp]);
  useEffect(() => userRef.current?.focus(), []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    const body: LoginBody = { username: username.trim(), password };
    if (needTotp) body.totp = totp.replace(/\s/g, "");
    try {
      await api.post("/auth/login", body, { quiet401: true });
      await qc.invalidateQueries({ queryKey: keys.me });
    } catch (x) {
      if (x instanceof HttpError && x.body.totp_required) {
        if (needTotp) setErr(x.message);
        setNeedTotp(true);
        setTotp("");
      } else setErr(x instanceof Error ? x.message : t("Feeler beim Aloggen."));
    } finally {
      setBusy(false);
    }
  };

  const local = cfg.data?.local ?? true;
  const oidc = cfg.data?.oidc;

  return (
    <div className="login">
      <div className="login-card">
        <div className="login-brand">
          <Logo size={40} />
          <div>
            <h1>Patchwarden</h1>
            <p className="mute">{t("Updates fir den Homelab – mat Backup, Kontroll a Rollback.")}</p>
          </div>
          <Select<Lang> className="login-lang" label={t("Sprooch")} value={lang} onChange={setLang} options={LANGS} />
        </div>

        {err && <Alert tone="bad">{err}</Alert>}

        {local && (
          <form className="stack" onSubmit={submit} noValidate>
            <Field label={t("Benotzer")} htmlFor="l-user">
              <Input ref={userRef} id="l-user" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required disabled={needTotp} />
            </Field>
            <Field label={t("Passwuert")} htmlFor="l-pass">
              <Input id="l-pass" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required disabled={needTotp} />
            </Field>
            {needTotp && (
              <Field label={t("Code aus der Authenticator-App")} htmlFor="l-totp" hint={t("6 Zifferen")}>
                <Input
                  ref={totpRef}
                  id="l-totp"
                  className="mono totp-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9 ]*"
                  maxLength={7}
                  value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                />
              </Field>
            )}
            <Button type="submit" variant="primary" size="lg" block busy={busy} disabled={!username || !password || (needTotp && totp.replace(/\s/g, "").length < 6)}>
              {needTotp ? t("Bestätegen") : t("Aloggen")}
            </Button>
            {needTotp && (
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setNeedTotp(false);
                  setTotp("");
                  setErr(null);
                }}
              >
                {t("Zréck|Login")}
              </button>
            )}
          </form>
        )}

        {oidc?.enabled && (
          <>
            {local && (
              <div className="or">
                <span>{t("oder")}</span>
              </div>
            )}
            {/* plain link: the server redirects to the IdP */}
            <a className="btn lg block oidc-btn" href={location.pathname === "/app-connect" ? `/api/app/login${location.search}&via=oidc` : "/api/auth/oidc/start"}>
              <Icon name="key" />
              {!oidc.label || oidc.label === "Mat Authentik aloggen" ? t("Mat Authentik aloggen") : oidc.label}
            </a>
          </>
        )}

        {import.meta.env.MODE === "mock" && (
          <p className="mock-hint">
            {t("Mock-Modus")}: <code>admin</code> (Admin, TOTP <code>123456</code>), <code>anna</code> ({t("Entscheeden")}), <code>tom</code> ({t("Kucken")}) – {t("Passwuert")} <code>patchwarden</code>
          </p>
        )}
      </div>
    </div>
  );
}
