import { useState } from "react";
import { api } from "../api/client";
import { useMe } from "../api/hooks";
import { Alert, Button } from "../components/ui";
import { Logo } from "../components/Icon";
import { t } from "../i18n";

/** The iPhone app opened this page in a browser sheet: signed in here, one tap connects the phone. */
export function AppConnectPage() {
  const me = useMe();
  const q = new URLSearchParams(location.search);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const connect = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<{ url: string }>("/app/grant", { challenge: q.get("challenge") ?? "", state: q.get("state") ?? "" });
      if (r.url.startsWith("patchwarden://auth?")) location.href = r.url;
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
    setBusy(false);
  };
  return (
    <div className="login">
      <div className="login-card">
        <div className="login-brand">
          <Logo size={40} />
          <div>
            <h1>Patchwarden</h1>
            <p className="mute">{t("Ugemellt als {name}", { name: me.data?.display ?? "" })}</p>
          </div>
        </div>
        {err && <Alert tone="bad">{err}</Alert>}
        <p>{t("Soll dësen iPhone mat dengem Kont verbonne ginn? Klick nëmmen, wann s du d'Umeldung grad an der App ugefaangen hues.")}</p>
        <Button variant="primary" size="lg" block busy={busy} onClick={() => void connect()}>
          {t("iPhone verbannen")}
        </Button>
      </div>
    </div>
  );
}
