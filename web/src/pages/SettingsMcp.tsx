// Settings -> API: access for an AI (MCP server at /mcp), one token per AI.
import { useState } from "react";
import { useDeleteMcpToken, useMcpTokens, useNewMcpToken } from "../api/hooks";
import { errorText } from "../api/client";
import type { McpToken } from "../api/types";
import { Alert, Button, CopyButton, ErrorBox, IconButton, Input, Loading } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { dateTime } from "../lib/format";
import { t } from "../i18n";

export function McpPanel() {
  const q = useMcpTokens();
  const add = useNewMcpToken();
  const del = useDeleteMcpToken();
  const toast = useToast();
  const [name, setName] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [drop, setDrop] = useState<McpToken | null>(null);
  const url = `${window.location.origin}/mcp`;
  const cmd = `claude mcp add --transport http patchwarden ${url} --header "Authorization: Bearer ${token ?? ""}"`;
  const fail = (e: unknown) => toast.push(errorText(e), "bad");
  const create = () =>
    add.mutate(name.trim(), {
      onSuccess: (r) => {
        setToken(r.token);
        setName("");
      },
      onError: fail,
    });

  return (
    <section className="card settings-panel">
      <div className="card-h">
        <div className="grow">
          <h2>{t("KI-Zougang (MCP)")}</h2>
          <div className="sub">{t("Eng KI kann domat alles liesen an Notizen schreiwen, mee keen Update unhuelen oder starten.")}</div>
        </div>
      </div>
      <div className="card-b stack" style={{ gap: 14 }}>
        <div className="mute">
          {t("Adress")}: <code>{url}</code>
        </div>
        {q.isPending ? (
          <Loading rows={2} />
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : (
          q.data.map((k) => (
            <div key={k.id} className="token-box">
              <div className="grow">
                <strong>{k.name}</strong>
                <div className="mute">{k.last_used ? t("Lescht Kéier benotzt: {at}", { at: dateTime(k.last_used) }) : t("Nach ni benotzt")}</div>
              </div>
              <IconButton icon="trash" label={t("{name} läschen", { name: k.name })} onClick={() => setDrop(k)} />
            </div>
          ))
        )}
        <form
          className="row"
          style={{ gap: 8 }}
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim()) create();
          }}
        >
          <Input aria-label={t("Numm vun der KI")} placeholder={t("Numm vun der KI, z. B. Claude")} maxLength={40} value={name} onChange={(e) => setName(e.target.value)} />
          <Button icon="key" busy={add.isPending} disabled={!name.trim()} onClick={create}>
            {t("Neien Token")}
          </Button>
        </form>
      </div>
      <Confirm
        open={!!drop}
        onClose={() => setDrop(null)}
        title={t("{name} läschen?", { name: drop?.name ?? "" })}
        confirmLabel={t("Läschen")}
        danger
        busy={del.isPending}
        onConfirm={() => {
          if (drop) del.mutate(drop.id, { onError: fail });
          setDrop(null);
        }}
      >
        <p>{t("Dës KI kënnt direkt net méi un de Patchwarden.")}</p>
      </Confirm>
      <Modal
        open={!!token}
        onClose={() => setToken(null)}
        title={t("Neien KI-Token")}
        footer={
          <Button variant="primary" onClick={() => setToken(null)}>
            {t("Ech hunn en")}
          </Button>
        }
      >
        <Alert tone="warn">{t("Den Token gëtt just eng Kéier gewisen.")}</Alert>
        <div className="secret-box">
          <code>{token}</code>
          {token && <CopyButton text={token} />}
        </div>
        <p>{t("Fir Claude Code:")}</p>
        <div className="secret-box">
          <code>{cmd}</code>
          <CopyButton text={cmd} />
        </div>
      </Modal>
    </section>
  );
}
