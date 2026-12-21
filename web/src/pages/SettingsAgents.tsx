// Settings -> Targets: agents. Name the host, download one file, run it there.
import { useState } from "react";
import { useAgents, useDeleteAgent, useNewAgent } from "../api/hooks";
import { errorText } from "../api/client";
import { Alert, Badge, Button, CopyButton, ErrorBox, IconButton, Input, Loading } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { dateTime } from "../lib/format";
import { t } from "../i18n";

export function AgentsPanel() {
  const q = useAgents();
  const add = useNewAgent();
  const del = useDeleteAgent();
  const toast = useToast();
  const [name, setName] = useState("");
  const [file, setFile] = useState<{ file: string; script: string } | null>(null);
  const [drop, setDrop] = useState<string | null>(null);
  const [renew, setRenew] = useState<string | null>(null);
  const fail = (e: unknown) => toast.push(errorText(e), "bad");
  const save = (f: { file: string; script: string }) => {
    const url = URL.createObjectURL(new Blob([f.script], { type: "text/x-shellscript" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = f.file;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  const make = (n: string) =>
    add.mutate(n, {
      onSuccess: (f) => {
        setFile(f);
        setName("");
        save(f);
      },
      onError: fail,
    });
  const known = q.data?.agents ?? [];
  const start = (n: string) => (known.some((a) => a.name === n) ? setRenew(n) : make(n));
  const cmd = `bash ${file?.file ?? ""}`;

  return (
    <section className="card settings-panel">
      <div className="card-h">
        <div className="grow">
          <h2>{t("Agenten")}</h2>
          <div className="sub">{t("Fir en Unraid ouni SSH: den Agent rifft selwer hei un, verschlësselt an och iwwer Internet.")}</div>
        </div>
      </div>
      <div className="card-b stack" style={{ gap: 14 }}>
        {q.isPending ? (
          <Loading rows={2} />
        ) : q.isError ? (
          <ErrorBox error={q.error} retry={() => void q.refetch()} />
        ) : (
          <>
            {!q.data.server && <Alert tone="warn">{t("Fir Agenten muss fir d'éischt d'Adress vu baussen agestallt sinn (app.public_url).")}</Alert>}
            {known.map((a) => (
              <div key={a.name} className="token-box">
                <div className="grow">
                  <strong>{a.name}</strong>{" "}
                  <Badge tone={a.online ? "ok" : a.last_seen ? "bad" : "outline"}>{a.online ? t("verbonnen") : a.last_seen ? t("net verbonnen") : t("nach net installéiert")}</Badge>
                  <div className="mute">{a.last_seen ? t("Verbonnen zënter oder fir d'lescht: {at}", { at: dateTime(a.last_seen) }) : t("Ugeluecht: {at}", { at: dateTime(a.created) })}</div>
                </div>
                <Button size="sm" icon="download" onClick={() => start(a.name)}>
                  {t("Nei eroflueden")}
                </Button>
                <IconButton icon="trash" label={t("{name} läschen", { name: a.name })} onClick={() => setDrop(a.name)} />
              </div>
            ))}
            <form
              className="row"
              style={{ gap: 8 }}
              onSubmit={(e) => {
                e.preventDefault();
                if (name.trim() && q.data.server) start(name.trim());
              }}
            >
              <Input aria-label={t("Numm vum Unraid")} placeholder={t("Numm vum Unraid, wéi bei den Ziler")} maxLength={40} value={name} onChange={(e) => setName(e.target.value)} />
              <Button icon="download" busy={add.isPending} disabled={!name.trim() || !q.data.server} onClick={() => start(name.trim())}>
                {t("Agent eroflueden")}
              </Button>
            </form>
          </>
        )}
      </div>
      <Modal
        open={!!file}
        onClose={() => setFile(null)}
        title={t("Agent installéieren")}
        footer={
          <Button variant="primary" onClick={() => setFile(null)}>
            {t("Fäerdeg")}
          </Button>
        }
      >
        <Alert tone="warn">{t("An der Datei steet d'Passwuert vum Agent. Läsch se nom Installéieren.")}</Alert>
        <ol style={{ paddingLeft: 20, lineHeight: 1.9 }}>
          <li>
            {t("Datei op de Server kopéieren:")} <code>{file?.file}</code>{" "}
            {file && (
              <Button size="sm" icon="download" onClick={() => save(file)}>
                {t("Nach eng Kéier")}
              </Button>
            )}
          </li>
          <li>{t("Do am Terminal als root ausféieren:")}</li>
        </ol>
        <div className="secret-box">
          <code>{cmd}</code>
          <CopyButton text={cmd} />
        </div>
        <p className="mute">{t("Den Agent leeft als Container mat Root-Rechter um Server, soss kann en näischt aktualiséieren.")}</p>
      </Modal>
      <Confirm
        open={!!renew}
        onClose={() => setRenew(null)}
        title={t("Nei Datei fir {name}?", { name: renew ?? "" })}
        confirmLabel={t("Nei eroflueden")}
        onConfirm={() => {
          if (renew) make(renew);
          setRenew(null);
        }}
      >
        <p>{t("Den Agent, deen elo do leeft, verléiert domat den Zougang, bis déi nei Datei ausgefouert ass.")}</p>
      </Confirm>
      <Confirm
        open={!!drop}
        onClose={() => setDrop(null)}
        title={t("{name} läschen?", { name: drop ?? "" })}
        confirmLabel={t("Läschen")}
        danger
        busy={del.isPending}
        onConfirm={() => {
          if (drop) del.mutate(drop, { onError: fail });
          setDrop(null);
        }}
      >
        <p>{t("Den Agent verléiert den Zougang. De Container um Server hëls du mat „bash … uninstall“ ewech.")}</p>
      </Confirm>
    </section>
  );
}
