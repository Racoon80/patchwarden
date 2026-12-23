// Settings -> Agents. Name the host, download one file, run it there.
import { useState } from "react";
import { useAgents, useDeleteAgent, useNewAgent } from "../api/hooks";
import { errorText } from "../api/client";
import { Alert, Badge, Button, CopyButton, ErrorBox, IconButton, Input, Loading, Select } from "../components/ui";
import { Confirm, Modal } from "../components/Overlay";
import { useToast } from "../components/Toasts";
import { dateTime } from "../lib/format";
import { t } from "../i18n";
import type { AgentOs } from "../api/types";

export function AgentsPanel() {
  const q = useAgents();
  const add = useNewAgent();
  const del = useDeleteAgent();
  const toast = useToast();
  const [name, setName] = useState("");
  const [os, setOs] = useState<AgentOs>("unraid");
  const [file, setFile] = useState<{ file: string; script: string; os: AgentOs } | null>(null);
  const [drop, setDrop] = useState<string | null>(null);
  const [renew, setRenew] = useState<string | null>(null);
  const fail = (e: unknown) => toast.push(errorText(e), "bad");
  const save = (f: { file: string; script: string }) => {
    // Windows PowerShell 5.1 reads a file without byte order mark as ANSI: the BOM keeps the UTF-8 texts whole
    const ps1 = f.file.endsWith(".ps1");
    const url = URL.createObjectURL(new Blob([ps1 ? "\ufeff" + f.script : f.script], { type: ps1 ? "text/plain" : "text/x-shellscript" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = f.file;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  const make = (n: string, o: AgentOs) =>
    add.mutate({ name: n, os: o }, {
      onSuccess: (f) => {
        setFile({ ...f, os: o });
        setName("");
        save(f);
      },
      onError: fail,
    });
  const known = q.data?.agents ?? [];
  const start = (n: string, o: AgentOs) => (known.some((a) => a.name === n) ? setRenew(n) : make(n, o));
  const win = file?.os === "windows";
  const cmd = win
    ? `powershell -ExecutionPolicy Bypass -File .\\${file?.file ?? ""}`
    : file?.os === "linux"
      ? `sudo sh ${file?.file ?? ""}`
      : `bash ${file?.file ?? ""}`;
  const OS_LABEL: Record<AgentOs, string> = { unraid: "Unraid", windows: "Windows", linux: "Linux" };

  return (
    <section className="card settings-panel">
      <div className="card-h">
        <div className="grow">
          <h2>{t("Agenten")}</h2>
          <div className="sub">{t("Fir en Unraid ouni SSH, e Windows-Computer oder e Linux-Server: den Agent rifft selwer hei un, verschlësselt an och iwwer Internet.")}</div>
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
                  <strong>{a.name}</strong> <span className="mute">{OS_LABEL[a.os] ?? a.os}</span>{" "}
                  <Badge tone={a.online ? "ok" : a.last_seen ? "bad" : "outline"}>{a.online ? t("verbonnen") : a.last_seen ? t("net verbonnen") : t("nach net installéiert")}</Badge>
                  <div className="mute">{a.last_seen ? t("Verbonnen zënter oder fir d'lescht: {at}", { at: dateTime(a.last_seen) }) : t("Ugeluecht: {at}", { at: dateTime(a.created) })}</div>
                </div>
                <Button size="sm" icon="download" onClick={() => start(a.name, a.os)}>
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
                if (name.trim() && q.data.server) start(name.trim(), os);
              }}
            >
              <Select<AgentOs>
                label={t("System")}
                value={os}
                onChange={setOs}
                options={[
                  { value: "unraid", label: "Unraid" },
                  { value: "windows", label: "Windows" },
                  { value: "linux", label: "Linux" },
                ]}
              />
              <Input
                aria-label={os === "unraid" ? t("Numm vum Unraid") : t("Numm vum Computer")}
                placeholder={os === "unraid" ? t("Numm vum Unraid, wéi bei den Ziler") : t("Numm vum Computer, wéi en an der Lëscht stoe soll")}
                maxLength={40}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <Button icon="download" busy={add.isPending} disabled={!name.trim() || !q.data.server} onClick={() => start(name.trim(), os)}>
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
          <li>{win ? t("Do PowerShell als Administrator opmaachen, an deen Dossier wiesselen an ausféieren:") : t("Do am Terminal als root ausféieren:")}</li>
        </ol>
        <div className="secret-box">
          <code>{cmd}</code>
          <CopyButton text={cmd} />
        </div>
        <p className="mute">
          {win
            ? t("Den Agent leeft als geplangten Task mat SYSTEM-Rechter, soss kann en d'Windows-Updates net installéieren.")
            : file?.os === "linux"
              ? t("Den Agent leeft als Service mat Root-Rechter (systemd oder OpenRC). Fehlt Python 3, installéiert d'Datei et.")
              : t("Den Agent leeft als Container mat Root-Rechter um Server, soss kann en näischt aktualiséieren.")}
        </p>
      </Modal>
      <Confirm
        open={!!renew}
        onClose={() => setRenew(null)}
        title={t("Nei Datei fir {name}?", { name: renew ?? "" })}
        confirmLabel={t("Nei eroflueden")}
        onConfirm={() => {
          if (renew) make(renew, known.find((a) => a.name === renew)?.os ?? "unraid");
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
        <p>{t("Den Agent verléiert den Zougang. Um Host selwer hëls du en mat der Datei an „uninstall“ ewech.")}</p>
      </Confirm>
    </section>
  );
}
