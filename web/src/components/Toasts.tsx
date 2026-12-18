import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { Icon } from "./Icon";
import { t as tr } from "../i18n";

type Tone = "ok" | "bad" | "warn" | "info";
interface Toast {
  id: number;
  text: string;
  tone: Tone;
}
interface Ctx {
  push: (text: string, tone?: Tone) => void;
}
const ToastCtx = createContext<Ctx>({ push: () => undefined });
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [list, setList] = useState<Toast[]>([]);
  const next = useRef(1);
  const drop = useCallback((id: number) => setList((l) => l.filter((t) => t.id !== id)), []);
  const push = useCallback(
    (text: string, tone: Tone = "ok") => {
      if (!text) return;
      const id = next.current++;
      setList((l) => [...l.slice(-3), { id, text, tone }]);
      setTimeout(() => drop(id), tone === "bad" ? 9000 : 5000);
    },
    [drop],
  );
  const value = useMemo(() => ({ push }), [push]);
  return (
    <ToastCtx.Provider value={value}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {list.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            <span className="t-ic">
              <Icon name={t.tone === "ok" ? "check" : t.tone === "info" ? "info" : "alert"} />
            </span>
            <span>{t.text}</span>
            <button type="button" aria-label={tr("Zoumaachen")} onClick={() => drop(t.id)}>
              <Icon name="x" size={14} />
            </button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}
