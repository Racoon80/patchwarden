// Tiny i18n: the Luxembourgish text is the key, de/fr/en dictionaries translate it.
// t("…") everywhere a text is shown; tk("…") marks texts kept in constants (translated later with t()).
// Changing the language remounts the app below <LangProvider>, so module-level t() calls stay simple.
import { createContext, Fragment, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import de from "./de";
import fr from "./fr";
import en from "./en";

export type Lang = "lb" | "de" | "fr" | "en";
export const LANGS: { value: Lang; label: string }[] = [
  { value: "lb", label: "Lëtzebuergesch" },
  { value: "de", label: "Deutsch" },
  { value: "fr", label: "Français" },
  { value: "en", label: "English" },
];
const DICT: Record<Lang, Record<string, string> | null> = { lb: null, de, fr, en };
// lb keeps the de-LU number/date look it always had; Intl has no full lb data everywhere.
const LOCALES: Record<Lang, string> = { lb: "de-LU", de: "de-DE", fr: "fr-LU", en: "en-GB" };
const KEY = "pw-lang";

function isLang(v: unknown): v is Lang {
  return v === "lb" || v === "de" || v === "fr" || v === "en";
}
function initial(): Lang {
  try {
    const v = localStorage.getItem(KEY);
    if (isLang(v)) return v;
  } catch {
    /* private mode */
  }
  for (const l of navigator.languages ?? [navigator.language]) {
    const c = (l || "").toLowerCase().split("-")[0];
    if (isLang(c)) return c;
  }
  return "lb";
}

let current: Lang = initial();
if (typeof document !== "undefined") document.documentElement.lang = current;

export const getLang = (): Lang => current;
export const locale = (): string => LOCALES[current];

export type Vars = Record<string, string | number>;

/** Translate a Luxembourgish source text; {name} placeholders are filled from vars.
 *  "Op|Versioun": the part after | only tells apart equal lb words with another meaning; it is never shown. */
export function t(key: string, vars?: Vars): string {
  const s = DICT[current]?.[key] ?? (key.includes("|") ? key.slice(0, key.indexOf("|")) : key);
  return vars ? s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m)) : s;
}
/** Marks a source text for the key check without translating it yet (constants evaluated at import time). */
export const tk = (s: string): string => s;
/** Plural: tn(3, "{n} Update", "{n} Updaten"). French uses the singular for 0 and 1. */
export function tn(n: number, one: string, many: string, vars?: Vars): string {
  const single = current === "fr" ? Math.abs(n) <= 1 : n === 1;
  return t(single ? one : many, { n: n.toLocaleString(locale()), ...vars });
}

interface Ctx {
  lang: Lang;
  setLang: (l: Lang) => void;
}
const LangCtx = createContext<Ctx>({ lang: current, setLang: () => undefined });

const listeners = new Set<(l: Lang) => void>();
/** Called on every language change (e.g. to drop cached server texts). */
export function onLangChange(fn: (l: Lang) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, set] = useState<Lang>(current);
  const setLang = useCallback((l: Lang) => {
    if (!isLang(l) || l === current) return;
    current = l;
    try {
      localStorage.setItem(KEY, l);
    } catch {
      /* ignore */
    }
    document.documentElement.lang = l;
    listeners.forEach((f) => f(l));
    set(l);
  }, []);
  const value = useMemo(() => ({ lang, setLang }), [lang, setLang]);
  return (
    <LangCtx.Provider value={value}>
      <Fragment key={lang}>{children}</Fragment>
    </LangCtx.Provider>
  );
}

export const useLang = () => useContext(LangCtx);
/** Hook form of t: subscribes the component to language changes. */
export function useT() {
  useContext(LangCtx);
  return t;
}
