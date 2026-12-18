import { useEffect, useSyncExternalStore } from "react";

export type ThemeChoice = "system" | "light" | "dark";
const KEY = "pw-theme";
const subs = new Set<() => void>();
const mq = () => window.matchMedia("(prefers-color-scheme: dark)");

function read(): ThemeChoice {
  const v = localStorage.getItem(KEY);
  return v === "light" || v === "dark" ? v : "system";
}
export function applyTheme() {
  const c = read();
  const dark = c === "dark" || (c === "system" && mq().matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
export function setTheme(c: ThemeChoice) {
  if (c === "system") localStorage.removeItem(KEY);
  else localStorage.setItem(KEY, c);
  applyTheme();
  subs.forEach((f) => f());
}
export function useTheme(): ThemeChoice {
  const v = useSyncExternalStore(
    (f) => {
      subs.add(f);
      return () => subs.delete(f);
    },
    read,
  );
  useEffect(() => {
    const m = mq();
    const h = () => applyTheme();
    m.addEventListener("change", h);
    return () => m.removeEventListener("change", h);
  }, []);
  return v;
}
