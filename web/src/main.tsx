import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { HttpError } from "./api/client";
import { applyTheme } from "./lib/theme";
import { ToastProvider } from "./components/Toasts";
import { App } from "./App";
import { LangProvider, onLangChange } from "./i18n";
import "./styles/base.css";
import "./styles/components.css";
import "./styles/layout.css";
import "./styles/pages.css";

applyTheme();

// After an update the old page asks for code chunks that no longer exist on the server: load the new page
// once instead of showing an empty screen (guard against a reload loop for 30 s).
function reloadForNewVersion() {
  const last = Number(sessionStorage.getItem("pw-chunk-reload") || 0);
  if (Date.now() - last < 30_000) return false;
  sessionStorage.setItem("pw-chunk-reload", String(Date.now()));
  window.location.reload();
  return true;
}
window.addEventListener("vite:preloadError", (e) => {
  if (reloadForNewVersion()) e.preventDefault();
});
window.addEventListener("unhandledrejection", (e) => {
  const msg = String((e.reason as Error | undefined)?.message ?? e.reason ?? "");
  if (/dynamically imported module|Importing a module script failed|error loading dynamically/i.test(msg)) reloadForNewVersion();
});

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: true,
      // never retry auth/role/not-found answers; retry network/5xx a little
      retry: (n, e) => !(e instanceof HttpError && e.status >= 400 && e.status < 500) && n < 2,
    },
    mutations: { retry: false },
  },
});

// server texts (errors, results) come in the chosen language: fetch them again after a switch
onLangChange(() => void qc.invalidateQueries());

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <LangProvider>
          <ToastProvider>
            <App />
          </ToastProvider>
        </LangProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
