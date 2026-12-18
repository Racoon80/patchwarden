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
