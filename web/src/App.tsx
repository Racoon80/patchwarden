import { lazy as reactLazy, Suspense, useEffect, type ComponentType, type ReactNode } from "react";

// A page chunk that fails to load (new version deployed while the tab was open): reload once, see main.tsx.
function lazy<T extends ComponentType<object>>(load: () => Promise<{ default: T }>) {
  return reactLazy(() =>
    load().catch((err: unknown) => {
      const last = Number(sessionStorage.getItem("pw-chunk-reload") || 0);
      if (Date.now() - last > 30_000) {
        sessionStorage.setItem("pw-chunk-reload", String(Date.now()));
        window.location.reload();
        return new Promise<{ default: T }>(() => {});
      }
      throw err;
    }),
  );
}
import { Navigate, Route, Routes } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { onUnauthorized } from "./api/client";
import { dropSession, useMe } from "./api/hooks";
import { MeProvider, useCan } from "./lib/auth";
import { Layout } from "./components/Layout";
import { Loading, Empty, ErrorBox } from "./components/ui";
import { Logo } from "./components/Icon";
import { LoginPage } from "./pages/Login";
import { DashboardPage } from "./pages/Dashboard";
import { UpdatesPage } from "./pages/Updates";
import { AppConnectPage } from "./pages/AppConnect";
import type { Role } from "./api/types";
import { t } from "./i18n";

// Less used pages are split off so the first load stays small.
const InventoryPage = lazy(() => import("./pages/Inventory"));
const VulnsPage = lazy(() => import("./pages/Vulns"));
const SoftwarePage = lazy(() => import("./pages/Software"));
const RunsPage = lazy(() => import("./pages/Runs"));
const RunDetailPage = lazy(() => import("./pages/RunDetail"));
const BackupsPage = lazy(() => import("./pages/Backups"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const UsersPage = lazy(() => import("./pages/Users"));
const AuditPage = lazy(() => import("./pages/Audit"));
const SystemPage = lazy(() => import("./pages/System"));
const AccountPage = lazy(() => import("./pages/Account"));

export function App() {
  const qc = useQueryClient();
  const me = useMe();
  useEffect(() => onUnauthorized(() => dropSession(qc)), [qc]);

  if (me.isPending)
    return (
      <div className="splash" aria-busy="true">
        <Logo size={40} />
      </div>
    );
  if (me.isError && me.data === undefined) return <ErrorBox error={me.error} retry={() => void me.refetch()} />;
  if (!me.data) return <LoginPage />;

  return (
    <MeProvider me={me.data}>
      <Routes>
        <Route path="app-connect" element={<AppConnectPage />} />
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="updates" element={<UpdatesPage />} />
          <Route path="inventory" element={<Lazy><InventoryPage /></Lazy>} />
          <Route path="vulns" element={<Lazy><VulnsPage /></Lazy>} />
          <Route path="software" element={<Lazy><SoftwarePage /></Lazy>} />
          <Route path="runs" element={<Lazy><RunsPage /></Lazy>} />
          <Route path="runs/:file" element={<Lazy><RunDetailPage /></Lazy>} />
          <Route path="backups" element={<Lazy><BackupsPage /></Lazy>} />
          <Route path="account" element={<Lazy><AccountPage /></Lazy>} />
          <Route path="settings" element={<Admin><SettingsPage /></Admin>} />
          <Route path="settings/:tab" element={<Admin><SettingsPage /></Admin>} />
          <Route path="users" element={<Admin><UsersPage /></Admin>} />
          <Route path="audit" element={<Admin><AuditPage /></Admin>} />
          <Route path="system" element={<Admin><SystemPage /></Admin>} />
          <Route path="login" element={<Navigate to="/" replace />} />
          <Route path="*" element={<Empty icon="search" title={t("Dës Säit gëtt et net.")} />} />
        </Route>
      </Routes>
    </MeProvider>
  );
}

function Lazy({ children }: { children: ReactNode }) {
  return (
    <Suspense
      fallback={
        <div className="page">
          <Loading />
        </div>
      }
    >
      {children}
    </Suspense>
  );
}

function Admin({ children, role = "admin" }: { children: ReactNode; role?: Role }) {
  const ok = useCan(role);
  if (!ok)
    return (
      <Empty icon="lock" title={t("Keen Zougang")}>
        {t("Dës Säit ass just fir Admins.")}
      </Empty>
    );
  return <Lazy>{children}</Lazy>;
}
