// react-query hooks for every endpoint of docs/API.md.
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api, HttpError, qs } from "./client";
import type {
  ActBody,
  HostKey,
  HostKeyScan,
  AgentList,
  AgentOs,
  EolRow,
  McpToken,
  SshKey,
  SshKeyCreated,
  SshKeyNew,
  ActResult,
  AuditEntry,
  AuthConfig,
  Backup,
  ChangedWhat,
  CveRow,
  Dashboard,
  Inventory,
  InventoryDetail,
  Item,
  ItemDetail,
  ItemStatus,
  Me,
  NewUser,
  Ok,
  Role,
  RunDetail,
  RunListEntry,
  Settings,
  SettingsPatch,
  SoftwareRow,
  SystemInfo,
  TestTargetBody,
  TestTargetResult,
  TotpStart,
  User,
  UserPatch,
  VerifyResult,
} from "./types";

export const keys = {
  me: ["me"] as const,
  authConfig: ["auth-config"] as const,
  dashboard: ["dashboard"] as const,
  items: (status: string) => ["items", status] as const,
  item: (id: string) => ["item", id] as const,
  inventory: ["inventory"] as const,
  target: (id: string) => ["target", id] as const,
  vulns: (p: string) => ["vulns", p] as const,
  software: (p: string) => ["software", p] as const,
  eol: ["software", "eol"] as const,
  runs: ["runs"] as const,
  run: (file: string) => ["run", file] as const,
  backups: ["backups"] as const,
  settings: ["settings"] as const,
  users: ["users"] as const,
  audit: (q: string) => ["audit", q] as const,
  system: ["system"] as const,
  mcpTokens: ["mcp-tokens"] as const,
  agents: ["agents"] as const,
  sshKeys: ["ssh-keys"] as const,
  hostKeys: ["ssh-hostkeys"] as const,
};

/** Which caches an SSE `changed` event makes stale. */
export function invalidateFor(qc: QueryClient, what: ChangedWhat) {
  const roots: Record<ChangedWhat, string[]> = {
    items: ["items", "item", "dashboard", "inventory", "target"],
    inventory: ["inventory", "target", "vulns", "software", "dashboard", "items", "item"],
    runs: ["runs", "run", "dashboard", "backups", "item"],
  };
  for (const r of roots[what]) void qc.invalidateQueries({ queryKey: [r] });
}

// ---------------------------------------------------------------- auth / me
export const useAuthConfig = () =>
  useQuery({ queryKey: keys.authConfig, queryFn: () => api.get<AuthConfig>("/auth/config"), staleTime: 5 * 60_000 });

/** null = not logged in (the server answered 401). */
export const useMe = () =>
  useQuery<Me | null>({
    queryKey: keys.me,
    queryFn: async () => {
      try {
        return await api.get<Me>("/me", { quiet401: true });
      } catch (e) {
        if (e instanceof HttpError && e.status === 401) return null;
        throw e;
      }
    },
    retry: (n, e) => !(e instanceof HttpError && e.status > 0) && n < 3,
    staleTime: 60_000,
  });

/** Forget everything about the session (logout or 401). */
export function dropSession(qc: QueryClient) {
  qc.setQueryData(keys.me, null);
  qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "auth-config" });
}

// ---------------------------------------------------------------- dashboard, items
export const useDashboard = () =>
  useQuery({ queryKey: keys.dashboard, queryFn: () => api.get<Dashboard>("/dashboard"), refetchInterval: 60_000 });

export const ALL_STATUSES: ItemStatus[] = ["open", "queued", "rejected", "snoozed", "done", "failed", "rebooting", "gone"];

export const useItems = (statuses: ItemStatus[]) => {
  const s = statuses.join(",");
  return useQuery({ queryKey: keys.items(s), queryFn: () => api.get<Item[]>("/items" + qs({ status: s })) });
};

export const useItem = (id: string | null) =>
  useQuery({ queryKey: keys.item(id ?? ""), queryFn: () => api.get<ItemDetail>(`/items/${encodeURIComponent(id!)}`), enabled: !!id });

export function useAct() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: ActBody) => api.post<ActResult>("/items/act", b),
    onSettled: () => invalidateFor(qc, "items"),
  });
}

export function useScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<Ok>("/scan"),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.dashboard }),
  });
}

// ---------------------------------------------------------------- inventory, vulns
export const useInventory = () =>
  useQuery({ queryKey: keys.inventory, queryFn: () => api.get<Inventory>("/inventory"), staleTime: 60_000 });

export const useTarget = (id: string | null) =>
  useQuery({
    queryKey: keys.target(id ?? ""),
    queryFn: () => api.get<InventoryDetail>(`/inventory/${encodeURIComponent(id!)}`),
    enabled: !!id,
    staleTime: 60_000,
  });

export interface VulnFilter {
  severity: string[];
  fixable: boolean;
  kev: boolean;
  q: string;
}
export const useVulns = (f: VulnFilter) => {
  const p = qs({ severity: f.severity.join(","), fixable: f.fixable ? 1 : null, kev: f.kev ? 1 : null, q: f.q.trim() });
  return useQuery({ queryKey: keys.vulns(p), queryFn: () => api.get<CveRow[]>("/vulns" + p), staleTime: 60_000, placeholderData: (prev) => prev });
};

export const useEol = () => useQuery({ queryKey: keys.eol, queryFn: () => api.get<EolRow[]>("/eol"), staleTime: 60_000 });

/** "php 8.2" -> name php, version 8.2 (the last word counts as version when it starts with a digit). */
export const useSoftware = (text: string) => {
  const m = /^(.*\S)\s+v?(\d\S*)$/.exec(text.trim());
  const name = m ? m[1] : text.trim();
  const p = qs({ name, version: m ? m[2] : null });
  return useQuery({ queryKey: keys.software(p), queryFn: () => api.get<SoftwareRow[]>("/software" + p), enabled: name.length > 1, staleTime: 60_000 });
};

// ---------------------------------------------------------------- runs, backups
export const useRuns = () => useQuery({ queryKey: keys.runs, queryFn: () => api.get<RunListEntry[]>("/runs?limit=100") });
export const useRun = (file: string | undefined) =>
  useQuery({ queryKey: keys.run(file ?? ""), queryFn: () => api.get<RunDetail>(`/runs/${encodeURIComponent(file!)}`), enabled: !!file });

export const useBackups = () => useQuery({ queryKey: keys.backups, queryFn: () => api.get<Backup[]>("/backups") });
export const useVerifyBackup = () => useMutation({ mutationFn: (prefix: string) => api.post<VerifyResult>("/backups/verify", { prefix }) });

// ---------------------------------------------------------------- settings
export const useSettings = () => useQuery({ queryKey: keys.settings, queryFn: () => api.get<Settings>("/settings") });
export function useSaveSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: SettingsPatch) => api.put<Settings>("/settings", p),
    onSuccess: (s) => {
      qc.setQueryData(keys.settings, s);
      void qc.invalidateQueries({ queryKey: keys.dashboard });
      void qc.invalidateQueries({ queryKey: keys.authConfig });
    },
  });
}
export const useNewApiToken = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<{ token: string }>("/settings/api-token"),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.settings }),
  });
};
export const useAgents = () => useQuery({ queryKey: keys.agents, queryFn: () => api.get<AgentList>("/settings/agents"), refetchInterval: 10_000 });
export const useNewAgent = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ name, os }: { name: string; os: AgentOs }) => api.post<{ file: string; script: string }>("/settings/agents", { name, os }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.agents }),
  });
};
export const useDeleteAgent = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.del<{ ok: boolean }>(`/settings/agents/${encodeURIComponent(name)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.agents }),
  });
};
export const useMcpTokens = () => useQuery({ queryKey: keys.mcpTokens, queryFn: () => api.get<McpToken[]>("/settings/mcp-tokens") });
export const useNewMcpToken = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.post<{ token: string }>("/settings/mcp-tokens", { name }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.mcpTokens }),
  });
};
export const useDeleteMcpToken = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api.del<{ ok: boolean }>(`/settings/mcp-tokens/${id}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.mcpTokens }),
  });
};
// ---------------------------------------------------------------- SSH keys and host keys
export const useSshKeys = () => useQuery({ queryKey: keys.sshKeys, queryFn: () => api.get<SshKey[]>("/ssh/keys") });
export const useHostKeys = () => useQuery({ queryKey: keys.hostKeys, queryFn: () => api.get<HostKey[]>("/ssh/hostkeys") });
export function useAddSshKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: SshKeyNew) => api.post<SshKeyCreated>("/ssh/keys", b),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.sshKeys }),
  });
}
export function useDeleteSshKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.del<Ok>(`/ssh/keys/${encodeURIComponent(name)}`),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.sshKeys }),
  });
}
export const useScanHostKey = () => useMutation({ mutationFn: (b: { addr: string; port: number }) => api.post<HostKeyScan>("/ssh/hostkeys/scan", b) });
export function useTrustHostKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: { addr: string; port: number; keys: string[] }) => api.post<{ host: string; keys: number }>("/ssh/hostkeys/trust", b),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.hostKeys }),
  });
}
export function useDeleteHostKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (b: { addr: string; port: number }) => api.del<{ host: string }>("/ssh/hostkeys", b),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.hostKeys }),
  });
}
export const useTestTarget = () => useMutation({ mutationFn: (b: TestTargetBody) => api.post<TestTargetResult>("/settings/test-target", b) });

// ---------------------------------------------------------------- users
export const useUsers = () => useQuery({ queryKey: keys.users, queryFn: () => api.get<User[]>("/users") });
function useUserMutation<V>(fn: (v: V) => Promise<Ok>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSettled: () => void qc.invalidateQueries({ queryKey: keys.users }) });
}
export const useCreateUser = () => useUserMutation((u: NewUser) => api.post<Ok>("/users", u));
export const usePatchUser = () => useUserMutation(({ id, ...p }: UserPatch & { id: string }) => api.patch<Ok>(`/users/${encodeURIComponent(id)}`, p));
export const useDeleteUser = () => useUserMutation((id: string) => api.del<Ok>(`/users/${encodeURIComponent(id)}`));
export const useResetTotp = () => useUserMutation((id: string) => api.post<Ok>(`/users/${encodeURIComponent(id)}/reset-totp`));

// ---------------------------------------------------------------- audit, system
export const useAudit = (q: string) =>
  useQuery({ queryKey: keys.audit(q), queryFn: () => api.get<AuditEntry[]>("/audit" + qs({ limit: 500, q: q.trim() })), placeholderData: (p) => p });
export const useSystem = (live: boolean) =>
  useQuery({ queryKey: keys.system, queryFn: () => api.get<SystemInfo>("/system"), refetchInterval: live ? 5000 : false });

// ---------------------------------------------------------------- my account
export function useMeMutation<V, R = Ok>(path: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: V) => api.post<R>(path, v),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.me }),
  });
}
export const useChangePassword = () => useMeMutation<{ old: string; new: string }>("/me/password");
export const useTotpStart = () => useMeMutation<Record<string, never>, TotpStart>("/me/totp/start");
export const useTotpConfirm = () => useMeMutation<{ code: string }>("/me/totp/confirm");
export const useTotpDisable = () => useMeMutation<{ password: string }>("/me/totp/disable");

export const roleRank: Record<Role, number> = { viewer: 0, approver: 1, admin: 2 };
