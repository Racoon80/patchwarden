import { createContext, useContext, type ReactNode } from "react";
import type { Me, Role } from "../api/types";
import { roleRank } from "../api/hooks";

const MeCtx = createContext<Me | null>(null);
export const MeProvider = ({ me, children }: { me: Me; children: ReactNode }) => <MeCtx.Provider value={me}>{children}</MeCtx.Provider>;
export function useMeCtx(): Me {
  const m = useContext(MeCtx);
  if (!m) throw new Error("MeProvider fehlt");
  return m;
}
/** true if the logged-in user has at least this role. */
export function useCan(role: Role): boolean {
  const m = useContext(MeCtx);
  return !!m && roleRank[m.role] >= roleRank[role];
}
export function Can({ role, children, fallback = null }: { role: Role; children: ReactNode; fallback?: ReactNode }) {
  return <>{useCan(role) ? children : fallback}</>;
}
