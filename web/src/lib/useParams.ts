import { useCallback } from "react";
import { useSearchParams } from "react-router-dom";

/** Read/write query-string state (filters survive reload and can be linked). */
export function useQueryState() {
  const [sp, setSp] = useSearchParams();
  const get = useCallback((k: string, def = "") => sp.get(k) ?? def, [sp]);
  const set = useCallback(
    (patch: Record<string, string | null | undefined>, push = false) => {
      setSp(
        (prev) => {
          const n = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(patch)) {
            if (v === null || v === undefined || v === "") n.delete(k);
            else n.set(k, v);
          }
          return n;
        },
        { replace: !push },
      );
    },
    [setSp],
  );
  return { get, set, params: sp };
}
