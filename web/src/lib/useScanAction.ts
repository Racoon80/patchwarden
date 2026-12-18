import { useDashboard, useScan } from "../api/hooks";
import { useLive } from "../api/live";
import { useToast } from "../components/Toasts";
import { errorText } from "../api/client";
import { t } from "../i18n";

/** "Elo scannen" with state + toasts, shared by dashboard and inventory. */
export function useScanAction() {
  const scan = useScan();
  const dash = useDashboard();
  const live = useLive();
  const toast = useToast();
  const running = live.scanRunning ?? dash.data?.scan.running ?? false;
  const busy = live.busy ?? dash.data?.busy ?? false;
  return {
    running,
    disabled: running || busy || scan.isPending,
    pending: scan.isPending,
    start: () =>
      scan.mutate(undefined, {
        onSuccess: () => toast.push(t("Scan gestart. Dat dauert e puer Minutten."), "info"),
        onError: (e) => toast.push(errorText(e), "bad"),
      }),
  };
}
