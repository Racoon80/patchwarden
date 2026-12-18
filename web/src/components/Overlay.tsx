// Modal dialogs and side drawers on top of the native <dialog> element:
// focus trap, Esc to close and the top layer come for free.
import { useEffect, useRef, type ReactNode } from "react";
import { IconButton } from "./ui";
import { t } from "../i18n";

function useNativeDialog(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDialogElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      d.showModal();
    } else if (!open && d.open) d.close();
  }, [open]);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const onCancel = (e: Event) => {
      e.preventDefault();
      closeRef.current();
    };
    d.addEventListener("cancel", onCancel);
    return () => d.removeEventListener("cancel", onCancel);
  }, []);
  return ref;
}

export function Modal({
  open,
  onClose,
  title,
  icon,
  children,
  footer,
  wide,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  icon?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const ref = useNativeDialog(open, onClose);
  return (
    <dialog
      ref={ref}
      className={wide ? "modal wide" : "modal"}
      aria-labelledby="modal-title"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {open && (
        <>
          <div className="modal-h">
            {icon}
            <h2 id="modal-title" className="grow">
              {title}
            </h2>
            <IconButton icon="x" label={t("Zoumaachen")} onClick={onClose} />
          </div>
          <div className="modal-b">{children}</div>
          {footer && <div className="modal-f">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  badges,
  children,
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  badges?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const ref = useNativeDialog(open, onClose);
  return (
    <dialog
      ref={ref}
      className="drawer"
      aria-labelledby="drawer-title"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {open && (
        <>
          <div className="drawer-h">
            <div className="grow" style={{ display: "grid", gap: 6 }}>
              <h2 id="drawer-title">{title}</h2>
              {subtitle && <div className="mute">{subtitle}</div>}
              {badges && <div className="row wrap">{badges}</div>}
            </div>
            <IconButton icon="x" label={t("Zoumaachen (Esc)")} onClick={onClose} />
          </div>
          <div className="drawer-b">{children}</div>
          {footer && <div className="drawer-f">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

/** Simple yes/no confirmation. */
export function Confirm({
  open,
  onClose,
  onConfirm,
  title,
  children,
  confirmLabel,
  danger,
  busy,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: ReactNode;
  children?: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} autoFocus>
            {t("Ofbriechen")}
          </button>
          <button type="button" className={danger ? "btn danger" : "btn primary"} onClick={onConfirm} disabled={busy}>
            {busy && <span className="spinner" aria-hidden />}
            {confirmLabel}
          </button>
        </>
      }
    >
      {children}
    </Modal>
  );
}
