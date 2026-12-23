import { useEffect, useRef, type ReactNode } from "react";

/** Native modal dialog: the browser handles focus, Escape, and the inert page. */
export function Modal({
  open,
  onClose,
  label,
  className = "",
  children,
}: {
  open: boolean;
  onClose: () => void;
  label: string;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      aria-label={label}
      onClose={onClose}
      onClick={(event) => {
        if (event.target === ref.current) ref.current?.close();
      }}
      className={`w-[calc(100%-2rem)] overflow-hidden rounded-xl border border-line-strong bg-surface p-0 shadow-2xl ${className}`}
    >
      {open && children}
    </dialog>
  );
}
