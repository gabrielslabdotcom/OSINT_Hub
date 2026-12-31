import type { ReactNode } from "react";

export function EmptyState({ title, body, action }: { title: string; body: ReactNode; action?: ReactNode }) {
  return (
    <div className="border-l-2 border-line-strong py-1 pl-5">
      <p className="type-heading">{title}</p>
      <div className="mt-1 max-w-[70ch] text-fg-3">{body}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Notice({ tone, children }: { tone: "critical" | "warning" | "neutral"; children: ReactNode }) {
  const color =
    tone === "critical"
      ? "border-critical text-critical"
      : tone === "warning"
        ? "border-warning text-warning"
        : "border-amber text-fg";
  return (
    <div role={tone === "critical" ? "alert" : "status"} className={`border-l-[3px] bg-surface px-4 py-2.5 ${color}`}>
      {children}
    </div>
  );
}
