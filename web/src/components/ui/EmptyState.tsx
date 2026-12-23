import type { ReactNode } from "react";

export function EmptyState({ title, body, action }: { title: string; body: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-5 py-6">
      <p className="font-medium">{title}</p>
      <div className="mt-1 max-w-[70ch] text-fg-3">{body}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Notice({ tone, children }: { tone: "critical" | "warning" | "neutral"; children: ReactNode }) {
  const color =
    tone === "critical"
      ? "border-critical/30 bg-critical/8 text-critical"
      : tone === "warning"
        ? "border-warning/30 bg-warning/8 text-warning"
        : "border-line bg-raised text-fg-2";
  return (
    <div role={tone === "critical" ? "alert" : "status"} className={`rounded-md border px-3 py-2 ${color}`}>
      {children}
    </div>
  );
}
