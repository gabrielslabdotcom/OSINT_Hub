import type { ReactNode } from "react";

export type Tone = "neutral" | "critical" | "warning" | "ok" | "accent";

const TONES: Record<Tone, string> = {
  neutral: "bg-hover text-fg-2",
  critical: "bg-critical/12 text-critical",
  warning: "bg-warning/12 text-warning",
  ok: "bg-ok/12 text-ok",
  accent: "bg-accent/12 text-accent",
};

export function Badge({
  tone = "neutral",
  mono = false,
  title,
  children,
}: {
  tone?: Tone;
  mono?: boolean;
  title?: string;
  children: ReactNode;
}) {
  return (
    <span
      title={title}
      className={`inline-flex max-w-full items-center gap-1 rounded px-1.5 py-0.5 text-xs ${mono ? "break-all font-mono" : "font-medium"} ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}

/** Tone for the high / medium / low levels used by analysis output. */
export function levelTone(level: string | undefined): Tone {
  const value = level?.toLowerCase();
  if (value === "high" || value === "critical") return "critical";
  if (value === "medium") return "warning";
  return "neutral";
}
