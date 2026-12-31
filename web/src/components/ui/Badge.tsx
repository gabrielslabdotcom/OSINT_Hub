import type { ReactNode } from "react";

export type Tone = "neutral" | "critical" | "warning" | "ok" | "accent";

const TEXT: Record<Tone, string> = {
  neutral: "text-fg-2",
  critical: "text-critical",
  warning: "text-warning",
  ok: "text-ok",
  accent: "text-accent",
};

/** Each tone has its own shape, so it reads without color. */
const MARK: Record<Tone, ReactNode> = {
  critical: <path d="M5 0 10 5 5 10 0 5Z" fill="currentColor" />,
  warning: <path d="M5 1 9 5 5 9 1 5Z" fill="none" stroke="currentColor" strokeWidth="1.5" />,
  ok: <circle cx="5" cy="5" r="4" fill="currentColor" />,
  accent: <circle cx="5" cy="5" r="4" fill="currentColor" />,
  neutral: <circle cx="5" cy="5" r="3.25" fill="none" stroke="currentColor" strokeWidth="1.5" />,
};

export function Badge({
  tone = "neutral",
  mono = false,
  title,
  children,
}: {
  tone?: Tone;
  /** For values such as ports and CVE IDs: outlined, with no mark. */
  mono?: boolean;
  title?: string;
  children: ReactNode;
}) {
  if (mono) {
    return (
      <span
        title={title}
        className={`inline-block max-w-full break-all border px-1.5 py-px font-mono text-[0.8125rem] ${
          tone === "neutral" ? "border-line" : "border-current"
        } ${TEXT[tone]}`}
      >
        {children}
      </span>
    );
  }
  return (
    <span title={title} className={`inline-flex max-w-full items-baseline gap-1.5 font-semibold ${TEXT[tone]}`}>
      <svg viewBox="0 0 10 10" className="size-2.5 shrink-0" aria-hidden>
        {MARK[tone]}
      </svg>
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
