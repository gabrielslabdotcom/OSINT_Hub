import type { RunSummary } from "../types";

export function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

export function runLabel(run: Pick<RunSummary, "run_id" | "domain" | "target_label">): string {
  return run.target_label ?? run.domain ?? run.run_id;
}

export const MODE_LABEL: Record<string, string> = {
  domain: "Domain",
  people: "People",
  both: "Domain and people",
  email: "Email",
};

export function modeLabel(mode: string | null | undefined): string {
  return MODE_LABEL[mode ?? "domain"] ?? String(mode);
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Date-only values, and timestamps with no zone (crt.sh sends UTC without one). */
export function formatDate(value: string | null | undefined): string {
  if (!value) return "";
  const date = parseUtc(value);
  if (!date) return value;
  return date.toLocaleDateString(undefined, { dateStyle: "medium", timeZone: "UTC" });
}

export function parseUtc(value: string): Date | null {
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) || !value.includes("T");
  const date = new Date(hasZone ? value : `${value}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return "";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  return `${Math.floor(seconds / 60)}m ${String(Math.floor(seconds % 60)).padStart(2, "0")}s`;
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count.toLocaleString()} ${count === 1 ? one : many}`;
}

/** Only https links from collectors are safe to make clickable. */
export function httpsUrl(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}
