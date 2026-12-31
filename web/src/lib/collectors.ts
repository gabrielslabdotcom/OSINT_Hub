import type { CollectorName, CollectorState, InvestigationMode, JobEvent } from "../types";

export const COLLECTOR_LABEL: Record<CollectorName, string> = {
  dns: "DNS",
  crtsh: "crt.sh",
  rdap: "RDAP",
  mail_auth: "Mail authentication",
  securitytrails: "SecurityTrails",
  pdcp: "PDCP / Chaos",
  virustotal: "VirusTotal",
  censys: "Censys",
  shodan: "Shodan",
  github: "GitHub",
  leakix: "LeakIX",
  urlscan: "URLScan",
  urlscan_submit: "URLScan submission",
  virustotal_urls: "VirusTotal URLs",
  kev: "CISA KEV",
  ipinfo: "IPinfo",
  greynoise: "GreyNoise",
  abuseipdb: "AbuseIPDB",
  hunter: "Hunter",
  tomba: "Tomba",
  phone_enrich: "Phone enrichment",
  hibp: "Have I Been Pwned",
  user_scanner: "User Scanner",
};

export function collectorLabel(name: string): string {
  return COLLECTOR_LABEL[name as CollectorName] ?? name;
}

/** KEV reports the size of the CISA catalog, which is not a number of findings. */
export function recordsLabel(name: string, records: number | null | undefined): string {
  if (records == null) return "";
  return name === "kev" ? `${records.toLocaleString()} in catalog` : records.toLocaleString();
}

type Group = { label: string; names: CollectorName[] };

export const SOURCE_GROUPS: Group[] = [
  { label: "Discovery", names: ["dns", "crtsh", "rdap", "mail_auth", "securitytrails", "pdcp", "virustotal"] },
  { label: "Exposure", names: ["shodan", "censys", "github", "leakix", "urlscan", "urlscan_submit", "virustotal_urls", "kev"] },
  { label: "IP reputation", names: ["ipinfo", "greynoise", "abuseipdb"] },
  { label: "People", names: ["hunter", "tomba", "phone_enrich", "hibp", "user_scanner"] },
];

export const NOT_USED: Record<InvestigationMode, CollectorName[]> = {
  domain: ["user_scanner", "urlscan_submit", "virustotal_urls"],
  both: ["urlscan_submit", "virustotal_urls"],
  email: ["github", "censys", "hunter", "tomba", "phone_enrich", "hibp", "user_scanner"],
  people: [...SOURCE_GROUPS[0].names, ...SOURCE_GROUPS[1].names, ...SOURCE_GROUPS[2].names],
};

export type CollectorProgress = {
  state: CollectorState;
  records?: number | null;
  duration?: number | null;
  error?: string | null;
};

export function progressFromEvents(events: JobEvent[]): Map<string, CollectorProgress> {
  const progress = new Map<string, CollectorProgress>();
  for (const event of events) {
    if (!event.collector) continue;
    if (event.status === "running") {
      progress.set(event.collector, { state: "running" });
    } else if (event.status === "ok" || event.status === "skipped" || event.status === "error") {
      progress.set(event.collector, {
        state: event.status,
        records: event.records,
        duration: event.duration_ms,
        error: event.error,
      });
    }
  }
  return progress;
}

/** Collectors expected for a mode, plus any others that reported anyway. */
export function groupsFor(mode: InvestigationMode, progress: Map<string, CollectorProgress>): Group[] {
  const unused = new Set(NOT_USED[mode] ?? []);
  return SOURCE_GROUPS.map((group) => ({
    ...group,
    names: group.names.filter((name) => !unused.has(name) || progress.has(name)),
  })).filter((group) => group.names.length > 0);
}
