import type { DossierData } from "../hooks/useDossier";
import type { Bundle, Certificate, Host, HotCveMatch, RunSummary } from "../types";
import type { Tone } from "../components/ui/Badge";
import { formatDate, plural } from "./format";

export type Risk = { id: string; level: string; tone: Tone; title: string; detail: string; tab: string };

export function isConfirmed(hit: HotCveMatch): boolean {
  return (hit.confidence ?? (hit.source === "shodan" ? "confirmed" : "suspected")) === "confirmed";
}

export function isAttributed(host: Host): boolean {
  return (host.in_scope ?? true) && host.services.length > 0;
}

export function addressesIn(bundle: Bundle): string[] {
  const dns = bundle.dns_records.filter((row) => row.rtype === "A" || row.rtype === "AAAA").map((row) => row.value);
  return [...new Set([...dns, ...bundle.hosts.map((host) => host.ip)])];
}

/** Older runs never looked up _dmarc, so a missing record there means nothing. */
export function dmarcWasChecked(run: RunSummary): boolean {
  return run.collectors.some((row) => row.name === "mail_auth" && row.status === "ok");
}

export function isExpired(cert: Certificate, expiry: Date | null, now: number): boolean {
  return Boolean(cert.not_after && expiry && expiry.getTime() < now);
}

/** Findings worth reading first, strongest evidence first. */
export function topRisks({ run, bundle, phase2 }: DossierData): Risk[] {
  if (!bundle) return [];
  const risks: Risk[] = [];
  const hot = bundle.hot_cves ?? [];

  const cveRisk = (hit: HotCveMatch, confirmed: boolean): Risk => ({
    id: `${hit.entity_id}:${hit.matched_service}`,
    level: confirmed ? "Confirmed" : "Suspected",
    tone: confirmed ? "critical" : "warning",
    title: `${hit.cve_id} ${confirmed ? "on" : "may affect"} ${hit.matched_service}`,
    detail: confirmed
      ? `${hit.name || hit.product}. Listed by CISA as known exploited ${formatDate(hit.date_added)}.`
      : `${hit.name || hit.product}. Product match only, so check the version.`,
    tab: "exposure",
  });

  risks.push(...hot.filter(isConfirmed).map((hit) => cveRisk(hit, true)));

  const leaks = bundle.leaks ?? [];
  if (leaks.length > 0) {
    const places = [...new Set(leaks.map((row) => row.hostname || row.ip).filter(Boolean))];
    risks.push({
      id: "leaks",
      level: "Reported",
      tone: "critical",
      title: `${plural(leaks.length, "LeakIX event")} for this target`,
      detail: `${places.slice(0, 3).join(", ")}${places.length > 3 ? `, and ${places.length - 3} more` : ""}`,
      tab: "exposure",
    });
  }

  const mail = phase2?.mail_posture;
  if (mail?.spoofable && run.mode !== "people" && dmarcWasChecked(run)) {
    risks.push({
      id: "dmarc",
      level: "Observed",
      tone: "warning",
      title: mail.dmarc_policy === "missing" ? "No DMARC record found" : "DMARC does not reject spoofed mail",
      detail: `Policy: ${mail.dmarc_policy}. Receivers are not told to block forged mail from this domain.`,
      tab: "worklist",
    });
  }

  for (const host of bundle.hosts.filter(isAttributed)) {
    for (const service of host.services.filter((row) => row.ssl_expired)) {
      risks.push({
        id: `tls:${service.entity_id}`,
        level: "Observed",
        tone: "warning",
        title: `Expired TLS certificate on ${host.ip}:${service.port}`,
        detail: service.hostnames.join(", ") || service.http_title || service.service,
        tab: "exposure",
      });
    }
  }

  risks.push(...hot.filter((hit) => !isConfirmed(hit)).map((hit) => cveRisk(hit, false)));
  return risks;
}
