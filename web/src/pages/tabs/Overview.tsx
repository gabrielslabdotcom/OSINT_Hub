import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { CircleAlert, CircleCheck, CircleMinus } from "lucide-react";
import { AuthBadges } from "../../components/EmailIntel";
import { SourceChart } from "../../components/SourceChart";
import { Badge } from "../../components/ui/Badge";
import { Card, Section } from "../../components/ui/Card";
import { EmptyState } from "../../components/ui/EmptyState";
import { StatRow, type Stat } from "../../components/ui/StatTile";
import type { DossierData } from "../../hooks/useDossier";
import { collectorLabel, recordsLabel } from "../../lib/collectors";
import { formatDuration } from "../../lib/format";
import { addressesIn, dmarcWasChecked, isAttributed, isConfirmed, topRisks } from "../../lib/risks";
import type { Bundle, CollectorStatus, RunSummary } from "../../types";

const RISKS_SHOWN = 8;

function statsFor(run: RunSummary, bundle: Bundle, base: string): Stat[] {
  const hot = (bundle.hot_cves ?? []).filter(isConfirmed).length;
  const services = bundle.hosts.filter(isAttributed).reduce((sum, host) => sum + host.services.length, 0);
  const leads = (bundle.profile_findings ?? []).filter((row) => row.status === "found").length;
  const incident = bundle.email_incident;

  const hostnames: Stat = { label: "Hostnames", value: bundle.discovered_hostnames.length, to: `${base}/surface` };
  const addresses: Stat = { label: "IP addresses", value: addressesIn(bundle).length, to: `${base}/surface` };
  const exposed: Stat = { label: "Exposed services", value: services, to: `${base}/exposure` };
  const kev: Stat = { label: "Confirmed KEV", value: hot, to: `${base}/exposure`, tone: "critical" };
  const mailboxes: Stat = { label: "Mailboxes", value: bundle.emails?.length ?? 0, to: `${base}/people` };
  const breaches: Stat = { label: "Breaches", value: bundle.breaches?.length ?? 0, to: `${base}/people`, tone: "warning" };

  if (run.mode === "people") {
    return [{ label: "Accounts found", value: leads, to: `${base}/people` }, mailboxes, breaches];
  }
  if (incident) {
    return [
      { label: "Links", value: incident.urls?.length ?? 0, to: `${base}/email` },
      { label: "Sending addresses", value: incident.sending_ips?.length ?? 0, to: `${base}/email` },
      hostnames,
      addresses,
      exposed,
      kev,
    ];
  }
  return [
    hostnames,
    addresses,
    exposed,
    kev,
    { label: "Leak events", value: bundle.leaks?.length ?? 0, to: `${base}/exposure`, tone: "critical" },
    run.mode === "both" ? { label: "Accounts found", value: leads, to: `${base}/people` } : mailboxes,
  ];
}

export function Overview({ data, base }: { data: DossierData; base: string }) {
  const { run, bundle, phase2 } = data;
  if (!bundle) {
    return (
      <div className="space-y-12">
        <EmptyState
          title="No evidence was saved"
          body={data.errors.bundle ?? "This run stopped before it wrote its evidence. The source list shows how far it got."}
        />
        <CollectorHealth rows={run.collectors} />
      </div>
    );
  }

  const risks = topRisks(data);
  const mail = run.mode === "people" ? null : phase2?.mail_posture;
  const checked = dmarcWasChecked(run);
  const incident = bundle.email_incident;

  return (
    <div className="space-y-12">
      <StatRow stats={statsFor(run, bundle, base)} />
      <div className="grid items-start gap-x-12 gap-y-12 xl:grid-cols-[minmax(0,1fr)_19rem]">
        <div className="min-w-0 space-y-12">
          <Section title="Top risks" count={risks.length || undefined}>
            {risks.length === 0 ? (
              <EmptyState
                title="No priority findings"
                body="Nothing collected matched the rules used here: known-exploited CVEs, leak events, weak DMARC, or expired TLS. That does not prove the target is safe, especially if sources were skipped."
              />
            ) : (
              <Card>
                <ul className="divide-y divide-line">
                  {risks.slice(0, RISKS_SHOWN).map((risk) => (
                    <li key={risk.id} className="relative flex gap-4 py-4 transition-colors has-[a:hover]:text-accent">
                      <span className="w-26 shrink-0">
                        <Badge tone={risk.tone}>{risk.level}</Badge>
                      </span>
                      <div className="min-w-0 break-words">
                        <Link
                          to={`${base}/${risk.tab}`}
                          className="font-medium after:absolute after:inset-0 -outline-offset-2"
                        >
                          {risk.title}
                        </Link>
                        <p className="mt-0.5 text-fg-3">{risk.detail}</p>
                      </div>
                    </li>
                  ))}
                </ul>
                {risks.length > RISKS_SHOWN && (
                  <p className="border-t border-line py-3">
                    <Link to={`${base}/exposure`} className="text-accent hover:underline">
                      See {risks.length - RISKS_SHOWN} more in Exposure
                    </Link>
                  </p>
                )}
              </Card>
            )}
          </Section>

          {incident && (
            <Section title="Message">
              <Card className="space-y-3 py-4">
                <p className="font-medium">{incident.subject || "No subject"}</p>
                <p className="break-words text-fg-2">
                  {[incident.from_display, incident.from_address].filter(Boolean).join(", ") || "No sender"}
                </p>
                <AuthBadges auth={incident.auth_results} />
              </Card>
            </Section>
          )}

          {mail && (
            <Section title="Mail protection">
              <Card>
                <dl className="divide-y divide-line">
                  <Row label="SPF">
                    <Badge tone={mail.spf ? "ok" : "warning"}>{mail.spf ? "Present" : "Not found"}</Badge>
                  </Row>
                  <Row label="DMARC">
                    {!checked && mail.dmarc_policy === "missing" ? (
                      <span className="text-fg-3">Not checked in this run</span>
                    ) : (
                      <Badge tone={mail.spoofable ? "warning" : "ok"}>
                        {mail.dmarc_policy === "missing" ? "Not found" : `Policy: ${mail.dmarc_policy}`}
                      </Badge>
                    )}
                  </Row>
                  {mail.providers.length > 0 && (
                    <Row label="Allowed senders">
                      <span className="break-words text-fg-2">{mail.providers.join(", ")}</span>
                    </Row>
                  )}
                </dl>
              </Card>
            </Section>
          )}
        </div>
        <CollectorHealth rows={run.collectors} />
      </div>
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-3 py-2.5">
      <dt className="text-fg-3">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const HEALTH = {
  error: { icon: CircleAlert, tone: "text-critical", order: 0, word: "Failed" },
  ok: { icon: CircleCheck, tone: "text-ok", order: 1, word: "Succeeded" },
  skipped: { icon: CircleMinus, tone: "text-fg-3", order: 2, word: "Skipped" },
} as const;

function CollectorHealth({ rows }: { rows: CollectorStatus[] }) {
  const sorted = [...rows].sort((a, b) => HEALTH[a.status].order - HEALTH[b.status].order);
  const ok = rows.filter((row) => row.status === "ok").length;
  const byName = new Map(rows.map((row) => [row.name as string, row]));
  return (
    <Section title="Sources">
      <SourceChart
        labels={false}
        className="mx-auto mb-5 w-full max-w-72"
        state={(name) => {
          const row = byName.get(name);
          return !row ? "unused" : row.status === "ok" ? "done" : row.status === "error" ? "failed" : "off";
        }}
        found={(name) => name !== "kev" && Boolean(byName.get(name)?.records)}
      />
      <Card>
        <p className="border-b border-line py-2.5 text-fg-3">
          {ok} of {rows.length} returned successfully
        </p>
        <ul className="divide-y divide-line">
          {sorted.map((row) => {
            const { icon: Icon, tone, word } = HEALTH[row.status];
            return (
              <li key={row.name} className="flex gap-2.5 py-2">
                <Icon className={`mt-0.5 size-4 shrink-0 ${tone}`} aria-hidden />
                <span className="sr-only">{word}:</span>
                <div className="min-w-0 flex-1">
                  <div className="flex justify-between gap-3">
                    <span className={row.status === "skipped" ? "text-fg-3" : ""}>{collectorLabel(row.name)}</span>
                    <span className="shrink-0 tabular-nums text-fg-3" title={formatDuration(row.duration_ms)}>
                      {row.status === "ok" ? recordsLabel(row.name, row.records) : word}
                    </span>
                  </div>
                  {row.status !== "ok" && row.error && (
                    <p className={`line-clamp-3 break-words text-xs ${row.status === "error" ? "text-critical" : "text-fg-3"}`} title={row.error}>
                      {row.error}
                    </p>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </Card>
    </Section>
  );
}
