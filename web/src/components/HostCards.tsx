import { formatDate } from "../lib/format";
import { isAttributed } from "../lib/risks";
import type { Host } from "../types";
import { Ioc } from "./Ioc";
import { Badge } from "./ui/Badge";
import { Card, Section } from "./ui/Card";
import { EmptyState } from "./ui/EmptyState";

export function HostCards({ hosts, skipped, hotCveIds }: { hosts: Host[]; skipped?: boolean; hotCveIds: string[] }) {
  const attributed = hosts.filter(isAttributed);
  const shared = hosts.filter((host) => !isAttributed(host));
  const known = new Set(hotCveIds.map((cve) => cve.toUpperCase()));

  return (
    <div className="space-y-6">
      {attributed.length === 0 ? (
        <EmptyState
          title="No internet-facing services"
          body={
            skipped
              ? "Shodan was skipped. Add SHODAN_API_KEY to .env and run again."
              : shared.length
                ? "The resolved addresses look shared or belong to a CDN, so their services were not attributed to this target."
                : "Shodan returned no hosts for the resolved addresses."
          }
        />
      ) : (
        <Section title="Internet-facing services" count={attributed.reduce((sum, host) => sum + host.services.length, 0)}>
          <div className="space-y-3">
            {attributed.map((host) => (
              <HostCard key={host.entity_id} host={host} known={known} />
            ))}
          </div>
        </Section>
      )}
      {shared.length > 0 && <SharedAddresses hosts={shared} />}
    </div>
  );
}

function HostCard({ host, known }: { host: Host; known: Set<string> }) {
  const vulns = [...(host.vulns ?? [])].sort(
    (a, b) => Number(known.has(b.toUpperCase())) - Number(known.has(a.toUpperCase())),
  );
  return (
    <Card>
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b border-line px-4 py-3">
        <Ioc value={host.ip} className="font-medium" />
        <span className="text-fg-3">
          {[host.org, host.asn, host.last_update && `seen ${formatDate(host.last_update)}`].filter(Boolean).join(", ")}
        </span>
        <span className="flex flex-wrap gap-1.5">
          {(host.tags ?? []).map((tag) => (
            <Badge key={tag}>{tag}</Badge>
          ))}
        </span>
      </div>
      {host.hostnames.length > 0 && (
        <p className="flex flex-wrap gap-x-4 gap-y-1 px-4 pt-3 text-fg-2">
          {host.hostnames.map((name) => (
            <Ioc key={name} value={name} />
          ))}
        </p>
      )}
      <ul className="divide-y divide-line px-4 py-1">
        {host.services.map((service) => (
          <li key={service.entity_id} className="flex flex-wrap gap-x-4 gap-y-1 py-2.5">
            <span className="w-28 shrink-0 font-mono text-[0.8125rem]">
              {service.port}/{service.service || service.transport || "unknown"}
            </span>
            <span className="min-w-0 flex-1 basis-60 break-words text-fg-2">
              {service.http_title ||
                [service.product, service.version].filter(Boolean).join(" ") ||
                service.banner?.slice(0, 200) ||
                "No title or banner"}
            </span>
            {service.ssl_expired && <Badge tone="warning">Expired certificate</Badge>}
            {service.ssl_self_signed && <Badge>Self-signed</Badge>}
          </li>
        ))}
      </ul>
      {vulns.length > 0 && (
        <div className="border-t border-line px-4 py-3">
          <p className="mb-2 text-fg-3">CVEs tagged by Shodan. Known-exploited ones are red.</p>
          <div className="flex flex-wrap gap-1.5">
            {vulns.map((cve) => (
              <Badge
                key={cve}
                mono
                tone={known.has(cve.toUpperCase()) ? "critical" : "neutral"}
                title={known.has(cve.toUpperCase()) ? "Known exploited, listed by CISA" : undefined}
              >
                {cve}
              </Badge>
            ))}
          </div>
        </div>
      )}
    </Card>
  );
}

function SharedAddresses({ hosts }: { hosts: Host[] }) {
  return (
    <Section
      title="Shared and CDN addresses"
      count={hosts.length}
      description="DNS points here, but the services belong to other tenants or could not be attributed."
    >
      <Card>
        <ul className="divide-y divide-line">
          {hosts.map((host) => (
            <li key={host.entity_id} className="flex flex-wrap gap-x-4 px-4 py-2">
              <Ioc value={host.ip} />
              <span className="text-fg-3">{[host.org || "Unknown network", host.asn].filter(Boolean).join(", ")}</span>
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  );
}
