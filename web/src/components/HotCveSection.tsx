import { formatDate } from "../lib/format";
import { isConfirmed } from "../lib/risks";
import type { HotCveMatch } from "../types";
import { Ioc } from "./Ioc";
import { Badge } from "./ui/Badge";
import { Card, Section } from "./ui/Card";
import { EmptyState } from "./ui/EmptyState";

export function HotCveSection({ matches, shodanSkipped }: { matches: HotCveMatch[]; shodanSkipped?: boolean }) {
  if (matches.length === 0) {
    return (
      <EmptyState
        title="No known-exploited CVEs matched"
        body={
          shodanSkipped
            ? "Matching needs internet-facing service data. Set SHODAN_API_KEY in .env and run again."
            : "Nothing in the CISA catalog overlaps with the services attributed to this target. Shodan may also have returned no services."
        }
      />
    );
  }
  const sorted = [...matches].sort((a, b) => Number(isConfirmed(b)) - Number(isConfirmed(a)));
  return (
    <Section
      title="Known-exploited CVEs"
      count={matches.length}
      description="Confirmed means Shodan tagged the CVE on an attributed host. Suspected is a product match only. Check the version and patch status of both."
    >
      <Card className="divide-y divide-line">
        {sorted.map((hit) => (
          <CveRow key={`${hit.entity_id}:${hit.matched_service}`} hit={hit} />
        ))}
      </Card>
    </Section>
  );
}

function CveRow({ hit }: { hit: HotCveMatch }) {
  const confirmed = isConfirmed(hit);
  return (
    <article className="py-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Badge tone={confirmed ? "critical" : "warning"}>{confirmed ? "Confirmed" : "Suspected"}</Badge>
        <Ioc value={hit.cve_id} />
        <span className="text-fg-2">{[...new Set([hit.vendor, hit.product])].filter(Boolean).join(" ") || "Unknown product"}</span>
      </div>
      {hit.name && <p className="mt-2 font-medium">{hit.name}</p>}
      <p className="mt-1 text-fg-3">
        Matched on <span className="font-mono text-[0.8125rem] text-fg-2">{hit.matched_service}</span>
        {hit.date_added && `. Listed by CISA ${formatDate(hit.date_added)}`}
      </p>
      {hit.evidence && <p className="mt-1 break-words text-fg-3">{hit.evidence}</p>}
      {hit.required_action && <p className="mt-2 max-w-[80ch] text-fg-2">CISA action: {hit.required_action}</p>}
    </article>
  );
}
