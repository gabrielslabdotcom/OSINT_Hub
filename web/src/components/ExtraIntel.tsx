import { formatDate, httpsUrl } from "../lib/format";
import type { BreachRecord, EmailRecord, IpIntel, LeakRecord, UrlScanRecord, VtDomain } from "../types";
import { Ioc } from "./Ioc";
import { Badge } from "./ui/Badge";
import { Card, Section } from "./ui/Card";
import { DataTable } from "./ui/DataTable";

export function VirusTotalSummary({ vt }: { vt: VtDomain }) {
  return (
    <Section title="VirusTotal">
      <Card className="py-4">
        <dl className="flex flex-wrap gap-x-8 gap-y-3">
          <Verdict label="Malicious" value={vt.malicious} className={vt.malicious ? "text-critical" : ""} />
          <Verdict label="Suspicious" value={vt.suspicious} className={vt.suspicious ? "text-warning" : ""} />
          <Verdict label="Harmless" value={vt.harmless} />
          <Verdict label="Undetected" value={vt.undetected} />
        </dl>
        {vt.categories.length > 0 && <p className="mt-3 text-fg-2">Categories: {vt.categories.join(", ")}</p>}
      </Card>
    </Section>
  );
}

function Verdict({ label, value, className = "" }: { label: string; value: number; className?: string }) {
  return (
    <div>
      <dt className="text-fg-3">{label}</dt>
      <dd className={`text-lg font-semibold tabular-nums ${className}`}>{value}</dd>
    </div>
  );
}

export function IpIntelTable({ rows }: { rows: IpIntel[] }) {
  return (
    <Section title="IP reputation">
      <DataTable
        label="IP reputation"
        rows={rows}
        rowKey={(row) => row.entity_id}
        columns={[
          { id: "ip", header: "Address", sort: (row) => row.ip, cell: (row) => <Ioc value={row.ip} />, className: "min-w-40" },
          { id: "org", header: "Network", sort: (row) => row.org ?? "", cell: (row) => [row.org, row.asn].filter(Boolean).join(", ") || <Unknown /> },
          {
            id: "gn",
            header: "GreyNoise",
            sort: (row) => row.greynoise_classification ?? "",
            cell: (row) =>
              row.greynoise_classification ? (
                <Badge tone={row.greynoise_classification === "malicious" ? "critical" : "neutral"}>
                  {row.greynoise_classification}
                </Badge>
              ) : (
                <Unknown />
              ),
          },
          {
            id: "abuse",
            header: "Abuse score",
            sort: (row) => row.abuse_score ?? -1,
            className: "tabular-nums",
            cell: (row) => row.abuse_score ?? <Unknown />,
          },
        ]}
      />
    </Section>
  );
}

function Unknown() {
  return <span className="text-fg-3">No data</span>;
}

export function UrlScanTable({ rows }: { rows: UrlScanRecord[] }) {
  return (
    <Section title="URLScan" count={rows.length}>
      <DataTable
        label="URLScan results"
        rows={rows}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        columns={[
          { id: "url", header: "URL", sort: (row) => row.url, cell: (row) => <Ioc value={row.url} />, className: "min-w-56" },
          { id: "title", header: "Page title", sort: (row) => row.title ?? "", cell: (row) => row.title },
          {
            id: "scan",
            header: "Scan",
            cell: (row) => {
              const href = httpsUrl(row.scan_url);
              return href ? (
                <a href={href} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                  Open scan
                </a>
              ) : null;
            },
          },
        ]}
      />
    </Section>
  );
}

export function LeakTable({ rows }: { rows: LeakRecord[] }) {
  return (
    <Section title="LeakIX events" count={rows.length} description="Event details only. Leaked contents are never stored.">
      <DataTable
        label="LeakIX events"
        rows={rows}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        columns={[
          {
            id: "host",
            header: "Service",
            sort: (row) => row.hostname || row.ip || "",
            cell: (row) => <Ioc value={`${row.hostname || row.ip || "unknown"}${row.port ? `:${row.port}` : ""}`} />,
            className: "min-w-48",
          },
          { id: "kind", header: "Kind", sort: (row) => row.kind ?? "", cell: (row) => row.kind },
          { id: "event", header: "Event", sort: (row) => row.plugin || row.event || "", cell: (row) => row.plugin || row.event },
        ]}
      />
    </Section>
  );
}

export function MailboxTable({ rows }: { rows: EmailRecord[] }) {
  return (
    <Section title="Mailboxes" count={rows.length} description={`${rows.filter((row) => row.phone).length} include a phone number.`}>
      <DataTable
        label="Mailboxes"
        rows={rows}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        filterText={(row) => Object.values(row).join(" ")}
        filterPlaceholder="Filter by name, address, or role"
        columns={[
          { id: "email", header: "Address", sort: (row) => row.email, cell: (row) => <Ioc value={row.email} />, className: "min-w-48" },
          {
            id: "name",
            header: "Name",
            sort: (row) => `${row.last_name ?? ""} ${row.first_name ?? ""}`,
            cell: (row) => [row.first_name, row.last_name].filter(Boolean).join(" "),
          },
          {
            id: "role",
            header: "Role",
            sort: (row) => row.position ?? "",
            cell: (row) => [row.position, row.department, row.seniority].filter(Boolean).join(", "),
          },
          { id: "phone", header: "Phone", cell: (row) => (row.phone ? <Ioc value={row.phone} /> : null) },
          { id: "source", header: "Source", sort: (row) => row.source ?? "", cell: (row) => row.source },
        ]}
      />
    </Section>
  );
}

export function BreachTable({ rows }: { rows: BreachRecord[] }) {
  return (
    <Section title="Breaches" count={rows.length} description="Known breaches that include a collected address, from Have I Been Pwned.">
      <DataTable
        label="Breaches"
        rows={rows}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        columns={[
          { id: "email", header: "Address", sort: (row) => row.email, cell: (row) => <Ioc value={row.email} />, className: "min-w-48" },
          { id: "breach", header: "Breach", sort: (row) => row.name, cell: (row) => row.name },
          { id: "date", header: "Date", sort: (row) => row.breach_date ?? "", cell: (row) => formatDate(row.breach_date) },
        ]}
      />
    </Section>
  );
}
