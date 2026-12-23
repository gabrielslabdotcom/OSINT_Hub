import { useMemo } from "react";
import { formatDate, parseUtc } from "../lib/format";
import { isExpired } from "../lib/risks";
import type { Certificate } from "../types";
import { Ioc } from "./Ioc";
import { Badge } from "./ui/Badge";
import { Section } from "./ui/Card";
import { DataTable, type Column } from "./ui/DataTable";
import { EmptyState } from "./ui/EmptyState";

type Row = { cert: Certificate; expiry: Date | null; expired: boolean };

const COLUMNS: Column<Row>[] = [
  { id: "name", header: "Common name", sort: (row) => row.cert.common_name, cell: (row) => <Ioc value={row.cert.common_name} />, className: "min-w-48" },
  {
    id: "issuer",
    header: "Issuer",
    sort: (row) => issuerName(row.cert.issuer),
    cell: (row) => <span title={row.cert.issuer} className="text-fg-2">{issuerName(row.cert.issuer)}</span>,
  },
  {
    id: "expires",
    header: "Expires",
    sort: (row) => row.expiry?.getTime() ?? 0,
    className: "whitespace-nowrap",
    cell: (row) => (
      <span className="inline-flex items-center gap-2 tabular-nums">
        {formatDate(row.cert.not_after)}
        {row.expired && <Badge>Expired</Badge>}
      </span>
    ),
  },
];

function issuerName(issuer: string): string {
  return /(?:^|,\s*)O="?([^",]+)/.exec(issuer)?.[1] ?? issuer;
}

export function CertTimeline({ certs }: { certs: Certificate[] }) {
  const rows = useMemo(() => {
    const now = Date.now();
    return certs
      .map((cert): Row => {
        const expiry = parseUtc(cert.not_after);
        return { cert, expiry, expired: isExpired(cert, expiry, now) };
      })
      .sort((a, b) => (b.expiry?.getTime() ?? 0) - (a.expiry?.getTime() ?? 0));
  }, [certs]);

  if (certs.length === 0) {
    return (
      <EmptyState
        title="No certificates"
        body="crt.sh returned no certificates in scope, or its public API limited the request."
      />
    );
  }
  return (
    <Section
      title="Certificates"
      description="From certificate transparency logs. Expired entries are normal history, not proof that a live service is using one."
    >
      <DataTable
        label="Certificates"
        rows={rows}
        columns={COLUMNS}
        rowKey={(row, index) => `${row.cert.entity_id}-${index}`}
        filterText={(row) => [row.cert.common_name, row.cert.issuer, ...(row.cert.names ?? [])].join(" ")}
        filterPlaceholder="Filter by name or issuer"
      />
    </Section>
  );
}
