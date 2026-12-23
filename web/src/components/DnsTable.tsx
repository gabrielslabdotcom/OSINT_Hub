import type { DnsRecord } from "../types";
import { Ioc } from "./Ioc";
import { Section } from "./ui/Card";
import { DataTable, type Column } from "./ui/DataTable";
import { EmptyState } from "./ui/EmptyState";

const COLUMNS: Column<DnsRecord>[] = [
  { id: "type", header: "Type", sort: (row) => row.rtype, cell: (row) => <span className="font-mono text-[0.8125rem]">{row.rtype}</span> },
  { id: "name", header: "Name", sort: (row) => row.name, cell: (row) => <Ioc value={row.name} />, className: "min-w-44" },
  {
    id: "value",
    header: "Value",
    sort: (row) => row.value,
    className: "min-w-56",
    cell: (row) => (
      <>
        <Ioc value={row.value} />
        {row.priority != null && <span className="ml-2 text-xs text-fg-3">priority {row.priority}</span>}
      </>
    ),
  },
];

export function DnsTable({ records }: { records: DnsRecord[] }) {
  if (records.length === 0) {
    return <EmptyState title="No DNS records" body="The DNS collector returned nothing for this target." />;
  }
  return (
    <Section title="DNS records">
      <DataTable
        label="DNS records"
        rows={records}
        columns={COLUMNS}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        filterText={(row) => `${row.rtype} ${row.name} ${row.value}`}
        filterPlaceholder="Filter by type, name, or value"
      />
    </Section>
  );
}
