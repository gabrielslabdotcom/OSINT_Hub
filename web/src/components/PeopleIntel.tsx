import { httpsUrl } from "../lib/format";
import type { ProfileFinding } from "../types";
import { Ioc } from "./Ioc";
import { Badge } from "./ui/Badge";
import { Section } from "./ui/Card";
import { DataTable } from "./ui/DataTable";

export function PeopleIntel({ findings }: { findings: ProfileFinding[] }) {
  return (
    <Section
      title="Account leads"
      count={findings.length}
      description="Accounts that appear to exist for each address or username. A match does not confirm who owns the account."
    >
      <DataTable
        label="Account leads"
        rows={findings}
        rowKey={(row, index) => `${row.entity_id}-${index}`}
        filterText={(row) => `${row.seed} ${row.platform} ${row.category ?? ""} ${row.status}`}
        filterPlaceholder="Filter by platform or seed"
        columns={[
          { id: "platform", header: "Platform", sort: (row) => row.platform, cell: (row) => <span className="font-medium">{row.platform}</span> },
          { id: "seed", header: "Searched for", sort: (row) => row.seed, cell: (row) => <Ioc value={row.seed} />, className: "min-w-40" },
          { id: "status", header: "Result", sort: (row) => row.status, cell: (row) => <Badge tone={row.status === "found" ? "ok" : "neutral"}>{row.status}</Badge> },
          { id: "category", header: "Category", sort: (row) => row.category ?? "", cell: (row) => row.category },
          {
            id: "url",
            header: "Profile",
            cell: (row) => {
              const href = httpsUrl(row.url);
              if (!href) return row.url ? <Ioc value={row.url} /> : null;
              return (
                <a href={href} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                  Open<span className="sr-only"> {row.platform} profile</span>
                </a>
              );
            },
          },
        ]}
      />
    </Section>
  );
}
