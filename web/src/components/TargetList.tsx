import type { TargetRow } from "../types";
import { Badge, levelTone } from "./ui/Badge";
import { Section } from "./ui/Card";
import { DataTable } from "./ui/DataTable";

const LEVELS = ["low", "medium", "high"];
const levelRank = (level: string) => LEVELS.indexOf(level.toLowerCase());

export function TargetList({ targets }: { targets: TargetRow[] }) {
  return (
    <Section title="Ranked targets" count={targets.length} description="Ordered by the confidence and impact in the analysis.">
      <DataTable
        label="Ranked targets"
        rows={targets}
        rowKey={(row, index) => `${row.priority}-${index}`}
        columns={[
          { id: "priority", header: "#", sort: (row) => row.priority, cell: (row) => row.priority, className: "tabular-nums text-fg-3" },
          {
            id: "vector",
            header: "Vector",
            className: "min-w-72",
            cell: (row) => (
              <>
                <p className="font-medium">{row.vector}</p>
                <p className="mt-0.5 text-fg-3">{row.rationale}</p>
                {row.next_action && <p className="mt-1 text-fg-2">Next: {row.next_action}</p>}
              </>
            ),
          },
          { id: "target", header: "Target", className: "min-w-40", cell: (row) => <span className="break-all font-mono text-[0.8125rem]">{row.target}</span> },
          { id: "confidence", header: "Confidence", sort: (row) => levelRank(row.confidence), cell: (row) => <Badge tone={levelTone(row.confidence)}>{row.confidence}</Badge> },
          { id: "impact", header: "Impact", sort: (row) => levelRank(row.impact), cell: (row) => <Badge tone={levelTone(row.impact)}>{row.impact}</Badge> },
        ]}
      />
    </Section>
  );
}
