import type { Correlation } from "../types";
import { Badge } from "./ui/Badge";
import { Card, Section } from "./ui/Card";
import { EmptyState } from "./ui/EmptyState";

export function CorrelationThreads({ correlations }: { correlations: Correlation[] | null }) {
  if (!correlations?.length) {
    return (
      <EmptyState
        title={correlations ? "No connections found" : "Connections not built yet"}
        body={
          correlations
            ? "No rule matched. Connections need overlapping evidence from more than one source."
            : "Generate the report to look for evidence that overlaps between sources."
        }
      />
    );
  }
  return (
    <Section
      title="Connections"
      count={correlations.length}
      description="Evidence that lines up across sources. These come from fixed rules, not a language model."
    >
      <Card>
        <ol className="divide-y divide-line">
          {correlations.map((row, index) => (
            <li key={`${row.relationship}-${index}`} className="py-4">
              <p className="max-w-[80ch] break-words font-medium">{row.relationship}</p>
              <p className="mt-1 max-w-[80ch] text-fg-3">{row.offensive_relevance}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {row.data_points.map((point) => (
                  <Badge key={point} mono>
                    {point}
                  </Badge>
                ))}
              </div>
            </li>
          ))}
        </ol>
      </Card>
    </Section>
  );
}
