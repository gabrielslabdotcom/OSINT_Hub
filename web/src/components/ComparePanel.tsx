import type { CompareResult } from "../types";
import { Card, Section } from "./ui/Card";
import { DataTable } from "./ui/DataTable";

export function ComparePanel({ diff }: { diff: CompareResult }) {
  return (
    <Section title="Ollama and Claude compared">
      <DataTable
        label="Comparison metrics"
        rows={diff.metrics}
        rowKey={(row) => row.name}
        columns={[
          { id: "name", header: "Metric", cell: (row) => row.name },
          { id: "local", header: "Ollama", cell: (row) => row.local, className: "tabular-nums" },
          { id: "claude", header: "Claude", cell: (row) => row.claude, className: "tabular-nums" },
        ]}
      />
      <div className="mt-3 grid gap-3 md:grid-cols-3">
        <VectorColumn title="Only Ollama" items={diff.local_only} />
        <VectorColumn title="Both" items={diff.both} />
        <VectorColumn title="Only Claude" items={diff.claude_only} />
      </div>
    </Section>
  );
}

function VectorColumn({ title, items }: { title: string; items: string[] }) {
  return (
    <Card className="py-4">
      <h3 className="font-medium">{title}</h3>
      <ul className="mt-2 space-y-1.5 text-fg-2">
        {items.length === 0 && <li className="text-fg-3">None</li>}
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </Card>
  );
}
