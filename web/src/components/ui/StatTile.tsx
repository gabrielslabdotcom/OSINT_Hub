import { Link } from "react-router-dom";
import type { Tone } from "./Badge";

export type Stat = { label: string; value: number; to: string; tone?: Tone };

export function StatRow({ stats }: { stats: Stat[] }) {
  return (
    <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-3 xl:grid-cols-6">
      {stats.map((stat) => (
        <StatTile key={stat.label} {...stat} />
      ))}
    </dl>
  );
}

export function StatTile({ label, value, to, tone = "neutral" }: Stat) {
  const color = value > 0 && tone === "critical" ? "text-critical" : value > 0 && tone === "warning" ? "text-warning" : "text-fg";
  return (
    <div className="relative bg-surface p-4 transition-colors hover:bg-raised">
      <dt className="text-fg-3">
        <Link to={to} className="after:absolute after:inset-0 -outline-offset-2">
          {label}
        </Link>
      </dt>
      <dd className={`mt-1 text-2xl font-semibold tabular-nums tracking-tight ${value === 0 ? "text-fg-3" : color}`}>
        {value.toLocaleString()}
      </dd>
    </div>
  );
}
