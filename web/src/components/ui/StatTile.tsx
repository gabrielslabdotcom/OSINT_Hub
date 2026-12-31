import { Link } from "react-router-dom";
import type { Tone } from "./Badge";

export type Stat = { label: string; value: number; to: string; tone?: Tone };

/** The dossier's key counts, set like a line in a ledger. */
export function StatRow({ stats }: { stats: Stat[] }) {
  return (
    <dl className="grid grid-cols-3 gap-y-5 sm:flex sm:flex-wrap sm:gap-x-0">
      {stats.map((stat) => (
        <StatTile key={stat.label} {...stat} />
      ))}
    </dl>
  );
}

function StatTile({ label, value, to, tone = "neutral" }: Stat) {
  const color = value > 0 && tone === "critical" ? "text-critical" : value > 0 && tone === "warning" ? "text-warning" : "text-fg";
  return (
    <div className="group relative flex flex-col-reverse justify-end gap-1 pr-4 sm:border-l sm:border-line sm:px-5 sm:first:border-0 sm:first:pl-0">
      <dt className="text-fg-3 group-hover:text-fg">
        <Link to={to} className="after:absolute after:inset-0 underline-offset-4 -outline-offset-2 group-hover:underline">
          {label}
        </Link>
      </dt>
      <dd className={`type-figure ${value === 0 ? "text-fg-3" : color}`}>{value.toLocaleString()}</dd>
    </div>
  );
}
