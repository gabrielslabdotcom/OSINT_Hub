import { useMemo } from "react";
import { COLLECTOR_LABEL, SOURCE_GROUPS } from "../lib/collectors";
import type { CollectorName } from "../types";

/**
 * off: cannot run. ready: can run. running, done, failed: this run.
 * unused: plays no part in this kind of investigation.
 */
export type SourceState = "off" | "ready" | "running" | "done" | "failed" | "unused";

const CENTER = 300;
/** Inner to outer. The starting angles were searched for so that no two labels touch: recheck them if a group changes. */
const ORBITS = [
  { group: "IP reputation", radius: 78, start: -49 },
  { group: "People", radius: 130, start: -78 },
  { group: "Discovery", radius: 184, start: -90 },
  { group: "Exposure", radius: 240, start: -120 },
];

const FILL: Record<SourceState, string> = {
  off: "fill-canvas stroke-line-strong",
  ready: "fill-node stroke-canvas",
  running: "fill-amber stroke-canvas",
  done: "fill-node stroke-canvas",
  failed: "fill-critical stroke-canvas",
  unused: "fill-line stroke-canvas",
};

type Node = { name: CollectorName; x: number; y: number };

function layout(names: CollectorName[], radius: number, start: number): Node[] {
  return names.map((name, index) => {
    const angle = ((start + (index * 360) / names.length) * Math.PI) / 180;
    return { name, x: CENTER + radius * Math.cos(angle), y: CENTER + radius * Math.sin(angle) };
  });
}

/**
 * Every source on the orbit of its group, drawn like the logo. A line joins the target to
 * each source that returned something. Always shown beside a list with the same facts, so
 * it is hidden from screen readers.
 */
export function SourceChart({
  state,
  found,
  labels = true,
  className = "",
}: {
  state: (name: CollectorName) => SourceState;
  /** Whether a finished source returned any records. */
  found?: (name: CollectorName) => boolean;
  labels?: boolean;
  className?: string;
}) {
  const orbits = useMemo(
    () =>
      ORBITS.map((orbit) => {
        const names = SOURCE_GROUPS.find((group) => group.label === orbit.group)?.names ?? [];
        // Follow-up lookups share their parent source's place on the chart.
        const shown = names.filter((name) => name !== "urlscan_submit" && name !== "virustotal_urls");
        return { ...orbit, nodes: layout(shown, orbit.radius, orbit.start) };
      }),
    [],
  );
  const nodes = orbits.flatMap((orbit) => orbit.nodes);

  return (
    <svg viewBox={labels ? "-20 30 640 540" : "50 50 500 500"} className={className} aria-hidden>
      {orbits.map((orbit) => (
        <circle key={orbit.group} cx={CENTER} cy={CENTER} r={orbit.radius} className="fill-none stroke-orbit/45" strokeWidth={1.25} />
      ))}
      {nodes
        .filter((node) => state(node.name) === "done" && found?.(node.name))
        .map((node) => (
          <line key={node.name} x1={CENTER} y1={CENTER} x2={node.x} y2={node.y} className="stroke-node/60" strokeWidth={1.25} />
        ))}
      <circle cx={CENTER} cy={CENTER} r={16} className="fill-amber/25" />
      <circle cx={CENTER} cy={CENTER} r={7} className="fill-amber" />
      {nodes.map((node) => {
        const current = state(node.name);
        const right = node.x >= CENTER - 1;
        return (
          <g key={node.name}>
            {current === "running" && (
              <circle cx={node.x} cy={node.y} r={13} className="animate-pulse fill-amber/30" />
            )}
            <circle
              cx={node.x}
              cy={node.y}
              r={labels ? 7 : 10}
              strokeWidth={current === "off" ? 1.75 : 3}
              className={`${FILL[current]}`}
            />
            {labels && (
              <text
                x={node.x + (right ? 13 : -13)}
                y={node.y + 4.5}
                textAnchor={right ? "start" : "end"}
                paintOrder="stroke"
                strokeWidth={5}
                strokeLinejoin="round"
                className={`stroke-canvas text-[14px] font-medium ${
                  current === "unused" ? "fill-line-strong/60" : current === "off" ? "fill-fg-3" : "fill-fg"
                }`}
              >
                {COLLECTOR_LABEL[node.name]}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}
