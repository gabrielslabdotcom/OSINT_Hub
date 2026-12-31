import type { ReactNode } from "react";
import type { Analysis, AttackVector, ExploitationPath, HighValueTarget } from "../types";
import { Badge, levelTone } from "./ui/Badge";
import { Card, Section } from "./ui/Card";

function asVector(item: AttackVector | string): AttackVector | null {
  if (typeof item === "string") {
    const vector = item.trim();
    return vector
      ? { vector, target: "", confidence: "low", impact: "low", rationale: "" }
      : null;
  }
  if (!item?.vector) return null;
  return {
    vector: item.vector,
    target: item.target ?? "",
    confidence: item.confidence ?? "low",
    impact: item.impact ?? "low",
    rationale: item.rationale ?? "",
    prerequisites: item.prerequisites,
  };
}

function asHvt(item: HighValueTarget | string): HighValueTarget | null {
  if (typeof item === "string") {
    const name = item.trim();
    return name ? { name, type: "unknown", value: "", access_potential: "" } : null;
  }
  return item?.name ? item : null;
}

function asPath(item: ExploitationPath | string): ExploitationPath | null {
  if (typeof item === "string") {
    const finding = item.trim();
    return finding ? { finding, sequence: [] } : null;
  }
  return item?.finding ? item : null;
}

export function AnalysisBrief({ analysis }: { analysis: Analysis }) {
  const vectors = (analysis.attack_vectors ?? [])
    .map(asVector)
    .filter((row): row is AttackVector => Boolean(row))
    .sort((a, b) => score(b) - score(a));
  const highValueTargets = (analysis.high_value_targets ?? [])
    .map(asHvt)
    .filter((row): row is HighValueTarget => Boolean(row));
  const exploitationPaths = (analysis.exploitation_paths ?? [])
    .map(asPath)
    .filter((row): row is ExploitationPath => Boolean(row));
  const attackPath = analysis.attack_path_steps ?? [];
  const infrastructure = analysis.infrastructure_map ?? [];

  return (
    <div className="space-y-8">
      <Section title="Summary">
        <div className="max-w-[75ch] space-y-3 text-[0.9375rem] leading-7 text-fg-2">
          <p className="text-fg">{analysis.target_summary}</p>
          {analysis.delivery_assessment && <p>{analysis.delivery_assessment}</p>}
          {analysis.likely_intent && (
            <p>
              <span className="font-medium text-fg">Likely intent:</span> {analysis.likely_intent}
            </p>
          )}
        </div>
        {(analysis.technology_stack ?? []).length > 0 && (
          <div className="mt-4 flex flex-wrap gap-1.5">
            {analysis.technology_stack.map((tech) => (
              <Badge key={tech} mono>{tech}</Badge>
            ))}
          </div>
        )}
      </Section>

      {attackPath.length > 0 && (
        <Section title="Attack path">
          <Numbered>
            {attackPath.map((step, index) => (
              <Item key={`${step.step}-${index}`} number={index + 1} title={step.step}>
                <p className="mt-1 text-fg-2">{step.evidence}</p>
                <p className="mt-1 text-fg-3">{step.why_it_matters}</p>
              </Item>
            ))}
          </Numbered>
        </Section>
      )}

      {infrastructure.length > 0 && (
        <Section title="Infrastructure">
          <ul className="max-w-[80ch] list-disc space-y-1 pl-5 text-fg-2">
            {infrastructure.map((item) => (
              <li key={item} className="break-words">
                {item}
              </li>
            ))}
          </ul>
        </Section>
      )}

      {vectors.length > 0 && (
        <Section title="Attack vectors" count={vectors.length}>
          <Numbered>
            {vectors.map((vector, index) => (
              <Item
                key={`${vector.vector}-${index}`}
                number={index + 1}
                title={vector.vector}
                aside={
                  <>
                    <Badge tone={levelTone(vector.confidence)}>{vector.confidence} confidence</Badge>
                    <Badge tone={levelTone(vector.impact)}>{vector.impact} impact</Badge>
                  </>
                }
              >
                {vector.target && <p className="mt-1 break-all font-mono text-[0.8125rem] text-fg-3">{vector.target}</p>}
                <p className="mt-2 text-fg-2">{vector.rationale}</p>
                {vector.prerequisites && <p className="mt-1 text-fg-3">Needs: {vector.prerequisites}</p>}
              </Item>
            ))}
          </Numbered>
        </Section>
      )}

      {highValueTargets.length > 0 && (
        <Section title="High-value targets" count={highValueTargets.length}>
          <Card className="divide-y divide-line">
            {highValueTargets.map((target, index) => (
              <div key={`${target.name}-${index}`} className="py-4">
                <p className="font-medium">
                  {target.name} <span className="font-normal text-fg-3">{target.type}</span>
                </p>
                <p className="mt-1 max-w-[80ch] text-fg-2">{target.value}</p>
                <p className="mt-1 max-w-[80ch] text-fg-3">{target.access_potential}</p>
              </div>
            ))}
          </Card>
        </Section>
      )}

      {exploitationPaths.length > 0 && (
        <Section title="Exploitation paths" description="The order of checks for services in this run. No payloads or exploit steps.">
          <Numbered>
            {exploitationPaths.map((path, index) => (
              <Item key={`${path.finding}-${index}`} number={index + 1} title={path.finding}>
                {path.attacker_goal && <p className="mt-1 text-fg-2">Goal: {path.attacker_goal}</p>}
                <ol className="mt-2 list-decimal space-y-1 pl-5 text-fg-2">
                  {(path.sequence ?? []).map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ol>
                {path.if_successful && <p className="mt-2 text-fg-3">If successful: {path.if_successful}</p>}
                {path.defender_check && <p className="mt-1 text-fg-3">Defender check: {path.defender_check}</p>}
              </Item>
            ))}
          </Numbered>
        </Section>
      )}

      <Steps title="Defensive actions" steps={analysis.defensive_actions} />
      <Steps title="Recommended next steps" steps={analysis.recommended_next_steps} />
    </div>
  );
}

function Numbered({ children }: { children: ReactNode }) {
  return (
    <Card>
      <ol className="divide-y divide-line">{children}</ol>
    </Card>
  );
}

function Item({ number, title, aside, children }: { number: number; title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <li className="flex gap-3 p-4">
      <span className="w-5 shrink-0 tabular-nums text-fg-3">{number}</span>
      <div className="min-w-0 flex-1 break-words">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <p className="font-medium">{title}</p>
          {aside && <span className="flex flex-wrap gap-1.5">{aside}</span>}
        </div>
        <div className="max-w-[80ch]">{children}</div>
      </div>
    </li>
  );
}

function Steps({ title, steps }: { title: string; steps: string[] | undefined }) {
  if (!steps?.length) return null;
  return (
    <Section title={title}>
      <ol className="max-w-[80ch] list-decimal space-y-2 pl-5 text-fg-2 marker:text-fg-3">
        {steps.map((step) => (
          <li key={step} className="break-words pl-1">
            {step}
          </li>
        ))}
      </ol>
    </Section>
  );
}

function score(vector: { confidence: string; impact: string }): number {
  const rankMap: Record<string, number> = { high: 3, medium: 2, low: 1 };
  return (rankMap[vector.confidence?.toLowerCase()] ?? 0) + (rankMap[vector.impact?.toLowerCase()] ?? 0);
}
