import { httpsUrl } from "../lib/format";
import type { RepoFinding } from "../types";
import { Card, Section } from "./ui/Card";
import { EmptyState } from "./ui/EmptyState";

export function FindingCards({ findings, skipped }: { findings: RepoFinding[]; skipped?: boolean }) {
  if (findings.length === 0) {
    return (
      <EmptyState
        title="No GitHub matches"
        body={
          skipped
            ? "GitHub was skipped. Add GITHUB_TOKEN to .env and run again."
            : "Code search found no mention of this target."
        }
      />
    );
  }
  return (
    <Section title="GitHub matches" count={findings.length} description="Public code that mentions this target.">
      <div className="space-y-3">
        {findings.map((finding) => {
          const href = httpsUrl(finding.url);
          return (
            <Card key={finding.entity_id}>
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-3">
                <span className="font-medium">{finding.repo}</span>
                <span className="break-all font-mono text-[0.8125rem] text-fg-3">{finding.file}</span>
                {href && (
                  <a href={href} target="_blank" rel="noreferrer" className="ml-auto text-accent hover:underline">
                    Open on GitHub
                  </a>
                )}
              </div>
              <pre
                tabIndex={0}
                className="max-h-60 overflow-auto whitespace-pre-wrap break-words border-t border-line bg-canvas px-4 py-3 font-mono text-[0.8125rem] leading-6 text-fg-2"
              >
                {finding.match}
              </pre>
            </Card>
          );
        })}
      </div>
    </Section>
  );
}
