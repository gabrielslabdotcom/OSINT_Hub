import { useState } from "react";
import { AnalysisBrief } from "../../components/AnalysisBrief";
import { ComparePanel } from "../../components/ComparePanel";
import { TargetList } from "../../components/TargetList";
import { EmptyState, Notice } from "../../components/ui/EmptyState";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type { DossierData } from "../../hooks/useDossier";

type Provider = "claude" | "local";

export function AnalysisTab({ data }: { data: DossierData }) {
  const { local, claude, targets, diff, errors, run } = data;
  const [chosen, setChosen] = useState<Provider | null>(null);
  const provider = chosen ?? (claude ? "claude" : "local");
  const analysis = provider === "claude" ? claude : local;
  const failed = [errors.claude, errors.local, errors.targets, errors.diff].filter(Boolean);

  return (
    <div className="space-y-8">
      {failed.length > 0 && <Notice tone="critical">Some analysis files could not be loaded: {failed.join("; ")}</Notice>}
      {local && claude && (
        <SegmentedControl
          legend="Model"
          hideLegend
          value={provider}
          onChange={setChosen}
          options={[
            { value: "claude", label: "Claude" },
            { value: "local", label: "Ollama" },
          ]}
        />
      )}
      {analysis ? (
        <>
          <p className="text-fg-3">
            Written by {provider === "claude" ? "Claude" : "Ollama"} from the report. Check important claims against the evidence.
          </p>
          <AnalysisBrief analysis={analysis} />
        </>
      ) : (
        !failed.length && (
          <EmptyState
            title="No analysis yet"
            body={
              run.mode === "people"
                ? "Analysis is not available for people-only investigations."
                : "Send the report to Ollama or Claude from the actions menu at the top of this page. Claude is a cloud service, so remove client identifiers first if you need to."
            }
          />
        )
      )}
      {Boolean(targets?.length) && <TargetList targets={targets ?? []} />}
      {diff && <ComparePanel diff={diff} />}
    </div>
  );
}
