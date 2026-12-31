import { useState } from "react";
import { AnalysisBrief } from "../../components/AnalysisBrief";
import { ComparePanel } from "../../components/ComparePanel";
import { TargetList } from "../../components/TargetList";
import { EmptyState, Notice } from "../../components/ui/EmptyState";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import { useServiceLabel } from "../../hooks/useHub";
import type { DossierData } from "../../hooks/useDossier";

export function AnalysisTab({ data }: { data: DossierData }) {
  const { analyses, targets, diff, errors, run } = data;
  const labelOf = useServiceLabel();
  const [chosen, setChosen] = useState<string | null>(null);
  const names = run.artifacts.analyses.filter((name) => analyses?.[name]);
  const provider = chosen ?? names[0];
  const analysis = provider ? analyses?.[provider] : undefined;
  const failed = [errors.analyses, errors.targets, errors.diff].filter(Boolean);

  return (
    <div className="space-y-8">
      {failed.length > 0 && <Notice tone="critical">Some analysis files could not be loaded: {failed.join("; ")}</Notice>}
      {names.length > 1 && (
        <SegmentedControl
          legend="Model"
          hideLegend
          value={provider ?? ""}
          onChange={setChosen}
          options={names.map((name) => ({ value: name, label: labelOf(name) }))}
        />
      )}
      {analysis ? (
        <>
          <p className="text-fg-3">
            Written by {labelOf(provider)} from the report. Check important claims against the evidence.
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
                : "Send the report to an AI service from the actions menu at the top of this page. Most are cloud services, so remove client identifiers first if you need to."
            }
          />
        )
      )}
      {Boolean(targets?.length) && <TargetList targets={targets ?? []} />}
      {diff && <ComparePanel diff={diff} />}
    </div>
  );
}
