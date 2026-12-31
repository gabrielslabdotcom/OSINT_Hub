import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileText, ListOrdered, ScanText, Settings, Trash2, type LucideIcon } from "lucide-react";
import { api } from "../api";
import type { DossierData } from "../hooks/useDossier";
import { useHub } from "../hooks/useHub";
import { formatDateTime, modeLabel, runLabel } from "../lib/format";
import { Button } from "./ui/Button";
import { ConfirmDialog } from "./ui/ConfirmDialog";
import { Menu, type MenuItem } from "./ui/Menu";

/** "analyze:" is followed by the ID of an AI service. */
export type DossierAction = "report" | "targets" | `analyze:${string}`;

export function DossierHeader({
  data,
  busy,
  onAction,
}: {
  data: DossierData;
  busy: DossierAction | null;
  onAction: (action: DossierAction) => void;
}) {
  const { run } = data;
  const navigate = useNavigate();
  const { status, refreshRuns } = useHub();
  const [confirming, setConfirming] = useState(false);

  const has = run.artifacts;
  const analyzed = has.analyses.length > 0;
  const services = Object.entries(status?.llm ?? {}).filter(([, row]) => row.reachable);
  const canAnalyze = has.bundle && run.mode !== "people";

  const actions: { id: DossierAction; label: string; busyLabel: string; icon: LucideIcon; enabled: boolean }[] = [
    {
      id: "report",
      label: has.report ? "Regenerate report" : "Generate report",
      busyLabel: "Writing report",
      icon: FileText,
      enabled: has.bundle,
    },
    ...services.map(([id, row]) => ({
      id: `analyze:${id}` as const,
      label: `Analyze with ${row.label}`,
      busyLabel: `Analyzing with ${row.label}`,
      icon: ScanText,
      enabled: canAnalyze,
    })),
    {
      id: "targets",
      label: has.targets ? "Rank targets again" : "Rank targets",
      busyLabel: "Ranking targets",
      icon: ListOrdered,
      enabled: analyzed,
    },
  ];

  // The next step this dossier is missing, if it can run now.
  const next = !has.report
    ? actions[0]
    : !analyzed
      ? actions.find((action) => action.id.startsWith("analyze:"))
      : !has.targets
        ? actions.find((action) => action.id === "targets")
        : undefined;
  const nextReady = next?.enabled ? next : undefined;

  const items: MenuItem[] = [
    ...actions
      .filter((action) => action !== nextReady)
      .map((action) => ({
        label: action.label,
        icon: action.icon,
        disabled: !action.enabled || Boolean(busy),
        onSelect: () => onAction(action.id),
      })),
    ...(canAnalyze && status && !services.length
      ? [{ label: "Set up AI analysis", icon: Settings, onSelect: () => navigate("/settings") }]
      : []),
    { label: "Delete dossier", icon: Trash2, danger: true, disabled: Boolean(busy), onSelect: () => setConfirming(true) },
  ];

  return (
    <header className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="break-all type-title">{runLabel(run)}</h1>
        <p className="mt-1 text-fg-3" title={run.run_id}>
          {modeLabel(run.mode)}
          {run.started_at && `, collected ${formatDateTime(run.started_at)}`}
        </p>
      </div>
      <div className="flex gap-2">
        {busy ? (
          <Button busy>{actions.find((action) => action.id === busy)?.busyLabel}</Button>
        ) : (
          nextReady && (
            <Button variant="primary" icon={nextReady.icon} onClick={() => onAction(nextReady.id)}>
              {nextReady.label}
            </Button>
          )
        )}
        <Menu label="Dossier actions" items={items} />
      </div>
      <ConfirmDialog
        open={confirming}
        title="Delete this dossier?"
        body={
          <>
            <p>
              This permanently deletes <span className="font-medium text-fg">{runLabel(run)}</span> and all of its files
              from disk. You cannot undo it.
            </p>
            <p className="mt-2 break-all font-mono text-xs text-fg-3">{run.run_id}</p>
          </>
        }
        confirmLabel="Delete dossier"
        onClose={() => setConfirming(false)}
        onConfirm={async () => {
          await api.deleteRun(run.run_id);
          void refreshRuns();
          navigate("/");
        }}
      />
    </header>
  );
}
