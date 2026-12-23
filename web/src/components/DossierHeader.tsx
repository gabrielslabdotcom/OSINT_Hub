import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileText, ListOrdered, Sparkles, Trash2 } from "lucide-react";
import { api } from "../api";
import type { DossierData } from "../hooks/useDossier";
import { useHub } from "../hooks/useHub";
import { formatDateTime, modeLabel, runLabel } from "../lib/format";
import { Button } from "./ui/Button";
import { ConfirmDialog } from "./ui/ConfirmDialog";
import { Menu, type MenuItem } from "./ui/Menu";

export type DossierAction = "report" | "analyze-local" | "analyze-claude" | "targets";

const BUSY_LABEL: Record<DossierAction, string> = {
  report: "Writing report",
  "analyze-local": "Analyzing with Ollama",
  "analyze-claude": "Analyzing with Claude",
  targets: "Ranking targets",
};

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
  const analyzed = has.analysis_local || has.analysis_claude;
  const ollama = Boolean(status?.llm.local?.reachable);
  const claude = Boolean(status?.llm.claude?.reachable);
  const canAnalyze = has.bundle && run.mode !== "people";

  const actions = [
    { id: "report", label: has.report ? "Regenerate report" : "Generate report", icon: FileText, enabled: has.bundle },
    {
      id: "analyze-claude",
      label: claude ? "Analyze with Claude" : "Claude (not ready)",
      icon: Sparkles,
      enabled: canAnalyze && claude,
    },
    {
      id: "analyze-local",
      label: ollama ? "Analyze with Ollama" : "Ollama (not reachable)",
      icon: Sparkles,
      enabled: canAnalyze && ollama,
    },
    { id: "targets", label: has.targets ? "Rank targets again" : "Rank targets", icon: ListOrdered, enabled: analyzed },
  ] as const;

  // The next step this dossier is missing, if it can run now.
  const nextId: DossierAction | null = !has.report
    ? "report"
    : !analyzed
      ? claude
        ? "analyze-claude"
        : "analyze-local"
      : !has.targets
        ? "targets"
        : null;
  const next = actions.find((action) => action.id === nextId && action.enabled);

  const items: MenuItem[] = [
    ...actions
      .filter((action) => action !== next)
      .map((action) => ({
        label: action.label,
        icon: action.icon,
        disabled: !action.enabled || Boolean(busy),
        onSelect: () => onAction(action.id),
      })),
    { label: "Delete dossier", icon: Trash2, danger: true, disabled: Boolean(busy), onSelect: () => setConfirming(true) },
  ];

  return (
    <header className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="break-all text-2xl font-semibold tracking-tight">{runLabel(run)}</h1>
        <p className="mt-1 text-fg-3" title={run.run_id}>
          {modeLabel(run.mode)}
          {run.started_at && `, collected ${formatDateTime(run.started_at)}`}
        </p>
      </div>
      <div className="flex gap-2">
        {busy ? (
          <Button busy>{BUSY_LABEL[busy]}</Button>
        ) : (
          next && (
            <Button variant="primary" icon={next.icon} onClick={() => onAction(next.id)}>
              {next.label}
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
