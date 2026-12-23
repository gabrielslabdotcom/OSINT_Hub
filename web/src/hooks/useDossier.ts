import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import { errorText } from "../lib/format";
import type {
  Analysis,
  Bundle,
  CompareResult,
  Correlation,
  Phase2Dossier,
  RunSummary,
  TargetRow,
} from "../types";

type Files = {
  bundle: Bundle | null;
  correlations: Correlation[] | null;
  markdown: string | null;
  local: Analysis | null;
  claude: Analysis | null;
  targets: TargetRow[] | null;
  diff: CompareResult | null;
  phase2: Phase2Dossier | null;
};

export type FileKey = keyof Files;

export type DossierData = Files & {
  run: RunSummary;
  /** Files that exist but could not be loaded. */
  errors: Partial<Record<FileKey, string>>;
};

async function loadDossier(id: string): Promise<DossierData> {
  const run = await api.run(id);
  const has = run.artifacts;
  const errors: DossierData["errors"] = {};

  async function read<K extends FileKey>(key: K, exists: boolean, load: () => Promise<Files[K]>) {
    if (!exists) return null;
    try {
      return await load();
    } catch (err) {
      errors[key] = errorText(err, "Could not load this file");
      return null;
    }
  }

  const [bundle, correlations, markdown, local, claude, targets, diff, phase2] = await Promise.all([
    read("bundle", has.bundle, () => api.bundle(id)),
    read("correlations", has.correlations, () => api.correlations(id)),
    read("markdown", has.report, async () => (await api.report(id)).markdown),
    read("local", has.analysis_local, () => api.analysis(id, "local")),
    read("claude", has.analysis_claude, () => api.analysis(id, "claude")),
    read("targets", has.targets, () => api.targets(id)),
    read("diff", has.analysis_local && has.analysis_claude, () => api.compare(id)),
    read("phase2", has.phase2, () => api.phase2(id)),
  ]);
  return { run, errors, bundle, correlations, markdown, local, claude, targets, diff, phase2 };
}

export function useDossier(runId: string) {
  const [data, setData] = useState<DossierData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const request = useRef(0);

  const reload = useCallback(async () => {
    const ticket = ++request.current;
    try {
      const next = await loadDossier(runId);
      if (ticket !== request.current) return;
      setData(next);
      setError(null);
    } catch (err) {
      if (ticket === request.current) setError(errorText(err, "Could not load this dossier"));
    }
  }, [runId]);

  useEffect(() => {
    void reload();
    return () => {
      request.current += 1;
    };
  }, [reload]);

  const setPhase2 = useCallback(
    (phase2: Phase2Dossier) => setData((current) => (current ? { ...current, phase2 } : current)),
    [],
  );

  return { data, error, reload, setPhase2 };
}
