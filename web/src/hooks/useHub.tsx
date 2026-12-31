import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "../api";
import { errorText } from "../lib/format";
import type { HubStatus, RunSummary } from "../types";

type Hub = {
  runs: RunSummary[] | null;
  runsError: string | null;
  refreshRuns: () => Promise<void>;
  status: HubStatus | null;
  statusError: boolean;
  refreshStatus: () => Promise<void>;
};

const HubContext = createContext<Hub | null>(null);

/** Run list and source status, shared by the sidebar, launch page, and search. */
export function HubProvider({ children }: { children: ReactNode }) {
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [status, setStatus] = useState<HubStatus | null>(null);
  const [statusError, setStatusError] = useState(false);

  const refreshRuns = useCallback(async () => {
    try {
      setRuns((await api.runs()).runs);
      setRunsError(null);
    } catch (err) {
      setRunsError(errorText(err, "Could not load dossiers"));
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      setStatus(await api.status());
      setStatusError(false);
    } catch {
      setStatusError(true);
    }
  }, []);

  useEffect(() => {
    void refreshRuns();
    void refreshStatus();
  }, [refreshRuns, refreshStatus]);

  const value = useMemo(
    () => ({ runs, runsError, refreshRuns, status, statusError, refreshStatus }),
    [runs, runsError, refreshRuns, status, statusError, refreshStatus],
  );
  return <HubContext.Provider value={value}>{children}</HubContext.Provider>;
}

export function useHub(): Hub {
  const hub = useContext(HubContext);
  if (!hub) throw new Error("useHub must be used inside HubProvider");
  return hub;
}

/** Name of an AI service, given its ID. */
export function useServiceLabel(): (id: string) => string {
  const { status } = useHub();
  return (id) => status?.llm[id]?.label ?? id;
}
