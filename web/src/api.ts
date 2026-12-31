import type {
  AIService,
  AISettings,
  Analysis,
  Bundle,
  CompareResult,
  Correlation,
  HubStatus,
  JobEvent,
  JobSnapshot,
  Phase2Dossier,
  RunSummary,
  TargetRow,
} from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

// Lets this tab change AI settings on another machine. Never stored, so a reload locks them again.
let settingsPass = "";
const withPass = () => ({ headers: { "X-Settings-Pass": settingsPass } });

export const api = {
  status: () => request<HubStatus>("/api/status"),
  runs: () => request<{ runs: RunSummary[] }>("/api/runs"),
  run: (id: string) => request<RunSummary>(`/api/runs/${id}`),
  bundle: (id: string) => request<Bundle>(`/api/runs/${id}/bundle`),
  correlations: (id: string) => request<Correlation[]>(`/api/runs/${id}/correlations`),
  report: (id: string) => request<{ markdown: string }>(`/api/runs/${id}/report`),
  analysis: (id: string, provider: string) =>
    request<Analysis>(`/api/runs/${id}/analysis/${provider}`),
  targets: (id: string) => request<TargetRow[]>(`/api/runs/${id}/targets`),
  compare: (id: string) => request<CompareResult>(`/api/runs/${id}/compare`),
  investigate: (payload: {
    mode: "domain" | "people" | "both" | "email";
    domain?: string;
    emails?: string[];
    usernames?: string[];
    scan_depth?: "quick" | "standard" | "full";
    analyze: string;
    raw_email?: string;
  }) =>
    request<JobSnapshot>("/api/runs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteRun: (id: string) =>
    request<{ ok: boolean; run_id: string }>(`/api/runs/${id}`, { method: "DELETE" }),
  deleteAllRuns: () =>
    request<{ ok: boolean; deleted: number }>("/api/runs", { method: "DELETE" }),
  generateReport: (id: string) =>
    request<{ ok: boolean; correlations: number }>(`/api/runs/${id}/report`, { method: "POST" }),
  analyze: (id: string, provider: string) =>
    request<JobSnapshot>(`/api/runs/${id}/analyze`, {
      method: "POST",
      body: JSON.stringify({ provider }),
    }),
  buildTargets: (id: string) =>
    request<{ ok: boolean; targets: TargetRow[] }>(`/api/runs/${id}/targets`, { method: "POST" }),
  phase2: (id: string) => request<Phase2Dossier>(`/api/runs/${id}/phase2`),
  buildPhase2: (id: string) =>
    request<{ ok: boolean; phase2: Phase2Dossier }>(`/api/runs/${id}/phase2`, { method: "POST" }),
  patchPhase2Task: (id: string, taskId: string, status: "open" | "done") =>
    request<Phase2Dossier>(`/api/runs/${id}/phase2`, {
      method: "PATCH",
      body: JSON.stringify({ task_id: taskId, status }),
    }),
  aiSettings: () => request<AISettings>("/api/settings/ai", withPass()),
  unlockAISettings: async (password: string) => {
    const result = await request<{ pass: string }>("/api/settings/ai/unlock", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
    settingsPass = result.pass;
  },
  saveAIService: (id: string, changes: { api_key?: string; model?: string; base_url?: string }) =>
    request<AIService>(`/api/settings/ai/${id}`, { method: "PUT", body: JSON.stringify(changes), ...withPass() }),
  checkAIService: (id: string) =>
    request<{ ok: boolean; message: string; models: string[] }>(`/api/settings/ai/${id}/check`, { method: "POST", ...withPass() }),
  job: (id: string) => request<JobSnapshot>(`/api/jobs/${id}`),
};

type JobHandlers = {
  onEvent: (event: JobEvent) => void;
  /** Called on every connection. The server then replays all events from the start. */
  onOpen?: () => void;
  /** Called when the stream fails for good, for example after a server restart. */
  onLost?: () => void;
};

export function subscribeJob(jobId: string, { onEvent, onOpen, onLost }: JobHandlers): () => void {
  const source = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/events`);
  source.onopen = () => onOpen?.();
  source.onmessage = (message) => {
    try {
      onEvent(JSON.parse(message.data) as JobEvent);
    } catch {
      /* ignore malformed frames */
    }
  };
  source.addEventListener("end", () => source.close());
  source.onerror = () => {
    // The browser retries dropped connections itself and only closes on a refusal.
    if (source.readyState === EventSource.CLOSED) onLost?.();
  };
  return () => source.close();
}
