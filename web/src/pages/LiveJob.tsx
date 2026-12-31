import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Circle, CircleAlert, CircleCheck, CircleMinus, LoaderCircle } from "lucide-react";
import { api, subscribeJob } from "../api";
import { SourceChart } from "../components/SourceChart";
import { Card, Section } from "../components/ui/Card";
import { EmptyState, Notice } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { useHub } from "../hooks/useHub";
import { COLLECTOR_LABEL, groupsFor, progressFromEvents, recordsLabel, type CollectorProgress } from "../lib/collectors";
import { errorText, formatDuration, modeLabel, plural } from "../lib/format";
import type { CollectorState, JobEvent, JobSnapshot } from "../types";

export function LiveJob() {
  const { jobId = "" } = useParams();
  const navigate = useNavigate();
  const { refreshRuns } = useHub();
  const [job, setJob] = useState<JobSnapshot | null>(null);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [lost, setLost] = useState(false);

  useEffect(() => {
    let disposed = false;
    function open(runId: string) {
      void refreshRuns();
      navigate(`/runs/${runId}`, { replace: true });
    }

    setLost(false);
    api.job(jobId).then(
      (snapshot) => {
        if (disposed) return;
        setJob(snapshot);
        if (snapshot.status === "completed" && snapshot.run_id) open(snapshot.run_id);
      },
      (err) => {
        if (!disposed) setLoadError(errorText(err, "Job not found"));
      },
    );
    const stop = subscribeJob(jobId, {
      onOpen: () => setEvents([]),
      onEvent: (event) => {
        setEvents((current) => [...current, event]);
        if (event.stage !== "job") return;
        if (event.status === "completed" && event.run_id) open(event.run_id);
        if (event.status === "failed") void refreshRuns();
      },
      onLost: () => setLost(true),
    });
    return () => {
      disposed = true;
      stop();
    };
  }, [jobId, navigate, refreshRuns]);

  const progress = useMemo(() => progressFromEvents(events), [events]);
  const latest = events.at(-1);
  const closing = events.find((event) => event.stage === "job");
  const failure = closing?.status === "failed" ? closing.message : null;
  const stopped = Boolean(closing) || lost;
  const runId = [...events].reverse().find((event) => event.run_id)?.run_id ?? job?.run_id;

  if (loadError && !events.length) {
    return (
      <EmptyState
        title="This job is no longer available"
        body="Jobs are forgotten when the console restarts. If it finished, its dossier is in the list."
        action={
          <Link to="/" className="text-accent hover:underline">
            Back to start
          </Link>
        }
      />
    );
  }
  if (!job) return <Skeleton label="Loading job" />;

  const mode = job.mode ?? "domain";
  const groups = groupsFor(mode, progress);
  const names = groups.flatMap((group) => group.names);
  const done = names.filter((name) => {
    const state = progress.get(name)?.state;
    return state && state !== "running";
  }).length;

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="break-all type-title">{job.target_label ?? job.domain ?? "Investigation"}</h1>
          <p className="mt-1 text-fg-3">{modeLabel(mode)} investigation</p>
        </div>
        <Elapsed since={events[0]?.ts ?? job.created_at} until={closing?.ts} frozen={stopped} />
      </header>

      {failure || lost ? (
        <Notice tone="critical">
          {failure ? `The investigation failed: ${failure}` : "Lost contact with this job. The console may have restarted."}{" "}
          {runId && (
            <Link className="underline" to={`/runs/${runId}`}>
              Open what was saved
            </Link>
          )}
        </Notice>
      ) : (
        <div>
          <p role="status">{latest?.message ?? "Waiting for the current investigation to finish"}</p>
          <div
            role="progressbar"
            aria-label="Sources finished"
            aria-valuemin={0}
            aria-valuemax={names.length}
            aria-valuenow={done}
            className="mt-3 h-1 overflow-hidden bg-raised"
          >
            <div
              className="h-full origin-left bg-amber transition-transform duration-300"
              style={{ transform: `scaleX(${names.length ? done / names.length : 0})` }}
            />
          </div>
          <p className="mt-1.5 tabular-nums text-fg-3">
            {done} of {names.length} sources finished
          </p>
        </div>
      )}

      <SourceChart
        className="mx-auto w-full max-w-3xl max-md:hidden"
        state={(name) => {
          if (!names.includes(name)) return "unused";
          const state = progress.get(name)?.state ?? "idle";
          if (state === "ok") return "done";
          if (state === "error") return "failed";
          return state === "running" && !stopped ? "running" : "off";
        }}
        found={(name) => name !== "kev" && Boolean(progress.get(name)?.records)}
      />

      <div className="grid items-start gap-x-12 gap-y-10 md:grid-cols-2">
        {groups.map((group) => (
          <Section key={group.label} title={group.label}>
            <Card>
              <ul className="divide-y divide-line">
                {group.names.map((name) => (
                  <SourceRow
                    key={name}
                    name={name}
                    label={COLLECTOR_LABEL[name]}
                    progress={progress.get(name) ?? { state: "idle" }}
                    stopped={stopped}
                  />
                ))}
              </ul>
            </Card>
          </Section>
        ))}
      </div>

      <details className="border-y border-line">
        <summary className="py-3 font-semibold">Event log ({events.length})</summary>
        <ol className="max-h-72 overflow-y-auto border-t border-line py-3 font-mono text-[0.8125rem] text-fg-2">
          {events.map((event, index) => (
            <li key={index} className="flex gap-3 py-0.5">
              <span className="shrink-0 tabular-nums text-fg-3">{event.ts ? new Date(event.ts).toLocaleTimeString() : ""}</span>
              <span className="min-w-0 break-words">{event.message}</span>
            </li>
          ))}
        </ol>
      </details>
    </div>
  );
}

const STATES: Record<CollectorState, { icon: typeof Circle; tone: string; word: string }> = {
  idle: { icon: Circle, tone: "text-line-strong", word: "Waiting" },
  running: { icon: LoaderCircle, tone: "animate-spin text-warning", word: "Running" },
  ok: { icon: CircleCheck, tone: "text-ok", word: "Done" },
  skipped: { icon: CircleMinus, tone: "text-fg-3", word: "Skipped" },
  error: { icon: CircleAlert, tone: "text-critical", word: "Failed" },
};

function SourceRow({
  name,
  label,
  progress,
  stopped,
}: {
  name: string;
  label: string;
  progress: CollectorProgress;
  stopped: boolean;
}) {
  // Nothing is still running once the job has ended.
  const state = stopped && progress.state === "running" ? "idle" : progress.state;
  const { icon: Icon, tone, word } = STATES[state];
  const detail =
    state === "ok"
      ? [
          name === "kev" ? recordsLabel(name, progress.records) : progress.records != null && plural(progress.records, "result"),
          formatDuration(progress.duration),
        ]
          .filter(Boolean)
          .join(", ") || word
      : stopped && state === "idle"
        ? progress.state === "running"
          ? "Did not finish"
          : "Not run"
        : word;
  return (
    <li className="py-2">
      <div className="flex items-center gap-2.5">
        <Icon className={`size-4 shrink-0 ${tone}`} aria-hidden />
        <span className={state === "idle" || state === "skipped" ? "text-fg-3" : ""}>{label}</span>
        <span className="ml-auto text-right tabular-nums text-fg-3">{detail}</span>
      </div>
      {(state === "error" || state === "skipped") && progress.error && (
        <p className={`ml-6.5 break-words text-xs ${state === "error" ? "text-critical" : "text-fg-3"}`}>{progress.error}</p>
      )}
    </li>
  );
}

function Elapsed({ since, until, frozen }: { since: string; until?: string; frozen: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (frozen) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [frozen]);
  const seconds = Math.max(0, Math.floor(((until ? Date.parse(until) : now) - Date.parse(since)) / 1000));
  return (
    <p className="tabular-nums text-fg-3">
      {Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, "0")} elapsed
    </p>
  );
}
