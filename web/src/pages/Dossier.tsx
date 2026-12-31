import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, Navigate, useParams } from "react-router-dom";
import { api, subscribeJob } from "../api";
import { CorrelationThreads } from "../components/CorrelationThreads";
import { DossierHeader, type DossierAction } from "../components/DossierHeader";
import { EmailIntel } from "../components/EmailIntel";
import { ReportView } from "../components/ReportView";
import { EmptyState, Notice } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { Tabs } from "../components/ui/Tabs";
import { useDossier, type DossierData } from "../hooks/useDossier";
import { useServiceLabel } from "../hooks/useHub";
import { errorText, runLabel } from "../lib/format";
import type { Phase2Dossier } from "../types";
import { AnalysisTab } from "./tabs/AnalysisTab";
import { Exposure, People, peopleFindings, Surface } from "./tabs/evidence";
import { Overview } from "./tabs/Overview";
import { Worklist } from "./tabs/Worklist";

export function Dossier() {
  const { runId = "", tab = "overview" } = useParams();
  // Remount per run, so one dossier's state never shows on another.
  return <DossierView key={runId} runId={runId} tab={tab} />;
}

function tabsFor({ bundle, correlations, phase2 }: DossierData, base: string) {
  const openTasks = phase2?.tasks.filter((task) => task.status !== "done").length;
  return [
    { id: "overview", label: "Overview", to: base },
    ...(bundle?.email_incident ? [{ id: "email", label: "Email", to: `${base}/email` }] : []),
    { id: "surface", label: "Surface", to: `${base}/surface`, count: bundle?.discovered_hostnames.length },
    {
      id: "exposure",
      label: "Exposure",
      to: `${base}/exposure`,
      count: bundle
        ? (bundle.hot_cves?.length ?? 0) + (bundle.leaks?.length ?? 0) + bundle.github_findings.length
        : undefined,
    },
    {
      id: "people",
      label: "People",
      to: `${base}/people`,
      count: bundle ? peopleFindings(bundle).length + (bundle.emails?.length ?? 0) : undefined,
    },
    { id: "connections", label: "Connections", to: `${base}/connections`, count: correlations?.length },
    { id: "analysis", label: "Analysis", to: `${base}/analysis` },
    { id: "worklist", label: "Worklist", to: `${base}/worklist`, count: openTasks },
    { id: "report", label: "Report", to: `${base}/report` },
  ];
}

function DossierView({ runId, tab }: { runId: string; tab: string }) {
  const { data, error, reload, setPhase2 } = useDossier(runId);
  const [busy, setBusy] = useState<DossierAction | null>(null);
  const [notice, setNotice] = useState<{ tone: "neutral" | "critical"; text: string } | null>(null);
  const labelOf = useServiceLabel();
  const stopJob = useRef<(() => void) | null>(null);

  useEffect(() => () => stopJob.current?.(), []);

  useEffect(() => {
    if (!data) return;
    document.title = `${runLabel(data.run)} · OSINT Hub`;
    return () => {
      document.title = "OSINT Hub";
    };
  }, [data]);

  async function finish(text: string) {
    await reload();
    setBusy(null);
    setNotice({ tone: "neutral", text });
  }

  function fail(err: unknown, fallback: string) {
    setBusy(null);
    setNotice({ tone: "critical", text: errorText(err, fallback) });
  }

  async function analyze(provider: string) {
    const name = labelOf(provider);
    const job = await api.analyze(runId, provider);
    stopJob.current = subscribeJob(job.job_id, {
      onEvent: (event) => {
        if (event.stage !== "job") return;
        stopJob.current?.();
        if (event.status === "completed") void finish(`${name} analysis is ready.`);
        else fail(new Error(event.message), "Analysis failed");
      },
      onLost: () => fail(null, "Lost contact with the analysis job. Reload to see whether it finished."),
    });
  }

  async function onAction(action: DossierAction) {
    setBusy(action);
    setNotice(null);
    try {
      if (action === "report") {
        await api.generateReport(runId);
        await finish("Report written.");
      } else if (action === "targets") {
        await api.buildTargets(runId);
        await finish("Targets ranked.");
      } else {
        await analyze(action.slice("analyze:".length));
      }
    } catch (err) {
      fail(err, "That did not work. Try again.");
    }
  }

  if (!data) {
    return error ? (
      <EmptyState
        title="Could not open this dossier"
        body={error}
        action={
          <Link to="/" className="text-accent hover:underline">
            Back to start
          </Link>
        }
      />
    ) : (
      <Skeleton label="Loading dossier" />
    );
  }

  const base = `/runs/${encodeURIComponent(runId)}`;
  const tabs = tabsFor(data, base);
  if (!tabs.some((item) => item.id === tab)) return <Navigate to={base} replace />;

  return (
    <div>
      <DossierHeader data={data} busy={busy} onAction={(action) => void onAction(action)} />
      {(notice || error) && (
        <div className="mt-4">
          <Notice tone={error ? "critical" : notice!.tone}>{error ?? notice!.text}</Notice>
        </div>
      )}
      <div className="mt-8 grid items-start gap-x-12 gap-y-8 lg:grid-cols-[11rem_minmax(0,1fr)]">
        <Tabs items={tabs} current={tab} label="Dossier sections" />
        <div className="min-w-0">
          <TabContent tab={tab} data={data} base={base} onPhase2={setPhase2} />
        </div>
      </div>
    </div>
  );
}

function TabContent({
  tab,
  data,
  base,
  onPhase2,
}: {
  tab: string;
  data: DossierData;
  base: string;
  onPhase2: (next: Phase2Dossier) => void;
}): ReactNode {
  const { run, bundle, errors } = data;

  switch (tab) {
    case "connections":
      return errors.correlations ? (
        <LoadError what="connections" detail={errors.correlations} />
      ) : (
        <CorrelationThreads correlations={data.correlations} />
      );
    case "analysis":
      return <AnalysisTab data={data} />;
    case "worklist":
      return (
        <Worklist
          runId={run.run_id}
          dossier={data.phase2}
          loadError={errors.phase2}
          canBuild={run.artifacts.bundle}
          onChange={onPhase2}
        />
      );
    case "report":
      if (errors.markdown) return <LoadError what="report" detail={errors.markdown} />;
      return data.markdown ? (
        <ReportView markdown={data.markdown} runId={run.run_id} />
      ) : (
        <EmptyState title="No report yet" body="Generate the report to combine the evidence and find connections." />
      );
    case "overview":
      return <Overview data={data} base={base} />;
  }

  if (!bundle) {
    return errors.bundle ? (
      <LoadError what="evidence" detail={errors.bundle} />
    ) : (
      <EmptyState title="No evidence was saved" body="This run stopped before it wrote its evidence." />
    );
  }
  if (tab === "email" && bundle.email_incident) return <EmailIntel bundle={bundle} incident={bundle.email_incident} />;
  if (tab === "surface") return <Surface bundle={bundle} run={run} />;
  if (tab === "exposure") return <Exposure bundle={bundle} run={run} />;
  return <People bundle={bundle} run={run} />;
}

function LoadError({ what, detail }: { what: string; detail: string }) {
  return (
    <Notice tone="critical">
      Could not load the {what}: {detail}
    </Notice>
  );
}
