import { useState, type DragEvent, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { FileUp, Trash2 } from "lucide-react";
import { api } from "../api";
import { Button, IconButton } from "../components/ui/Button";
import { Card, Section } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { EmptyState, Notice } from "../components/ui/EmptyState";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { useHub } from "../hooks/useHub";
import { errorText, formatDateTime, modeLabel, plural, runLabel } from "../lib/format";
import type { InvestigationMode, RunSummary, ScanDepth } from "../types";

type AnalyzeChoice = "none" | "local" | "claude";
type FieldName = "domain" | "seeds" | "email";

const MAX_EMAIL_CHARS = 512_000;

const MODE_HELP: Record<InvestigationMode, string> = {
  domain: "Maps an organization's hostnames, certificates, services, and leaks.",
  people: "Looks for accounts tied to email addresses or usernames.",
  both: "Maps the domain, then looks for accounts tied to the mailboxes it finds.",
  email: "Traces a suspicious message: who sent it, where its links lead, and what is behind them.",
};

function splitLines(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function Launch() {
  return (
    <div className="grid items-start gap-10 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <LaunchForm />
      <Recent />
    </div>
  );
}

function LaunchForm() {
  const navigate = useNavigate();
  const { status } = useHub();
  const [mode, setMode] = useState<InvestigationMode>("domain");
  const [domain, setDomain] = useState("");
  const [emails, setEmails] = useState("");
  const [usernames, setUsernames] = useState("");
  const [rawEmail, setRawEmail] = useState("");
  const [scanDepth, setScanDepth] = useState<ScanDepth>("standard");
  const [analyze, setAnalyze] = useState<AnalyzeChoice>("none");
  const [invalid, setInvalid] = useState<{ field: FieldName; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const needsDomain = mode === "domain" || mode === "both";
  const needsPeople = mode === "people" || mode === "both";
  const peopleMissing = needsPeople && status != null && !status.collectors.user_scanner?.configured;
  const ollama = Boolean(status?.llm.local?.reachable);
  const claude = Boolean(status?.llm.claude?.reachable);

  function changeMode(next: InvestigationMode) {
    setMode(next);
    setInvalid(null);
    setError(null);
  }

  function validate(): { field: FieldName; text: string } | null {
    if (needsDomain && !/^[^\s.]+(\.[^\s.]+)+$/.test(domain.trim())) {
      return { field: "domain", text: "Enter a domain, such as corp.example." };
    }
    const bad = needsPeople && splitLines(emails).find((item) => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(item));
    if (bad) return { field: "seeds", text: `“${bad}” is not a complete email address.` };
    if (mode === "people" && !splitLines(emails).length && !splitLines(usernames).length) {
      return { field: "seeds", text: "Enter at least one email address or username." };
    }
    if (mode === "email" && !rawEmail.trim()) return { field: "email", text: "Paste the message headers or add an .eml file." };
    if (mode === "email" && rawEmail.length > MAX_EMAIL_CHARS) {
      return { field: "email", text: "This message is over 512,000 characters. Paste the headers and links only." };
    }
    return null;
  }

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    const problem = validate();
    setInvalid(problem);
    if (problem) {
      document.getElementById(`${problem.field}-input`)?.focus();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const job = await api.investigate({
        mode,
        domain: needsDomain ? domain.trim() : undefined,
        emails: needsPeople ? splitLines(emails) : [],
        usernames: needsPeople ? splitLines(usernames) : [],
        scan_depth: scanDepth,
        analyze: mode === "people" ? "none" : analyze,
        raw_email: mode === "email" ? rawEmail : undefined,
      });
      navigate(`/jobs/${job.job_id}`);
    } catch (err) {
      setError(errorText(err, "Could not start the investigation"));
      setBusy(false);
    }
  }

  const invalidText = (field: FieldName) => (invalid?.field === field ? invalid.text : undefined);

  return (
    <section>
      <h1 className="text-2xl font-semibold tracking-tight">New investigation</h1>
      <p className="mt-1 text-fg-3">Only investigate targets you are authorized to assess.</p>

      <form onSubmit={(event) => void onSubmit(event)} noValidate className="mt-6 space-y-6">
        <div>
          <SegmentedControl
            legend="What are you investigating?"
            value={mode}
            onChange={changeMode}
            options={[
              { value: "domain", label: "Domain" },
              { value: "people", label: "People" },
              { value: "both", label: "Domain and people" },
              { value: "email", label: "Email" },
            ]}
          />
          <p className="mt-2 text-fg-3">{MODE_HELP[mode]}</p>
        </div>

        {needsDomain && (
          <Field id="domain-input" label="Domain" error={invalidText("domain")}>
            <input
              id="domain-input"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
              placeholder="corp.example"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-invalid={invalid?.field === "domain"}
              aria-describedby="domain-input-error"
              className="field min-h-11 text-base"
            />
          </Field>
        )}

        {needsPeople && (
          <div>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="seeds-input" label={mode === "both" ? "Email addresses (optional)" : "Email addresses"} hint="One per line">
                <textarea
                  id="seeds-input"
                  value={emails}
                  onChange={(event) => setEmails(event.target.value)}
                  placeholder={"alice@corp.example\nbob@corp.example"}
                  rows={4}
                  spellCheck={false}
                  aria-invalid={invalid?.field === "seeds"}
                  aria-describedby="seeds-error"
                  className="field"
                />
              </Field>
              <Field id="usernames-input" label={mode === "both" ? "Usernames (optional)" : "Usernames"} hint="One per line">
                <textarea
                  id="usernames-input"
                  value={usernames}
                  onChange={(event) => setUsernames(event.target.value)}
                  placeholder={"alice\nbob.smith"}
                  rows={4}
                  spellCheck={false}
                  className="field"
                />
              </Field>
            </div>
            <p id="seeds-error" role="alert" className="text-critical">
              {invalidText("seeds")}
            </p>
          </div>
        )}

        {mode === "email" && (
          <EmailInput value={rawEmail} onChange={setRawEmail} error={invalidText("email")} />
        )}

        {needsPeople && (
          <div>
            <SegmentedControl
              legend="Account search"
              value={scanDepth}
              onChange={setScanDepth}
              options={[
                { value: "quick", label: "Quick" },
                { value: "standard", label: "Standard" },
                { value: "full", label: "Full" },
              ]}
            />
            {scanDepth === "full" && (
              <p className="mt-2 text-fg-3">Checks many more sites. Takes several minutes and returns more false matches.</p>
            )}
          </div>
        )}

        {mode === "people" ? (
          <p className="text-fg-3">AI analysis is not available for people-only investigations.</p>
        ) : (
          <div>
            <SegmentedControl
              legend="AI analysis"
              value={analyze}
              onChange={setAnalyze}
              options={[
                { value: "none", label: "None" },
                { value: "local", label: ollama ? "Ollama" : "Ollama (not reachable)", disabled: !ollama },
                { value: "claude", label: claude ? "Claude" : "Claude (not ready)", disabled: !claude },
              ]}
            />
            {analyze === "claude" && (
              <p className="mt-2 text-fg-3">The report is sent to Anthropic, including target names and addresses.</p>
            )}
          </div>
        )}

        {peopleMissing && (
          <Notice tone="warning">
            People searches need User Scanner. Install it with{" "}
            <code className="font-mono text-[0.8125rem]">pip install -e &quot;.[web,people]&quot;</code>
          </Notice>
        )}
        {error && <Notice tone="critical">{error}</Notice>}

        <Button type="submit" variant="primary" busy={busy} disabled={peopleMissing} className="min-h-11 px-5">
          Start investigation
        </Button>
      </form>
    </section>
  );
}

function Field({
  id,
  label,
  hint,
  error,
  children,
}: {
  id: string;
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <div>
      <div className="mb-1.5 flex justify-between gap-3">
        <label htmlFor={id} className="font-medium">
          {label}
        </label>
        {hint && <span className="text-fg-3">{hint}</span>}
      </div>
      {children}
      <p id={`${id}-error`} role="alert" className="mt-1 text-critical empty:hidden">
        {error}
      </p>
    </div>
  );
}

function EmailInput({ value, onChange, error }: { value: string; onChange: (value: string) => void; error?: string }) {
  const [dragging, setDragging] = useState(false);
  const [fileNote, setFileNote] = useState<string | null>(null);

  async function read(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_EMAIL_CHARS * 2) {
      setFileNote(`${file.name} is too large. Paste its headers and links instead.`);
      return;
    }
    try {
      onChange(await file.text());
      setFileNote(`Loaded ${file.name}`);
    } catch {
      setFileNote(`Could not read ${file.name}`);
    }
  }

  function onDrop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    void read(event.dataTransfer.files[0]);
  }

  return (
    <div
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
    >
      <Field id="email-input" label="Message headers or .eml" error={error}>
        <textarea
          id="email-input"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder="Paste the full headers or message, or drop an .eml file here"
          rows={12}
          spellCheck={false}
          aria-invalid={Boolean(error)}
          aria-describedby="email-input-error"
          className={`field font-mono text-[0.8125rem] ${dragging ? "border-accent! bg-raised!" : ""}`}
        />
      </Field>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 rounded-md border border-line-strong bg-raised px-3 transition-colors hover:bg-hover has-focus-visible:outline-2 has-focus-visible:outline-accent">
          <FileUp className="size-4" aria-hidden />
          Choose .eml file
          <input
            type="file"
            accept=".eml,message/rfc822,text/plain"
            className="sr-only"
            onChange={(event) => {
              void read(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </label>
        <span role="status" className="text-fg-3">
          {fileNote}
        </span>
      </div>
      <p className="mt-3 max-w-[70ch] text-fg-3">
        Remove personal addresses first. The message is parsed on this machine, but its domains, addresses, and links are
        looked up with your configured sources, and its links are requested from your IP address.
      </p>
    </div>
  );
}

function Recent() {
  const { runs, runsError, refreshRuns } = useHub();
  const [removing, setRemoving] = useState<RunSummary | null>(null);
  const [clearing, setClearing] = useState(false);

  return (
    <Section
      title="Recent dossiers"
      count={runs?.length || undefined}
      actions={
        runs?.length ? (
          <Button variant="ghost" onClick={() => setClearing(true)}>
            Delete all
          </Button>
        ) : undefined
      }
    >
      {runsError && <Notice tone="critical">{runsError}</Notice>}
      {!runs && !runsError && <div className="h-32 animate-pulse rounded-lg bg-surface" role="status" aria-label="Loading dossiers" />}
      {runs?.length === 0 && <EmptyState title="No dossiers yet" body="Finished investigations are listed here." />}
      {runs && runs.length > 0 && (
        <Card>
          <ul className="max-h-[36rem] divide-y divide-line overflow-y-auto">
            {runs.map((run) => {
              const failed = run.collectors.filter((row) => row.status === "error").length;
              return (
                <li key={run.run_id} className="relative flex items-center gap-2 py-1 pr-2 transition-colors hover:bg-raised">
                  <div className="min-w-0 flex-1 px-4 py-2">
                    <Link
                      to={`/runs/${run.run_id}`}
                      className="block truncate font-medium after:absolute after:inset-0 -outline-offset-2"
                    >
                      {runLabel(run)}
                    </Link>
                    <p className="text-fg-3">
                      {modeLabel(run.mode)}, {formatDateTime(run.started_at) || run.run_id}
                    </p>
                    {failed > 0 && <p className="text-xs text-fg-3">{plural(failed, "source")} failed</p>}
                  </div>
                  <IconButton
                    icon={Trash2}
                    label={`Delete ${runLabel(run)}`}
                    className="relative z-[1]"
                    onClick={() => setRemoving(run)}
                  />
                </li>
              );
            })}
          </ul>
        </Card>
      )}

      <ConfirmDialog
        open={removing != null}
        title="Delete this dossier?"
        body={
          <>
            <p>
              This permanently deletes <span className="font-medium text-fg">{removing && runLabel(removing)}</span> and all
              of its files from disk. You cannot undo it.
            </p>
            <p className="mt-2 break-all font-mono text-xs text-fg-3">{removing?.run_id}</p>
          </>
        }
        confirmLabel="Delete dossier"
        onClose={() => setRemoving(null)}
        onConfirm={async () => {
          if (removing) await api.deleteRun(removing.run_id);
          await refreshRuns();
        }}
      />
      <ConfirmDialog
        open={clearing}
        title="Delete all dossiers?"
        body={`This permanently deletes ${plural(runs?.length ?? 0, "dossier")} and all of their files from disk. You cannot undo it.`}
        confirmLabel="Delete all"
        onClose={() => setClearing(false)}
        onConfirm={async () => {
          await api.deleteAllRuns();
          await refreshRuns();
        }}
      />
    </Section>
  );
}
