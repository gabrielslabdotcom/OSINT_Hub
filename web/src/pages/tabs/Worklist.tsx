import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "../../api";
import { Ioc } from "../../components/Ioc";
import { Badge, type Tone } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, Section } from "../../components/ui/Card";
import { EmptyState, Notice } from "../../components/ui/EmptyState";
import { errorText, formatDate, httpsUrl } from "../../lib/format";
import type { Phase2Dossier, Phase2Person, Phase2Service, Phase2Task } from "../../types";

const CATEGORY: Record<string, { label: string; tone: Tone }> = {
  kev_confirmed: { label: "Confirmed KEV", tone: "critical" },
  shodan_cve: { label: "Shodan CVE", tone: "warning" },
  high_value: { label: "High-value service", tone: "neutral" },
  tls: { label: "TLS issue", tone: "warning" },
  kev_suspected: { label: "Suspected KEV", tone: "warning" },
};

export function Worklist({
  runId,
  dossier,
  loadError,
  canBuild,
  onChange,
}: {
  runId: string;
  dossier: Phase2Dossier | null;
  loadError?: string;
  canBuild: boolean;
  onChange: (next: Phase2Dossier) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function rebuild() {
    setBusy(true);
    setError(null);
    try {
      onChange((await api.buildPhase2(runId)).phase2);
    } catch (err) {
      setError(errorText(err, "Could not build the worklist"));
    } finally {
      setBusy(false);
    }
  }

  async function toggle(task: Phase2Task) {
    setSaving(task.id);
    setError(null);
    try {
      onChange(await api.patchPhase2Task(runId, task.id, task.status === "done" ? "open" : "done"));
    } catch (err) {
      setError(errorText(err, "Could not update this task"));
    } finally {
      setSaving(null);
    }
  }

  const problem = error ?? loadError;
  if (!dossier) {
    return (
      <div className="space-y-4">
        {problem && <Notice tone="critical">{problem}</Notice>}
        <EmptyState
          title="No worklist yet"
          body="The worklist turns exposed services, mail settings, and public mailboxes into checks you can tick off."
          action={
            <Button busy={busy} disabled={!canBuild} onClick={() => void rebuild()}>
              Build worklist
            </Button>
          }
        />
      </div>
    );
  }

  const open = dossier.tasks.filter((task) => task.status !== "done").length;
  return (
    <div className="space-y-8">
      {problem && <Notice tone="critical">{problem}</Notice>}
      <Section
        title="Tasks"
        description={dossier.tasks.length ? `${open} open, ${dossier.tasks.length - open} done` : undefined}
        actions={
          <Button icon={RefreshCw} busy={busy} onClick={() => void rebuild()}>
            Rebuild
          </Button>
        }
      >
        {dossier.tasks.length === 0 ? (
          <EmptyState title="Nothing to check" body="No finding was strong enough to become a task." />
        ) : (
          <Card>
            <ul className="divide-y divide-line">
              {dossier.tasks.map((task) => (
                <TaskRow key={task.id} task={task} saving={saving === task.id} onToggle={() => void toggle(task)} />
              ))}
            </ul>
          </Card>
        )}
      </Section>
      {dossier.services.length > 0 && <Services services={dossier.services} />}
      {dossier.people.length > 0 && <PeopleList people={dossier.people} />}
    </div>
  );
}

function TaskRow({ task, saving, onToggle }: { task: Phase2Task; saving: boolean; onToggle: () => void }) {
  const done = task.status === "done";
  return (
    <li>
      <label className="flex cursor-pointer gap-3 p-4 transition-colors hover:bg-raised">
        <input
          type="checkbox"
          checked={done}
          disabled={saving}
          onChange={onToggle}
          className="mt-0.5 size-4 shrink-0 accent-accent"
        />
        <span className="min-w-0 break-words">
          <span className="flex flex-wrap items-center gap-2">
            <span className={done ? "text-fg-3 line-through" : "font-medium"}>{task.title}</span>
            <Badge>{task.kind.replaceAll("_", " ")}</Badge>
          </span>
          {!done && (
            <>
              <span className="mt-1 block max-w-[80ch] text-fg-3">{task.why}</span>
              {task.next_action && <span className="mt-1 block max-w-[80ch] text-fg-2">Next: {task.next_action}</span>}
            </>
          )}
        </span>
      </label>
    </li>
  );
}

function Services({ services }: { services: Phase2Service[] }) {
  return (
    <Section title="Services to check" count={services.length} description="Confirm the version and exposure of each one.">
      <div className="space-y-3">
        {services.map((service) => {
          const category = CATEGORY[service.category] ?? { label: service.category, tone: "neutral" as const };
          return (
            <Card key={`${service.ip}:${service.port}:${service.rank}`} className="space-y-3 p-4">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <Ioc value={`${service.ip}:${service.port}`} className="font-medium" />
                <Badge tone={category.tone}>{category.label}</Badge>
                {service.ssl_expired && <Badge tone="warning">Expired certificate</Badge>}
                {service.ssl_self_signed && <Badge>Self-signed</Badge>}
                {service.tags.map((tag) => (
                  <Badge key={tag}>{tag}</Badge>
                ))}
              </div>
              <p className="break-words text-fg-2">
                {[service.product, service.version, service.title, service.server].filter(Boolean).join(", ") || "Unidentified service"}
              </p>
              <p className="break-words text-fg-3">
                {[...service.hostnames, service.location, service.last_seen && `seen ${formatDate(service.last_seen)}`]
                  .filter(Boolean)
                  .join(", ")}
              </p>
              {service.kev.map((hit) => (
                <p key={hit.cve_id} className="max-w-[80ch] text-fg-2">
                  <span className="font-medium text-fg">{hit.cve_id}</span> {hit.name}. {hit.required_action}
                </p>
              ))}
              {service.cves.length > 0 && (
                <p className="flex flex-wrap gap-x-3 gap-y-1">
                  {service.cves.map((cve) => (
                    <a
                      key={cve}
                      className="font-mono text-[0.8125rem] text-accent hover:underline"
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {cve}
                    </a>
                  ))}
                </p>
              )}
              {service.evidence && <p className="break-words text-fg-3">{service.evidence}</p>}
              {service.tasks.length > 0 && (
                <ol className="max-w-[80ch] list-decimal space-y-1 pl-5 text-fg-2">
                  {service.tasks.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ol>
              )}
              {service.defender_check && <p className="max-w-[80ch] text-fg-3">Defender check: {service.defender_check}</p>}
            </Card>
          );
        })}
      </div>
    </Section>
  );
}

function PeopleList({ people }: { people: Phase2Person[] }) {
  return (
    <Section title="People to review" count={people.length} description="Public mailboxes, ordered by role and breach history.">
      <Card>
        <ul className="divide-y divide-line">
          {people.map((person) => (
            <li key={person.email} className="p-4">
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                {person.full_name !== person.email && <span className="font-medium">{person.full_name}</span>}
                <Ioc value={person.email} />
                {person.phone && <Ioc value={person.phone} />}
                {person.breaches.length > 0 && <Badge tone="warning">In breaches: {person.breaches.join(", ")}</Badge>}
              </div>
              <p className="mt-1 text-fg-3">
                {[person.position, person.department, person.seniority, person.source].filter(Boolean).join(", ")}
              </p>
              <p className="mt-1 max-w-[80ch] text-fg-2">{person.why}</p>
              <div className="mt-1 flex flex-wrap gap-x-4">
                {[person.linkedin, ...(person.social_profiles ?? []).slice(0, 4)].filter(Boolean).map((profile) => {
                  const href = httpsUrl(profile);
                  return href ? (
                    <a key={profile} href={href} target="_blank" rel="noreferrer" className="break-all text-accent hover:underline">
                      {new URL(href).hostname}
                    </a>
                  ) : (
                    <Ioc key={profile} value={profile} />
                  );
                })}
              </div>
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  );
}
