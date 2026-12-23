import type { ReactNode } from "react";
import { formatDate } from "../lib/format";
import type { Bundle, EmailAuthResults, EmailIncident } from "../types";
import { Ioc } from "./Ioc";
import { Badge, type Tone } from "./ui/Badge";
import { Card, Section } from "./ui/Card";

function authTone(result: string | undefined): Tone {
  if (result === "pass") return "ok";
  if (result && /fail/.test(result)) return "critical";
  return "neutral";
}

export function AuthBadges({ auth }: { auth: EmailAuthResults | undefined }) {
  return (
    <span className="flex flex-wrap gap-1.5">
      {(["spf", "dkim", "dmarc"] as const).map((key) => (
        <Badge key={key} tone={authTone(auth?.[key])}>
          {key.toUpperCase()} {auth?.[key] || "unknown"}
        </Badge>
      ))}
    </span>
  );
}

export function EmailIntel({ bundle, incident }: { bundle: Bundle; incident: EmailIncident }) {
  const urls = incident.urls ?? [];
  const chains = bundle.redirect_chains ?? [];
  const rdap = bundle.rdap ?? [];
  const ips = incident.sending_ips ?? [];
  const domains = incident.investigation_domains ?? [];
  const flags = [
    incident.lookalike_google && "Imitates Google",
    incident.has_arc && "Has ARC headers",
    incident.has_x_google && "Has X-Google headers",
  ].filter(Boolean) as string[];

  return (
    <div className="space-y-8">
      <Section title="Message" description="Extracted from the message itself. Senders can forge most of these fields.">
        <Card>
          <dl className="divide-y divide-line">
            <Field label="Subject">{incident.subject || "None"}</Field>
            <Field label="From">
              {incident.from_display && <span className="mr-2">{incident.from_display}</span>}
              {incident.from_address ? <Ioc value={incident.from_address} /> : "None"}
            </Field>
            <Field label="Return path">{incident.return_path ? <Ioc value={incident.return_path} /> : "None"}</Field>
            <Field label="Authentication">
              <AuthBadges auth={incident.auth_results} />
            </Field>
            {flags.length > 0 && (
              <Field label="Signals">
                <span className="flex flex-wrap gap-1.5">
                  {flags.map((flag) => (
                    <Badge key={flag} tone={flag === "Imitates Google" ? "warning" : "neutral"}>
                      {flag}
                    </Badge>
                  ))}
                </span>
              </Field>
            )}
            {ips.length > 0 && (
              <Field label="Sending addresses">
                <Values values={ips} />
              </Field>
            )}
            {domains.length > 0 && (
              <Field label="Domains checked">
                <Values values={domains} />
              </Field>
            )}
          </dl>
        </Card>
      </Section>

      <Section title="Links" count={urls.length} description="Treat these as hostile. Select one to copy it.">
        <Card>
          <ul className="divide-y divide-line">
            {urls.map((url) => (
              <li key={url} className="px-4 py-2">
                <Ioc value={url} />
              </li>
            ))}
            {urls.length === 0 && <li className="px-4 py-3 text-fg-3">No links in this message.</li>}
          </ul>
        </Card>
      </Section>

      {chains.length > 0 && (
        <Section title="Redirects" count={chains.length}>
          <Card className="divide-y divide-line">
            {chains.map((chain) => (
              <div key={chain.entity_id} className="px-4 py-3">
                <ol className="space-y-1">
                  {(chain.hops ?? []).map((hop, index) => (
                    <li key={`${hop.url}-${index}`} className="flex gap-3">
                      <span className="w-8 shrink-0 tabular-nums text-fg-3">{hop.status_code}</span>
                      <Ioc value={hop.url} />
                    </li>
                  ))}
                </ol>
                {chain.blocked_reason ? (
                  <div className="mt-2 flex flex-wrap items-baseline gap-2">
                    <Badge tone="warning">Not requested</Badge>
                    <Ioc value={chain.final_url || chain.start_url} />
                    <span className="text-fg-3">{chain.blocked_reason}</span>
                  </div>
                ) : (
                  !(chain.hops ?? []).length && (
                    <p className="text-fg-3">
                      No response from <Ioc value={chain.start_url} />
                    </p>
                  )
                )}
              </div>
            ))}
          </Card>
        </Section>
      )}

      {rdap.length > 0 && (
        <Section title="Domain registration" count={rdap.length}>
          <Card>
            <ul className="divide-y divide-line">
              {rdap.map((row) => (
                <li key={row.entity_id} className="flex flex-wrap items-baseline gap-x-4 gap-y-1 px-4 py-2.5">
                  <Ioc value={row.domain} />
                  <span className="text-fg-3">
                    {[row.registrar, row.created && `created ${formatDate(row.created)}`].filter(Boolean).join(", ")}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </Section>
      )}
    </div>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 px-4 py-2.5 sm:grid-cols-[10rem_minmax(0,1fr)]">
      <dt className="text-fg-3">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function Values({ values }: { values: string[] }) {
  return (
    <span className="flex flex-wrap gap-x-4 gap-y-1">
      {values.map((value) => (
        <Ioc key={value} value={value} />
      ))}
    </span>
  );
}
