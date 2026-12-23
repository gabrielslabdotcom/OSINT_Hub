import type { Bundle } from "../types";
import { Empty } from "./DnsTable";
import { Ioc } from "./Ioc";

export function EmailIntel({ bundle }: { bundle: Bundle }) {
  const incident = bundle.email_incident;
  if (!incident) {
    return (
      <Empty
        title="No email incident"
        body="Launch Email mode with pasted headers or an .eml upload to build a phishing attack-path dossier."
      />
    );
  }

  const auth = incident.auth_results ?? {};
  return (
    <div className="space-y-8">
      <section>
        <h2 className="stamp text-teal">Email incident</h2>
        <p className="mt-2 max-w-3xl text-sm text-muted">
          Delivery and lure extraction from the message. Treat URLs and IPs as leads to verify.
        </p>
        <dl className="mt-4 space-y-2 border border-line p-4 font-mono text-xs text-muted">
          <div>
            <dt className="text-amber">Subject</dt>
            <dd className="text-paper">{incident.subject || "(none)"}</dd>
          </div>
          <div>
            <dt className="text-amber">From</dt>
            <dd className="text-paper">
              {incident.from_display ? `${incident.from_display} ` : ""}
              {incident.from_address || "(none)"}
              {incident.from_domain ? ` · ${incident.from_domain}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-amber">Return-Path</dt>
            <dd className="text-paper">
              {incident.return_path || "(none)"}
              {incident.return_path_domain ? ` · ${incident.return_path_domain}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-amber">Auth</dt>
            <dd className="text-paper">
              spf={auth.spf || "unknown"} · dkim={auth.dkim || "unknown"} · dmarc={auth.dmarc || "unknown"}
            </dd>
          </div>
          <div>
            <dt className="text-amber">Flags</dt>
            <dd className="text-paper">
              lookalike_google={String(Boolean(incident.lookalike_google))} · ARC={String(Boolean(incident.has_arc))} ·
              X-Google={String(Boolean(incident.has_x_google))}
            </dd>
          </div>
          {incident.sending_ips && incident.sending_ips.length > 0 && (
            <div>
              <dt className="text-amber">Sending IPs</dt>
              <dd className="text-paper">
                {incident.sending_ips.map((ip) => (
                  <span key={ip} className="mr-3">
                    <Ioc value={ip} className="text-teal" />
                  </span>
                ))}
              </dd>
            </div>
          )}
          {incident.investigation_domains && incident.investigation_domains.length > 0 && (
            <div>
              <dt className="text-amber">Investigation domains</dt>
              <dd className="text-paper">{incident.investigation_domains.join(", ")}</dd>
            </div>
          )}
        </dl>
      </section>

      <section>
        <h2 className="stamp text-teal">Phishing URLs</h2>
        {(incident.urls ?? []).length === 0 ? (
          <p className="mt-3 text-sm text-muted">No URLs extracted from the message.</p>
        ) : (
          <ul className="mt-3 space-y-2 border border-line p-4 font-mono text-xs">
            {(incident.urls ?? []).map((url) => (
              <li key={url}>
                <Ioc value={url} className="text-teal" />
              </li>
            ))}
          </ul>
        )}
        {(bundle.redirect_chains ?? []).length > 0 && (
          <div className="mt-4 space-y-2">
            <p className="stamp text-muted">Redirect chains</p>
            {(bundle.redirect_chains ?? []).map((chain) => (
              <p key={chain.entity_id} className="font-mono text-xs text-muted">
                <span className="text-paper">{chain.start_url}</span>
                {" → "}
                <span className="text-teal">{chain.final_url || chain.start_url}</span>
                {chain.final_host ? ` (${chain.final_host})` : ""}
              </p>
            ))}
          </div>
        )}
      </section>

      {(bundle.rdap ?? []).length > 0 && (
        <section>
          <h2 className="stamp text-teal">RDAP</h2>
          <ul className="mt-3 space-y-2 border border-line p-4 font-mono text-xs text-muted">
            {(bundle.rdap ?? []).map((row) => (
              <li key={row.entity_id}>
                <span className="text-paper">{row.domain}</span>
                {row.registrar ? ` · ${row.registrar}` : ""}
                {row.created ? ` · created ${row.created}` : ""}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
