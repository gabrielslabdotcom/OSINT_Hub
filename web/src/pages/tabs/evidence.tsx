import { CertTimeline } from "../../components/CertTimeline";
import { DnsTable } from "../../components/DnsTable";
import {
  BreachTable,
  IpIntelTable,
  LeakTable,
  MailboxTable,
  UrlScanTable,
  VirusTotalSummary,
} from "../../components/ExtraIntel";
import { FindingCards } from "../../components/FindingCards";
import { HostCards } from "../../components/HostCards";
import { HotCveSection } from "../../components/HotCveSection";
import { PeopleIntel } from "../../components/PeopleIntel";
import { SurfaceChips } from "../../components/SurfaceChips";
import { EmptyState } from "../../components/ui/EmptyState";
import { isConfirmed } from "../../lib/risks";
import type { Bundle, RunSummary } from "../../types";

type Props = { bundle: Bundle; run: RunSummary };

function wasSkipped(run: RunSummary, name: string): boolean {
  return run.collectors.find((row) => row.name === name)?.status === "skipped";
}

export function Surface({ bundle }: Props) {
  return (
    <div className="space-y-8">
      <SurfaceChips bundle={bundle} />
      <DnsTable records={bundle.dns_records} />
      <CertTimeline certs={bundle.certificates} />
      {bundle.vt_domain && <VirusTotalSummary vt={bundle.vt_domain} />}
      {Boolean(bundle.ip_intel?.length) && <IpIntelTable rows={bundle.ip_intel ?? []} />}
      {Boolean(bundle.url_scans?.length) && <UrlScanTable rows={bundle.url_scans ?? []} />}
    </div>
  );
}

export function Exposure({ bundle, run }: Props) {
  const matches = bundle.hot_cves ?? [];
  const shodanSkipped = wasSkipped(run, "shodan");
  return (
    <div className="space-y-8">
      <HotCveSection matches={matches} shodanSkipped={shodanSkipped} />
      {Boolean(bundle.leaks?.length) && <LeakTable rows={bundle.leaks ?? []} />}
      <HostCards
        hosts={bundle.hosts}
        skipped={shodanSkipped}
        hotCveIds={matches.filter(isConfirmed).map((hit) => hit.cve_id)}
      />
      {run.mode !== "email" && (
        <FindingCards findings={bundle.github_findings} skipped={wasSkipped(run, "github")} />
      )}
    </div>
  );
}

export function peopleFindings(bundle: Bundle) {
  return (bundle.profile_findings ?? []).filter((row) => row.status !== "not_found");
}

export function People({ bundle }: Props) {
  const leads = peopleFindings(bundle);
  const mailboxes = bundle.emails ?? [];
  const breaches = bundle.breaches ?? [];
  if (!leads.length && !mailboxes.length && !breaches.length) {
    return (
      <EmptyState
        title="No people found"
        body="Hunter and Tomba find mailboxes when their keys are set. Account leads need a People or Domain and people investigation."
      />
    );
  }
  return (
    <div className="space-y-8">
      {leads.length > 0 && <PeopleIntel findings={leads} />}
      {mailboxes.length > 0 && <MailboxTable rows={mailboxes} />}
      {breaches.length > 0 && <BreachTable rows={breaches} />}
    </div>
  );
}
