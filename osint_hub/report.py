"""Consolidate a bundle + correlations into markdown (lab Step 2 shape)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from osint_hub.correlate import correlate, extra_txt_hints
from osint_hub.models import Bundle, Correlation, HotCveMatch
from osint_hub.util import dump_model, read_json, write_json


def _plain(value: object, *, limit: int = 400) -> str:
    """Neutralize HTML/markdown metacharacters in collector-controlled strings."""
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "'").replace("[", "(").replace("]", ")")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _one_line(value: object, *, limit: int = 400) -> str:
    return " ".join(_plain(value, limit=limit).split())


def _append_hot_cve(sections: list[str], hit: HotCveMatch) -> None:
    product = " ".join(part for part in (hit.vendor, hit.product) if part).strip() or "unknown product"
    sections.append(
        f"  {_one_line(hit.cve_id)}  {_one_line(product)}  added {_one_line(hit.date_added or 'unknown')}  "
        f"via {_one_line(hit.source)}  on {_one_line(hit.matched_service)}"
    )
    if hit.name:
        sections.append(f"    {_one_line(hit.name)}")
    if hit.evidence:
        sections.append(f"    Evidence: {_one_line(hit.evidence, limit=600)}")
    if hit.confidence == "confirmed":
        sections.append(
            f"    Known-exploited CVE listed by CISA on {_one_line(hit.date_added or 'an unknown date')}; "
            "confirm patch/exposure on this host."
        )
    else:
        sections.append("    Possible product overlap — confirm version/patch; not a verified CVE on this host.")


def _collector_execution_section(rows: list[dict[str, Any]] | None) -> list[str]:
    if not rows:
        return []
    lines = [
        "",
        "## Collector execution",
        "  status=ok with records=0 means the collector ran but found nothing (API keys were used where required).",
        "  status=skipped usually means a missing API key — see error column.",
    ]
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = _one_line(row.get("name") or "unknown")
        status = _one_line(row.get("status") or "unknown")
        records = row.get("records", 0)
        err = row.get("error")
        tail = f", error={_one_line(err, limit=120)}" if err else ""
        lines.append(f"  {name}: status={status}, records={records}{tail}")
    return lines


def build_report(
    bundle: Bundle,
    correlations: list[Correlation] | None = None,
    *,
    collector_rows: list[dict[str, Any]] | None = None,
) -> str:
    correlations = correlations if correlations is not None else correlate(bundle)
    label = bundle.target_label or bundle.domain or "unknown"
    mode = bundle.mode or "domain"
    has_domain = mode in {"domain", "both", "email"} and bool(bundle.domain)
    sections: list[str] = [
        f"# OSINT Report: {_one_line(label)}",
        f"Target: {_one_line(label)}",
        f"Mode: {_one_line(mode)}",
        f"Collection Date: {_one_line(bundle.collected_at)}",
        "",
    ]
    sections.extend(_collector_execution_section(collector_rows))

    incident = bundle.email_incident
    if incident:
        sections.append("## Email incident (delivery)")
        sections.append(f"  Subject: {_one_line(incident.subject, limit=300)}")
        sections.append(f"  Date: {_one_line(incident.date)}")
        sections.append(f"  Message-ID: {_one_line(incident.message_id, limit=300)}")
        sections.append(
            f"  From: {_one_line(incident.from_display)} <{_one_line(incident.from_address)}> "
            f"domain={_one_line(incident.from_domain)}"
        )
        sections.append(
            f"  Return-Path: {_one_line(incident.return_path)} domain={_one_line(incident.return_path_domain)}"
        )
        auth = incident.auth_results
        sections.append(
            f"  Auth: spf={_one_line(auth.spf or 'unknown')} dkim={_one_line(auth.dkim or 'unknown')} "
            f"dmarc={_one_line(auth.dmarc or 'unknown')}"
        )
        if incident.sending_ips:
            sections.append(f"  Sending IPs: {', '.join(_one_line(ip) for ip in incident.sending_ips)}")
        sections.append(
            f"  Lookalike Google display: {incident.lookalike_google}  "
            f"ARC={incident.has_arc}  X-Google={incident.has_x_google}"
        )
        if incident.investigation_domains:
            sections.append(
                "  Investigation domains: "
                + ", ".join(_one_line(item) for item in incident.investigation_domains)
            )
        sections.append(f"  Fingerprint: {_one_line(incident.fingerprint)}")
        sections.append("")

        sections.append("## Phishing URLs")
        if not incident.urls and not bundle.redirect_chains:
            sections.append("  (none extracted)")
        for url in incident.urls:
            sections.append(f"  URL: {_one_line(url, limit=500)}")
        for chain in bundle.redirect_chains:
            hops = " -> ".join(_one_line(hop.url, limit=120) for hop in chain.hops[:6]) or _one_line(chain.start_url)
            sections.append(
                f"  Redirect: {_one_line(chain.start_url, limit=200)} => {_one_line(chain.final_url, limit=200)} "
                f"(host={_one_line(chain.final_host)})"
            )
            if hops:
                sections.append(f"    hops: {hops}")
            if chain.blocked_reason:
                sections.append(f"    final URL not requested: {_one_line(chain.blocked_reason)}")
        for row in bundle.vt_urls:
            if not isinstance(row, dict):
                continue
            sections.append(
                f"  VT URL: {_one_line(row.get('url'), limit=300)}  "
                f"malicious={row.get('malicious', 0)} suspicious={row.get('suspicious', 0)}"
            )
        sections.append("")

    if bundle.rdap:
        sections.append("## RDAP / registration")
        for row in bundle.rdap:
            sections.append(
                f"  {_one_line(row.domain)}  registrar={_one_line(row.registrar or 'unknown')}  "
                f"created={_one_line(row.created or 'unknown')}  expires={_one_line(row.expires or 'unknown')}"
            )
            if row.nameservers:
                sections.append("    NS: " + ", ".join(_one_line(ns) for ns in row.nameservers[:8]))
        sections.append("")

    if has_domain:
        sections.append("## DNS Records")
    if has_domain and not bundle.dns_records:
        sections.append("  (none)")
    for record in bundle.dns_records:
        if record.priority is not None:
            sections.append(
                f"  {_one_line(record.rtype)}: {_one_line(record.name)} -> {_one_line(record.value)} "
                f"(priority {record.priority})"
            )
        else:
            sections.append(f"  {_one_line(record.rtype)}: {_one_line(record.name)} -> {_one_line(record.value)}")

    if has_domain:
        hints = extra_txt_hints(bundle.dns_records)
        if hints:
            sections.append("")
            sections.append("## DNS TXT hints")
            for hint in hints:
                sections.append(f"  - {_one_line(hint, limit=600)}")

        sections.append("")
        sections.append("## Certificate Transparency Logs")
        if not bundle.certificates:
            sections.append("  (none)")
        for cert in bundle.certificates:
            sections.append(
                f"  CN={_one_line(cert.common_name)}  Issuer={_one_line(cert.issuer)}  "
                f"Expires={_one_line(cert.not_after)}"
            )

        sections.append("")
        sections.append("## Discovered hostnames")
        for name in bundle.discovered_hostnames:
            sections.append(f"  - {_one_line(name)}")

        sections.append("")
        sections.append("## GitHub Exposure")
        if not bundle.github_findings:
            sections.append("  (none — collector skipped or no hits)")
        for finding in bundle.github_findings:
            sections.append(f"  Repo: {_one_line(finding.repo)}  File: {_one_line(finding.file)}")
            sections.append(f"  Match: {_plain(finding.match, limit=1200)}")
            sections.append(f"  Author: {_one_line(finding.author or 'N/A')}")
            if finding.url:
                sections.append(f"  URL: {_one_line(finding.url, limit=500)}")
            sections.append("")

        sections.append("## Internet-Facing Services")
        attributed = [host for host in bundle.hosts if host.in_scope and host.services]
        shared = [host for host in bundle.hosts if not host.in_scope or not host.services]
        services = [svc for host in attributed for svc in host.services if svc.in_scope]
        if not services:
            sections.append(
                "  (none attributed — no resolvable A/AAAA for Shodan host lookup and no in-scope service banners)"
            )
        for host in attributed:
            org = f"  org={_one_line(host.org)}" if host.org else ""
            asn = f"  asn={_one_line(host.asn)}" if host.asn else ""
            if org or asn:
                sections.append(f"  {_one_line(host.ip)}{org}{asn}")
            for svc in host.services:
                if not svc.in_scope:
                    continue
                title = svc.http_title or svc.banner or "N/A"
                sections.append(
                    f'  {_one_line(svc.ip)}:{svc.port}  {_one_line(svc.service)}  "{_one_line(title)}"'
                )

        if shared:
            sections.append("")
            sections.append("## Shared / CDN IPs (not attributed)")
            for host in shared:
                org = host.org or "unknown"
                asn = host.asn or "unknown"
                sections.append(f"  {_one_line(host.ip)}  org={_one_line(org)}  asn={_one_line(asn)}")

        confirmed = [hit for hit in bundle.hot_cves if hit.confidence == "confirmed"]
        suspected = [hit for hit in bundle.hot_cves if hit.confidence != "confirmed"]
        sections.append("")
        sections.append("## Hot / known-exploited CVEs")
        if not bundle.hosts:
            sections.append(
                "  (no attributed hosts — Hot CVE matching needs resolvable services; "
                "check Collector execution for Shodan status)"
            )
        elif not bundle.hot_cves:
            sections.append("  (none matched against CISA KEV)")
        else:
            if confirmed:
                sections.append("  Confirmed (Shodan CVE tag ∩ CISA KEV on an attributed host):")
                for hit in confirmed:
                    _append_hot_cve(sections, hit)
            if suspected:
                sections.append("  Suspected (product fingerprint only — not a verified CVE on this host):")
                for hit in suspected:
                    _append_hot_cve(sections, hit)

    if bundle.emails:
        sections.append("")
        sections.append("## Mailboxes")
        for row in bundle.emails:
            name = " ".join(part for part in (row.first_name, row.last_name) if part)
            extra = " ".join(
                part
                for part in (name, row.position, row.department, row.seniority, row.type, row.source)
                if part
            )
            sections.append(f"  {_one_line(row.email)}" + (f"  {_one_line(extra)}" if extra else ""))
            if row.phone:
                sections.append(f"    phone {_one_line(row.phone)}")
            if row.linkedin:
                sections.append(f"    {_one_line(row.linkedin)}")
    if bundle.breaches:
        sections.append("")
        sections.append("## Breach memberships (HIBP)")
        for row in bundle.breaches:
            sections.append(
                f"  {_one_line(row.email)}  {_one_line(row.name)}"
                + (f"  {_one_line(row.breach_date)}" if row.breach_date else "")
            )
    if bundle.ip_intel:
        sections.append("")
        sections.append("## IP intel")
        for row in bundle.ip_intel:
            bits = [_one_line(row.ip)]
            if row.org:
                bits.append(_one_line(row.org))
            if row.asn:
                bits.append(_one_line(row.asn))
            if row.greynoise_classification:
                bits.append(f"greynoise={_one_line(row.greynoise_classification)}")
            if row.abuse_score is not None:
                bits.append(f"abuse={row.abuse_score}")
            sections.append("  " + "  ".join(bits))
    if bundle.url_scans:
        sections.append("")
        sections.append("## URLScan")
        for row in bundle.url_scans:
            sections.append(
                f'  {_one_line(row.url, limit=500)}  {_one_line(row.ip)}  "{_one_line(row.title or "N/A")}"'
            )
    if bundle.leaks:
        sections.append("")
        sections.append("## LeakIX events (metadata only)")
        for row in bundle.leaks:
            host = row.hostname or row.ip
            sections.append(
                f"  {_one_line(host)}:{row.port}  {_one_line(row.kind)}  {_one_line(row.plugin or row.event)}"
            )
    if bundle.vt_domain:
        vt = bundle.vt_domain
        sections.append("")
        sections.append("## VirusTotal domain")
        sections.append(
            f"  malicious={vt.malicious} suspicious={vt.suspicious} harmless={vt.harmless} undetected={vt.undetected}"
        )
        if vt.categories:
            sections.append("  categories: " + ", ".join(_one_line(item) for item in vt.categories))

    if bundle.profile_findings:
        sections.append("")
        sections.append("## People OSINT (User Scanner)")
        for row in bundle.profile_findings:
            sections.append(
                f"  {_one_line(row.seed_type)}:{_one_line(row.seed)}  {_one_line(row.platform)}  "
                f"{_one_line(row.status)}"
                + (f"  {_one_line(row.url, limit=500)}" if row.url else "")
            )

    sections.append("")
    sections.append("## Deterministic correlations")
    if not correlations:
        sections.append("  (none fired)")
    for rel in correlations:
        sections.append(f"  Data points: {', '.join(_one_line(point) for point in rel.data_points)}")
        sections.append(f"  Connection:  {_one_line(rel.relationship, limit=600)}")
        sections.append(f"  Relevance:   {_one_line(rel.offensive_relevance, limit=600)}")
        sections.append("")

    return "\n".join(sections).rstrip() + "\n"


def write_report(run_dir: Path, bundle: Bundle) -> tuple[Path, Path, list[Correlation]]:
    from osint_hub.phase2 import write_phase2

    correlations = correlate(bundle)
    write_json(run_dir / "correlations.json", [dump_model(item) for item in correlations])
    manifest_path = run_dir / "manifest.json"
    manifest = read_json(manifest_path) if manifest_path.is_file() else {}
    collectors = manifest.get("collectors") if isinstance(manifest, dict) else None
    collector_rows = collectors if isinstance(collectors, list) else None
    markdown = build_report(bundle, correlations, collector_rows=collector_rows)
    report_path = run_dir / "report.md"
    report_path.write_text(markdown, encoding="utf-8")
    write_phase2(run_dir, bundle, correlations)
    return report_path, run_dir / "correlations.json", correlations
