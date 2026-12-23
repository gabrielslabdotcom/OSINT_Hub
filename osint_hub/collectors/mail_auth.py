"""Explicit SPF / DMARC (and optional DKIM selector) DNS lookups."""

from __future__ import annotations

import asyncio
import time

import dns.exception
import dns.resolver

from osint_hub.config import Settings
from osint_hub.models import CollectorResult, DnsRecord


def _resolve_txt(name: str, resolver: dns.resolver.Resolver) -> list[DnsRecord]:
    records: list[DnsRecord] = []
    try:
        answers = resolver.resolve(name, "TXT")
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return records
    for rr in answers:
        text = "".join(
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
            for part in rr.strings
        )
        records.append(DnsRecord(name=name, rtype="TXT", value=text))
    return records


def _resolve_sync(domain: str, dkim_selectors: list[str] | None) -> list[DnsRecord]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    resolver.timeout = 5.0
    records: list[DnsRecord] = []
    seen: set[tuple[str, str, str]] = set()
    names = [domain, f"_dmarc.{domain}"]
    for selector in dkim_selectors or []:
        sel = (selector or "").strip().lower()
        if sel and sel.replace("-", "").replace("_", "").isalnum():
            names.append(f"{sel}._domainkey.{domain}")
    for name in names:
        for record in _resolve_txt(name, resolver):
            key = (record.name, record.rtype, record.value)
            if key in seen:
                continue
            seen.add(key)
            records.append(record)
    return records


async def collect(
    domain: str,
    settings: Settings,
    *,
    dkim_selectors: list[str] | None = None,
) -> CollectorResult:
    _ = settings
    started = time.perf_counter()
    try:
        records = await asyncio.to_thread(_resolve_sync, domain, dkim_selectors)
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            name="mail_auth",
            status="error",
            error=str(exc),
            duration_ms=int((time.perf_counter() - started) * 1000),
            data=[],
        )
    return CollectorResult(
        name="mail_auth",
        status="ok",
        records=len(records),
        duration_ms=int((time.perf_counter() - started) * 1000),
        data=records,
    )
