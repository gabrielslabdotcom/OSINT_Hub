"""RDAP domain lookup (no API key)."""

from __future__ import annotations

import time

import httpx

from osint_hub.collectors.base import client_headers, failed, get_with_retry
from osint_hub.config import Settings
from osint_hub.models import CollectorResult, RdapRecord

BOOTSTRAP = "https://rdap.org/domain/{domain}"


def _entity_name(entity: dict) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and item and item[0] == "fn" and len(item) >= 4:
                return str(item[3])
    return str(entity.get("fn") or entity.get("handle") or "")


def _parse(payload: object, domain: str) -> RdapRecord:
    if not isinstance(payload, dict):
        return RdapRecord(domain=domain)
    events = payload.get("events") or []
    created = updated = expires = ""
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction") or "").lower()
            when = str(event.get("eventDate") or "")
            if action == "registration":
                created = when
            elif action in {"last changed", "last update of rdap database"}:
                updated = when or updated
            elif action == "expiration":
                expires = when
    nameservers: list[str] = []
    for ns in payload.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            nameservers.append(str(ns["ldhName"]).rstrip(".").lower())
    registrar = ""
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        if isinstance(roles, list) and "registrar" in [str(r).lower() for r in roles]:
            registrar = _entity_name(entity)
            break
    status = [str(s) for s in (payload.get("status") or []) if s][:12]
    return RdapRecord(
        domain=domain,
        handle=str(payload.get("handle") or ""),
        registrar=registrar,
        created=created,
        updated=updated,
        expires=expires,
        nameservers=nameservers[:20],
        status=status,
        rdap_url=BOOTSTRAP.format(domain=domain),
    )


async def collect(domain: str, settings: Settings, client: httpx.AsyncClient) -> CollectorResult:
    started = time.perf_counter()
    try:
        response = await get_with_retry(
            client,
            BOOTSTRAP.format(domain=domain),
            headers=client_headers(settings),
            retry_statuses={429, 502, 503},
        )
        if response.status_code == 404:
            return CollectorResult(
                name="rdap",
                status="ok",
                records=0,
                duration_ms=int((time.perf_counter() - started) * 1000),
                data=[],
            )
        if response.status_code >= 400:
            raise RuntimeError(f"RDAP HTTP {response.status_code}")
        row = _parse(response.json(), domain)
    except Exception as exc:  # noqa: BLE001
        return failed("rdap", str(exc), started)
    return CollectorResult(
        name="rdap",
        status="ok",
        records=1,
        duration_ms=int((time.perf_counter() - started) * 1000),
        data=[row],
    )
