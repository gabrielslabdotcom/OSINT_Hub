"""URLScan domain search and live URL submit. Requires URLSCAN_API_KEY."""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlparse

import httpx

from osint_hub.collectors.base import client_headers, failed, get_with_retry, post_with_retry, skipped
from osint_hub.config import Settings
from osint_hub.models import CollectorResult, UrlScanRecord
from osint_hub.util import is_in_scope

URL = "https://urlscan.io/api/v1/search/"
SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"
CAP = 15
SUBMIT_CAP = 3
POLL_ATTEMPTS = 8
POLL_SLEEP = 2.5


def _host_from_url(value: str) -> str:
    try:
        return (urlparse(value).hostname or "").strip(".").lower()
    except Exception:  # noqa: BLE001
        return ""


def _rows(payload: object, domain: str) -> list[UrlScanRecord]:
    if not isinstance(payload, dict):
        return []
    found: list[UrlScanRecord] = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        url = str(page.get("url") or item.get("task", {}).get("url") or "")
        host = _host_from_url(url)
        if not url or not host or not is_in_scope(host, domain):
            continue
        scan_id = str(item.get("_id") or "")
        scan_url = str(item.get("result") or "")
        if not scan_url and scan_id:
            scan_url = f"https://urlscan.io/result/{scan_id}/"
        found.append(
            UrlScanRecord(
                url=url,
                title=str(page.get("title") or ""),
                ip=str(page.get("ip") or ""),
                scan_url=scan_url,
            )
        )
        if len(found) >= CAP:
            break
    return found


async def collect(domain: str, settings: Settings, client: httpx.AsyncClient) -> CollectorResult:
    started = time.perf_counter()
    if not settings.has_urlscan:
        return skipped("urlscan", "URLSCAN_API_KEY not set", started)
    try:
        response = await get_with_retry(
            client,
            URL,
            params={"q": f"domain:{domain}", "size": CAP},
            headers=client_headers(settings, {"API-Key": settings.urlscan_api_key or ""}),
        )
        if response.status_code >= 400:
            raise RuntimeError(f"URLScan HTTP {response.status_code}")
        rows = _rows(response.json(), domain)
    except Exception as exc:  # noqa: BLE001
        return failed("urlscan", str(exc), started)
    return CollectorResult(
        name="urlscan",
        status="ok",
        records=len(rows),
        duration_ms=int((time.perf_counter() - started) * 1000),
        data=rows,
    )


async def _poll_result(
    client: httpx.AsyncClient,
    uuid: str,
    headers: dict[str, str],
) -> dict | None:
    for _ in range(POLL_ATTEMPTS):
        response = await get_with_retry(client, RESULT_URL.format(uuid=uuid), headers=headers)
        if response.status_code == 200:
            data = response.json()
            return data if isinstance(data, dict) else None
        if response.status_code not in {404, 429}:
            return None
        await asyncio.sleep(POLL_SLEEP)
    return None


async def submit_urls(
    urls: list[str],
    settings: Settings,
    client: httpx.AsyncClient,
    *,
    max_urls: int = SUBMIT_CAP,
) -> CollectorResult:
    """Submit live URLScan jobs for phishing landing pages (capped)."""
    started = time.perf_counter()
    if not settings.has_urlscan:
        return skipped("urlscan_submit", "URLSCAN_API_KEY not set", started)
    headers = client_headers(settings, {"API-Key": settings.urlscan_api_key or ""})
    rows: list[UrlScanRecord] = []
    errors: list[str] = []
    for url in list(dict.fromkeys(urls))[:max_urls]:
        try:
            response = await post_with_retry(
                client,
                SUBMIT_URL,
                json={"url": url, "visibility": "private"},
                headers=headers,
            )
            if response.status_code >= 400:
                errors.append(f"{url} HTTP {response.status_code}")
                continue
            payload = response.json() if response.content else {}
            uuid = str((payload or {}).get("uuid") or "")
            result_api = str((payload or {}).get("api") or "")
            result_url = str((payload or {}).get("result") or "")
            if not result_url and uuid:
                result_url = f"https://urlscan.io/result/{uuid}/"
            title = ""
            ip = ""
            if uuid:
                result = await _poll_result(client, uuid, headers)
                if result:
                    page = result.get("page") or {}
                    if isinstance(page, dict):
                        title = str(page.get("title") or "")
                        ip = str(page.get("ip") or "")
                        if page.get("url"):
                            url = str(page.get("url"))
                    if not result_url:
                        result_url = result_api or f"https://urlscan.io/result/{uuid}/"
            rows.append(UrlScanRecord(url=url, title=title, ip=ip, scan_url=result_url))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")
    status = "ok" if rows or not errors else "error"
    return CollectorResult(
        name="urlscan_submit",
        status=status,  # type: ignore[arg-type]
        records=len(rows),
        error="; ".join(errors[:3]) if errors else None,
        duration_ms=int((time.perf_counter() - started) * 1000),
        data=rows,
    )
