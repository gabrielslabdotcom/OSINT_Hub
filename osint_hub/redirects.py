"""Follow HTTP redirect chains for phishing landing URLs (intelligence only)."""

from __future__ import annotations

from urllib.parse import urlparse

import httpx

from osint_hub.config import Settings
from osint_hub.models import RedirectChain, RedirectHop

MAX_HOPS = 6


async def unwrap_url(
    start_url: str,
    settings: Settings,
    client: httpx.AsyncClient,
    *,
    max_hops: int = MAX_HOPS,
) -> RedirectChain:
    hops: list[RedirectHop] = []
    current = start_url
    final = start_url
    for _ in range(max(1, max_hops)):
        try:
            response = await client.head(
                current,
                headers={"User-Agent": settings.user_agent},
                follow_redirects=False,
            )
        except httpx.HTTPError:
            try:
                response = await client.get(
                    current,
                    headers={"User-Agent": settings.user_agent},
                    follow_redirects=False,
                )
            except httpx.HTTPError:
                break
        location = response.headers.get("location") or ""
        hops.append(RedirectHop(url=current, status_code=response.status_code, location=location))
        final = current
        if response.status_code not in {301, 302, 303, 307, 308} or not location:
            break
        if location.startswith("/"):
            parsed = urlparse(current)
            location = f"{parsed.scheme}://{parsed.netloc}{location}"
        if location == current:
            break
        current = location
        final = current
    host = ""
    try:
        host = (urlparse(final).hostname or "").strip(".").lower()
    except Exception:  # noqa: BLE001
        host = ""
    return RedirectChain(start_url=start_url, final_url=final, hops=hops, final_host=host)
