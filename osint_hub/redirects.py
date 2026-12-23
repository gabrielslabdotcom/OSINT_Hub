"""Follow HTTP redirect chains for phishing landing URLs (intelligence only).

The URLs come from hostile messages, so every hop is resolved and checked before
it is requested, and the request goes to the exact address that was checked.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin

import httpx

from osint_hub.config import Settings
from osint_hub.models import RedirectChain, RedirectHop

MAX_HOPS = 6
REDIRECT_CODES = {301, 302, 303, 307, 308}
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class BlockedDestination(ValueError):
    """The URL points somewhere this machine must not contact."""


def _is_public(ip: IpAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        # Judge IPv6 forms that carry an IPv4 address by the address they reach.
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and ip in NAT64_PREFIX:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return _is_public(embedded)
        if ip.is_site_local:
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


async def _resolve(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


async def _checked_address(url: httpx.URL) -> str:
    """Return a public address for the URL, or raise if any answer is not public."""
    if url.scheme not in {"http", "https"}:
        raise BlockedDestination(f"unsupported scheme {url.scheme or '(none)'}")
    host = url.raw_host.decode("ascii").strip("[]")
    if not host:
        raise BlockedDestination("missing host")
    addresses = await _resolve(host, url.port or (443 if url.scheme == "https" else 80))
    if not addresses:
        raise OSError(f"no addresses for {host}")
    for address in addresses:
        if "%" in address or not _is_public(ipaddress.ip_address(address)):
            raise BlockedDestination(f"non-public address {address}")
    return addresses[0]


async def _fetch_head(
    url: httpx.URL,
    address: str,
    settings: Settings,
    client: httpx.AsyncClient,
) -> httpx.Response:
    """Request the checked address, keeping the original Host header and TLS name."""
    host = url.raw_host.decode("ascii").strip("[]")
    extensions = {} if host == address else {"sni_hostname": host}
    last_error: httpx.HTTPError | None = None
    for method in ("HEAD", "GET"):
        request = client.build_request(
            method,
            url.copy_with(host=address),
            headers={"User-Agent": settings.user_agent, "Host": url.netloc.decode("ascii")},
            extensions=extensions,
        )
        try:
            # Streaming keeps the GET fallback from downloading the page body.
            response = await client.send(request, stream=True, follow_redirects=False)
        except httpx.HTTPError as exc:
            last_error = exc
            continue
        await response.aclose()
        return response
    assert last_error is not None
    raise last_error


async def unwrap_url(
    start_url: str,
    settings: Settings,
    client: httpx.AsyncClient,
    *,
    max_hops: int = MAX_HOPS,
) -> RedirectChain:
    hops: list[RedirectHop] = []
    final = start_url
    blocked_reason = ""
    for _ in range(max(1, max_hops)):
        try:
            url = httpx.URL(final)
            address = await _checked_address(url)
            response = await _fetch_head(url, address, settings, client)
        except BlockedDestination as exc:
            blocked_reason = str(exc)
            break
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
            break
        location = response.headers.get("location") or ""
        hops.append(RedirectHop(url=final, status_code=response.status_code, location=location))
        if response.status_code not in REDIRECT_CODES or not location:
            break
        try:
            target = urljoin(final, location)
        except ValueError:
            break
        if target == final:
            break
        final = target
    try:
        host = httpx.URL(final).host.strip(".").lower()
    except (httpx.InvalidURL, ValueError):
        host = ""
    return RedirectChain(
        start_url=start_url,
        final_url=final,
        hops=hops,
        final_host=host,
        blocked_reason=blocked_reason,
    )
