"""Parse raw email headers / .eml into an EmailIncident for phishing mode."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from email import policy
from email.parser import BytesParser, HeaderParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse

from osint_hub.models import EmailAttachmentMeta, EmailAuthResults, EmailIncident
from osint_hub.util import normalize_domain, registrable_domain

URL_RE = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
AUTH_SPF_RE = re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
AUTH_DKIM_RE = re.compile(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b", re.I)
AUTH_DMARC_RE = re.compile(r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b", re.I)
IPV4_RE = r"(?:\d{1,3}\.){3}\d{1,3}"
# Full IPv6 (including compressed forms) — validated later with ipaddress.
IPV6_RE = r"(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}"
RECEIVED_IP_RE = re.compile(
    rf"(?:\[(?P<br>{IPV4_RE}|{IPV6_RE})\]|"
    rf"(?:client-ip=|received=|from\s+|by\s+)(?P<named>{IPV4_RE}|{IPV6_RE})|"
    rf"(?P<bare>{IPV6_RE}))",
    re.I,
)
MESSAGE_ID_HOST_RE = re.compile(r"@([a-z0-9.-]+\.[a-z]{2,})", re.I)
MAX_RAW_BYTES = 512_000
MAX_URLS = 25
MAX_DOMAINS = 5
MAX_SENDING_IPS = 5

# Brand / infrastructure domains that are rarely useful Hub investigation targets
# when they appear only as Google Workspace lure noise.
BLOCKED_INVESTIGATION = frozenset(
    {
        "google.com",
        "googleapis.com",
        "googleusercontent.com",
        "gstatic.com",
        "gmail.com",
        "youtube.com",
        "microsoft.com",
        "outlook.com",
        "office.com",
        "live.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "amazonaws.com",
        "cloudflare.com",
        "facebook.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "w3.org",
        "schema.org",
    }
)


class _HrefExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.hrefs.append(value.strip())


def _decode_punycode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError, UnicodeEncodeError):
        return host


def _host_from_url(raw: str) -> str:
    text = unquote((raw or "").strip().strip(").,;]'\"<>"))
    if not text:
        return ""
    if "://" not in text and text.startswith("//"):
        text = "https:" + text
    if "://" not in text:
        return ""
    try:
        parsed = urlparse(text)
    except Exception:  # noqa: BLE001
        return ""
    host = (parsed.hostname or "").strip(".").lower()
    return _decode_punycode_host(host)


def _domain_from_addr(value: str) -> tuple[str, str, str]:
    display, addr = parseaddr(value or "")
    addr = (addr or "").strip().lower()
    domain = ""
    if "@" in addr:
        domain = addr.split("@", 1)[1].strip(".").lower()
    return display.strip(), addr, domain


def _is_public_ip(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if ip.version == 4:
        # RFC 5737 documentation ranges — keep for fixtures and lab traces.
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
            if ip in ipaddress.ip_network(net):
                return True
        return not ip.is_private
    # IPv6: allow global + 6to4 (2002::/16). Python marks 6to4 as "private" but Google
    # X-Received headers routinely use it — still useful for delivery OSINT.
    if ip in ipaddress.ip_network("fc00::/7"):  # unique local
        return False
    if ip in ipaddress.ip_network("2001:db8::/32"):
        return True
    return True


def _extract_auth(raw: str) -> EmailAuthResults:
    text = raw or ""
    spf = AUTH_SPF_RE.search(text)
    dkim = AUTH_DKIM_RE.search(text)
    dmarc = AUTH_DMARC_RE.search(text)
    return EmailAuthResults(
        spf=(spf.group(1).lower() if spf else ""),
        dkim=(dkim.group(1).lower() if dkim else ""),
        dmarc=(dmarc.group(1).lower() if dmarc else ""),
        raw=text[:2000],
    )


def _extract_sending_ips(received_headers: list[str]) -> list[str]:
    found: list[str] = []
    for header in received_headers:
        for match in RECEIVED_IP_RE.finditer(header or ""):
            candidate = (match.group("br") or match.group("named") or match.group("bare") or "").strip()
            if candidate.endswith(":"):
                candidate = candidate.rstrip(":")
            if not candidate or not _is_public_ip(candidate):
                continue
            # Normalize IPv6 presentation.
            try:
                candidate = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if candidate not in found:
                found.append(candidate)
            if len(found) >= MAX_SENDING_IPS:
                return found
    return found


def _domain_from_message_id(message_id: str) -> str:
    match = MESSAGE_ID_HOST_RE.search(message_id or "")
    return (match.group(1) if match else "").strip(".").lower()


def _extract_urls_from_text(text: str) -> list[str]:
    urls: list[str] = []
    for match in URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(").,;]'\"")
        if url not in urls:
            urls.append(url)
        if len(urls) >= MAX_URLS:
            break
    return urls


def _extract_html_urls(html: str) -> list[str]:
    parser = _HrefExtractor()
    try:
        parser.feed(html or "")
    except Exception:  # noqa: BLE001
        return []
    urls: list[str] = []
    for href in parser.hrefs:
        if href.lower().startswith(("http://", "https://", "//")):
            if href not in urls:
                urls.append(href if "://" in href else "https:" + href)
        if len(urls) >= MAX_URLS:
            break
    return urls


def _lookalike_google(display: str, from_domain: str) -> bool:
    blob = f"{display} {from_domain}".lower()
    if "google" not in blob and "workspace" not in blob and "gsuite" not in blob:
        return False
    if from_domain.endswith(".google.com") or from_domain == "google.com":
        return False
    return True


def _allowed_investigation_domain(domain: str) -> bool:
    try:
        apex = registrable_domain(domain)
    except ValueError:
        return False
    if apex in BLOCKED_INVESTIGATION:
        return False
    for blocked in BLOCKED_INVESTIGATION:
        if apex.endswith("." + blocked):
            return False
    return True


def _investigation_domains(
    *,
    from_domain: str,
    return_path_domain: str,
    url_hosts: list[str],
    extra_hosts: list[str] | None = None,
) -> list[str]:
    candidates: list[str] = []
    for raw in (from_domain, return_path_domain, *(extra_hosts or []), *url_hosts):
        if not raw:
            continue
        try:
            apex = registrable_domain(raw)
            normalize_domain(apex)
        except ValueError:
            continue
        if not _allowed_investigation_domain(apex):
            continue
        if apex not in candidates:
            candidates.append(apex)
        if len(candidates) >= MAX_DOMAINS:
            break
    return candidates


def incident_has_signals(incident: EmailIncident) -> bool:
    """True when the parse produced enough for a delivery and/or infra dossier."""
    if incident.investigation_domains or incident.sending_ips or incident.urls:
        return True
    if incident.from_domain or incident.return_path_domain or incident.message_id:
        return True
    auth = incident.auth_results
    return bool(auth.spf or auth.dkim or auth.dmarc or incident.has_x_google or incident.has_arc)


def _fingerprint(message_id: str, subject: str, urls: list[str]) -> str:
    material = "|".join([message_id.strip(), subject.strip().lower(), *sorted(urls)[:10]])
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:24]


def parse_raw_email(raw: str) -> EmailIncident:
    if raw is None:
        raise ValueError("raw email is required")
    payload = raw.encode("utf-8", errors="replace")
    if len(payload) > MAX_RAW_BYTES:
        raise ValueError(f"Email payload too large (max {MAX_RAW_BYTES} bytes)")
    if not payload.strip():
        raise ValueError("Email payload is empty")

    # Prefer full message parse; fall back to headers-only for pasted Authentication-Results.
    message = BytesParser(policy=policy.default).parsebytes(payload)
    if not message.get("From") and not message.get("Authentication-Results"):
        header_only = HeaderParser(policy=policy.default).parsestr(raw)
        if header_only.keys():
            message = header_only

    from_display, from_address, from_domain = _domain_from_addr(str(message.get("From") or ""))
    if not from_domain:
        # Some Google notification digests only carry From in nested parts; try Sender / Reply-To.
        for header_name in ("Sender", "Reply-To", "X-Google-Sender-Delegation"):
            _d, _a, domain = _domain_from_addr(str(message.get(header_name) or ""))
            if domain:
                from_display = from_display or _d
                from_address = from_address or _a
                from_domain = domain
                break
    _rp_display, return_path, return_path_domain = _domain_from_addr(str(message.get("Return-Path") or ""))
    subject = str(message.get("Subject") or "").strip()
    date = str(message.get("Date") or "").strip()
    message_id = str(message.get("Message-ID") or message.get("Message-Id") or "").strip()
    message_id_host = _domain_from_message_id(message_id)

    auth_headers = list(message.get_all("Authentication-Results") or [])
    auth_headers.extend(message.get_all("ARC-Authentication-Results") or [])
    auth = _extract_auth("\n".join(str(item) for item in auth_headers))
    # Fall back to scanning the raw paste when Authentication-Results was truncated/wrapped oddly.
    if not (auth.spf or auth.dkim or auth.dmarc):
        auth = _extract_auth(raw)

    received = [str(item) for item in (message.get_all("Received") or [])]
    received.extend(str(item) for item in (message.get_all("X-Received") or []))
    received.extend(str(item) for item in (message.get_all("X-MS-Exchange-Organization-OriginalClientIPAddress") or []))
    # Last resort: scan the entire paste for Received/X-Received lines when parser dropped them.
    if not received:
        for line in raw.splitlines():
            lower = line.lower().lstrip()
            if lower.startswith("received:") or lower.startswith("x-received:"):
                received.append(line.split(":", 1)[-1].strip())
    sending_ips = _extract_sending_ips(received)
    if not sending_ips:
        sending_ips = _extract_sending_ips([raw])

    body_text = ""
    body_html = ""
    attachments: list[EmailAttachmentMeta] = []
    if message.is_multipart():
        for part in message.walk():
            ctype = (part.get_content_type() or "").lower()
            disposition = str(part.get("Content-Disposition") or "").lower()
            filename = part.get_filename() or ""
            if filename or "attachment" in disposition:
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    EmailAttachmentMeta(
                        filename=str(filename),
                        content_type=ctype,
                        size=len(payload),
                    )
                )
                continue
            if ctype == "text/plain" and not body_text:
                try:
                    body_text = part.get_content()
                except Exception:  # noqa: BLE001
                    body_text = str(part.get_payload(decode=True) or b"", errors="replace")
            elif ctype == "text/html" and not body_html:
                try:
                    body_html = part.get_content()
                except Exception:  # noqa: BLE001
                    body_html = str(part.get_payload(decode=True) or b"", errors="replace")
    else:
        ctype = (message.get_content_type() or "").lower()
        try:
            content = message.get_content()
        except Exception:  # noqa: BLE001
            content = str(message.get_payload(decode=True) or b"", errors="replace")
        if ctype == "text/html":
            body_html = str(content)
        else:
            body_text = str(content)

    urls = _extract_urls_from_text(body_text)
    for href in _extract_html_urls(body_html):
        if href not in urls:
            urls.append(href)
        if len(urls) >= MAX_URLS:
            break
    # Also scan the raw blob for pasted headers-only cases with URLs in X-headers.
    for url in _extract_urls_from_text(raw):
        if url not in urls:
            urls.append(url)
        if len(urls) >= MAX_URLS:
            break

    url_hosts: list[str] = []
    for url in urls:
        host = _host_from_url(url)
        if host and host not in url_hosts:
            url_hosts.append(host)

    reply_domain = _domain_from_addr(str(message.get("Reply-To") or ""))[2]
    investigation = _investigation_domains(
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        url_hosts=url_hosts,
        extra_hosts=[message_id_host, reply_domain],
    )

    header_names = {name.lower() for name in message.keys()}
    has_arc = any(name.startswith("arc-") for name in header_names)
    has_x_google = any(name.startswith("x-google") for name in header_names)

    return EmailIncident(
        subject=subject[:500],
        date=date[:200],
        message_id=message_id[:300],
        from_address=from_address,
        from_display=from_display[:200],
        from_domain=from_domain,
        return_path=return_path,
        return_path_domain=return_path_domain,
        auth_results=auth,
        sending_ips=sending_ips,
        urls=urls[:MAX_URLS],
        url_hosts=url_hosts,
        investigation_domains=investigation,
        attachments_meta=attachments[:20],
        lookalike_google=_lookalike_google(from_display, from_domain),
        has_arc=has_arc,
        has_x_google=has_x_google,
        fingerprint=_fingerprint(message_id, subject, urls),
    )
