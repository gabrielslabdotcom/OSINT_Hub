"""Validate investigation requests and derive people / email seeds."""

from __future__ import annotations

import re
from typing import Any

from osint_hub.email_parse import MAX_RAW_BYTES, incident_has_signals, parse_raw_email
from osint_hub.models import EmailIncident, EmailRecord, InvestigationRequest, ScanDepth
from osint_hub.util import normalize_domain, registrable_domain

EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$", re.IGNORECASE)
USERNAME_RE = re.compile(r"^[a-z0-9._\-]{2,64}$", re.IGNORECASE)
LOCAL_PART_RE = re.compile(r"^[a-z0-9._\-]{2,64}$", re.IGNORECASE)


def normalize_email(raw: str) -> str:
    value = (raw or "").strip().lower()
    if not value or not EMAIL_RE.fullmatch(value):
        raise ValueError(f"Invalid email: {raw!r}")
    return value


def normalize_username(raw: str) -> str:
    value = (raw or "").strip().lstrip("@").lower()
    if not value or not USERNAME_RE.fullmatch(value):
        raise ValueError(f"Invalid username: {raw!r}")
    return value


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def validate_investigation_request(
    *,
    mode: str = "domain",
    domain: str | None = None,
    emails: list[str] | None = None,
    usernames: list[str] | None = None,
    scan_depth: ScanDepth = "standard",
    allow_loud: bool = False,
    max_emails: int = 10,
    max_usernames: int = 10,
    raw_email: str | None = None,
) -> InvestigationRequest:
    if mode not in {"domain", "people", "both", "email"}:
        raise ValueError("mode must be domain, people, both, or email")
    if scan_depth not in {"quick", "standard", "full"}:
        raise ValueError("scan_depth must be quick, standard, or full")

    normalized_domain: str | None = None
    if domain and str(domain).strip():
        normalized_domain = normalize_domain(domain)

    email_list = _unique([normalize_email(item) for item in (emails or []) if str(item).strip()])
    username_list = _unique(
        [normalize_username(item) for item in (usernames or []) if str(item).strip()]
    )
    raw = (raw_email or "").strip() or None
    incident: EmailIncident | None = None
    email_urls: list[str] = []

    if mode == "email":
        if not raw:
            raise ValueError("email mode requires raw email headers or an .eml body")
        if len(raw.encode("utf-8", errors="replace")) > MAX_RAW_BYTES:
            raise ValueError(f"Email payload too large (max {MAX_RAW_BYTES} bytes)")
        incident = parse_raw_email(raw)
        email_urls = list(incident.urls)
        if not incident_has_signals(incident):
            raise ValueError(
                "Could not parse usable delivery signals from the paste. "
                "Include full headers plus the message body (or upload the .eml) so URLs and "
                "Received/X-Received IPs are present. Brand domains like google.com are not "
                "used as investigation targets by themselves."
            )
        if not normalized_domain and incident.investigation_domains:
            normalized_domain = incident.investigation_domains[0]
        email_list = []
        username_list = []
    else:
        raw = None

    if mode in {"domain", "both"} and not normalized_domain:
        raise ValueError("domain is required for domain and both modes")
    if mode == "domain":
        email_list = []
        username_list = []
    if mode == "people" and not email_list and not username_list:
        raise ValueError("people mode requires at least one email or username")
    if mode == "both" and not normalized_domain:
        raise ValueError("both mode requires a domain")

    if len(email_list) > max_emails:
        email_list = email_list[:max_emails]
    if len(username_list) > max_usernames:
        username_list = username_list[:max_usernames]

    return InvestigationRequest(
        mode=mode,  # type: ignore[arg-type]
        domain=normalized_domain,
        emails=email_list,
        usernames=username_list,
        scan_depth=scan_depth,
        allow_loud=bool(allow_loud),
        raw_email=raw,
        email_urls=email_urls,
    )


def target_label_for(request: InvestigationRequest) -> str:
    if request.mode == "people":
        if request.domain:
            return f"people@{request.domain}"
        return "people"
    if request.mode == "email":
        if request.domain:
            return f"phish@{request.domain}"
        return "phish"
    return request.domain or "unknown"


def run_slug_for(request: InvestigationRequest) -> str:
    if request.mode == "people":
        return "people"
    if request.mode == "email":
        return "phish"
    return request.domain or "unknown"


def usernames_from_emails(emails: list[EmailRecord] | list[str], *, limit: int) -> list[str]:
    derived: list[str] = []
    for item in emails:
        raw = item.email if isinstance(item, EmailRecord) else str(item)
        local = raw.split("@", 1)[0].strip().lower()
        if not LOCAL_PART_RE.fullmatch(local):
            continue
        if local not in derived:
            derived.append(local)
        if len(derived) >= max(limit, 0):
            break
    return derived


def merge_people_seeds(
    request: InvestigationRequest,
    *,
    mailbox_emails: list[EmailRecord] | None = None,
    max_emails: int = 10,
    max_usernames: int = 10,
) -> dict[str, list[str]]:
    emails = list(request.emails)
    usernames = list(request.usernames)
    if mailbox_emails:
        for row in mailbox_emails:
            value = row.email.strip().lower()
            if value and value not in emails:
                try:
                    emails.append(normalize_email(value))
                except ValueError:
                    continue
        derived = usernames_from_emails(mailbox_emails, limit=max_usernames)
        for name in derived:
            if name not in usernames:
                usernames.append(name)
    return {
        "emails": emails[:max_emails],
        "usernames": usernames[:max_usernames],
    }


def primary_apex_for(request: InvestigationRequest, incident: EmailIncident | None = None) -> str | None:
    if request.domain:
        try:
            return registrable_domain(request.domain)
        except ValueError:
            return request.domain
    if incident and incident.investigation_domains:
        return incident.investigation_domains[0]
    return None


def request_summary(request: InvestigationRequest) -> dict[str, Any]:
    return {
        "mode": request.mode,
        "domain": request.domain,
        "target_label": target_label_for(request),
        "scan_depth": request.scan_depth,
        "email_seed_count": len(request.emails),
        "username_seed_count": len(request.usernames),
        "allow_loud": request.allow_loud,
        "has_raw_email": bool(request.raw_email),
        "email_url_count": len(request.email_urls),
    }
