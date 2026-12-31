"""Load .env and expose settings for collectors and LLM providers."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field

from osint_hub import util
from osint_hub.env_file import update_env_file
from osint_hub.providers import PROVIDERS, Provider
from osint_hub.settings_password import ENV_NAME as SETTINGS_PASSWORD_ENV


def _empty_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _load_env_file() -> None:
    """Load the package repo `.env` (never parent directories).

  Values in the repo `.env` override the process environment so updating keys
  on disk takes effect on the next `load_settings()` call without hunting stale
  shell exports (a common cause of Claude ``invalid x-api-key`` in the web UI).
  """
    env_path = util.find_env_file()
    if env_path:
        load_dotenv(env_path, override=True)
    else:
        load_dotenv(override=False)


class AIService(BaseModel):
    """Connection details for one AI service."""

    api_key: str | None = Field(default=None, repr=False)
    model: str = ""
    base_url: str = ""


class Settings(BaseModel):
    shodan_api_key: str | None = None
    github_token: str | None = None
    ai: dict[str, AIService] = Field(default_factory=dict)
    anthropic_max_tokens: int = Field(default=16384, ge=1024, le=128000)
    censys_api_id: str | None = None
    censys_api_secret: str | None = None
    censys_api_token: str | None = None
    censys_organization_id: str | None = None
    hunter_api_key: str | None = None
    tomba_api_key: str | None = None
    tomba_secret: str | None = None
    securitytrails_api_key: str | None = None
    greynoise_api_key: str | None = None
    urlscan_api_key: str | None = None
    virustotal_api_key: str | None = None
    pdcp_api_key: str | None = None
    leakix_api_key: str | None = None
    hibp_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    ipinfo_token: str | None = None
    settings_password_hash: str | None = Field(default=None, repr=False)
    github_max_results: int = Field(default=30, ge=1, le=100)
    shodan_max_hosts: int = Field(default=15, ge=1, le=100)
    dns_max_hosts: int = Field(default=80, ge=1, le=500)
    hunter_max_emails: int = Field(default=25, ge=1, le=50)
    people_phone_enrich_max: int = Field(default=5, ge=0, le=25)
    people_scan_max_emails: int = Field(default=10, ge=1, le=50)
    people_scan_max_usernames: int = Field(default=10, ge=1, le=50)
    people_scan_timeout: float = Field(default=120.0, ge=10.0)
    people_scan_max_concurrency: int = Field(default=8, ge=1, le=64)
    people_scan_allow_loud: bool = False
    people_scan_include_nsfw: bool = False
    http_timeout: float = Field(default=30.0, ge=5.0)
    ollama_timeout: float = Field(default=180.0, ge=10.0)
    ai_timeout: float = Field(default=300.0, ge=10.0)
    user_agent: str = "OSINT_Hub/0.1 (+authorized-recon)"

    @property
    def has_github(self) -> bool:
        return bool(self.github_token)

    @property
    def has_shodan(self) -> bool:
        return bool(self.shodan_api_key)

    def service(self, provider_id: str) -> AIService:
        return self.ai.get(provider_id) or AIService()

    def ai_configured(self, provider: Provider) -> bool:
        """Whether everything this service needs has been filled in."""
        service = self.service(provider.id)
        return bool(service.model and service.base_url and (service.api_key or not provider.key_required))

    @property
    def has_censys(self) -> bool:
        return bool(self.censys_api_token or (self.censys_api_id and self.censys_api_secret))

    @property
    def has_hunter(self) -> bool:
        return bool(self.hunter_api_key)

    @property
    def has_tomba(self) -> bool:
        return bool(self.tomba_api_key and self.tomba_secret)

    @property
    def has_securitytrails(self) -> bool:
        return bool(self.securitytrails_api_key)

    @property
    def has_greynoise(self) -> bool:
        return bool(self.greynoise_api_key)

    @property
    def has_urlscan(self) -> bool:
        return bool(self.urlscan_api_key)

    @property
    def has_virustotal(self) -> bool:
        return bool(self.virustotal_api_key)

    @property
    def has_pdcp(self) -> bool:
        return bool(self.pdcp_api_key)

    @property
    def has_leakix(self) -> bool:
        return bool(self.leakix_api_key)

    @property
    def has_hibp(self) -> bool:
        return bool(self.hibp_api_key)

    @property
    def has_abuseipdb(self) -> bool:
        return bool(self.abuseipdb_api_key)

    @property
    def has_ipinfo(self) -> bool:
        return bool(self.ipinfo_token)

    @property
    def has_user_scanner(self) -> bool:
        from osint_hub.collectors import user_scanner

        return user_scanner.available()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        return int(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        return float(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc


def _load_ai_service(provider: Provider) -> AIService:
    key = os.getenv(provider.key_env)
    if provider.id == "local":
        key = key or os.getenv("OLLAMA_API")
    url = os.getenv(provider.url_env, "").strip() if provider.url_env else ""
    return AIService(
        api_key=_empty_to_none(key),
        model=os.getenv(provider.model_env, "").strip() or provider.default_model,
        base_url=(url or provider.base_url).rstrip("/"),
    )


def save_env(changes: dict[str, str]) -> None:
    """Write values to the repo `.env`. The next `load_settings()` picks them up."""
    update_env_file(util.find_env_file() or repo_root() / ".env", changes)


def load_settings() -> Settings:
    """Load `.env` from the package repo root only (never parent directories)."""
    _load_env_file()

    return Settings(
        shodan_api_key=_empty_to_none(os.getenv("SHODAN_API_KEY")),
        github_token=_empty_to_none(os.getenv("GITHUB_TOKEN")),
        ai={provider.id: _load_ai_service(provider) for provider in PROVIDERS.values()},
        anthropic_max_tokens=_env_int("ANTHROPIC_MAX_TOKENS", 16384),
        censys_api_id=_empty_to_none(os.getenv("CENSYS_API_ID")),
        censys_api_secret=_empty_to_none(os.getenv("CENSYS_API_SECRET")),
        censys_api_token=_empty_to_none(os.getenv("CENSYS_API_TOKEN")),
        censys_organization_id=_empty_to_none(os.getenv("CENSYS_ORGANIZATION_ID")),
        hunter_api_key=_empty_to_none(os.getenv("HUNTER_API_KEY")),
        tomba_api_key=_empty_to_none(os.getenv("TOMBA_API_KEY")),
        tomba_secret=_empty_to_none(os.getenv("TOMBA_SECRET")),
        securitytrails_api_key=_empty_to_none(os.getenv("SECURITYTRAILS_API_KEY")),
        greynoise_api_key=_empty_to_none(os.getenv("GREYNOISE_API_KEY")),
        urlscan_api_key=_empty_to_none(os.getenv("URLSCAN_API_KEY")),
        virustotal_api_key=_empty_to_none(os.getenv("VIRUSTOTAL_API_KEY")),
        pdcp_api_key=_empty_to_none(os.getenv("PDCP_API_KEY")),
        leakix_api_key=_empty_to_none(os.getenv("LEAKIX_API_KEY")),
        hibp_api_key=_empty_to_none(os.getenv("HIBP_API_KEY")),
        abuseipdb_api_key=_empty_to_none(os.getenv("ABUSEIPDB_API_KEY")),
        ipinfo_token=_empty_to_none(os.getenv("IPINFO_TOKEN")),
        settings_password_hash=_empty_to_none(os.getenv(SETTINGS_PASSWORD_ENV)),
        github_max_results=_env_int("GITHUB_MAX_RESULTS", 30),
        shodan_max_hosts=_env_int("SHODAN_MAX_HOSTS", 15),
        dns_max_hosts=_env_int("DNS_MAX_HOSTS", 80),
        hunter_max_emails=_env_int("HUNTER_MAX_EMAILS", 25),
        people_phone_enrich_max=_env_int("PEOPLE_PHONE_ENRICH_MAX", 5),
        people_scan_max_emails=_env_int("PEOPLE_SCAN_MAX_EMAILS", 10),
        people_scan_max_usernames=_env_int("PEOPLE_SCAN_MAX_USERNAMES", 10),
        people_scan_timeout=_env_float("PEOPLE_SCAN_TIMEOUT", 120),
        people_scan_max_concurrency=_env_int("PEOPLE_SCAN_MAX_CONCURRENCY", 8),
        people_scan_allow_loud=_env_bool("PEOPLE_SCAN_ALLOW_LOUD", False),
        people_scan_include_nsfw=_env_bool("PEOPLE_SCAN_INCLUDE_NSFW", False),
        http_timeout=_env_float("HTTP_TIMEOUT", 30),
        ollama_timeout=_env_float("OLLAMA_TIMEOUT", 180),
        ai_timeout=_env_float("AI_TIMEOUT", 300),
    )


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_runs_dir() -> Path:
    return repo_root() / "runs"
