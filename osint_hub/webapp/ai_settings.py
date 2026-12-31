"""Read and change AI service settings from the console.

Keys go in but never come back out: responses only say whether one is saved. Changes need
this machine or, from another device, the settings password. Without that, anyone who can
reach the console could change an address and have a saved key sent to their own server.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr

from osint_hub.config import AIService, Settings, load_settings, save_env
from osint_hub.llm import auth_headers, check_service, claude_sdk_available
from osint_hub.providers import PROVIDERS, Provider
from osint_hub.settings_password import TooManyAttempts

router = APIRouter(prefix="/settings/ai")


class ServiceBody(BaseModel):
    """Fields left out are not changed. An empty string clears the field."""

    api_key: SecretStr | None = Field(default=None, max_length=1000)
    model: str | None = Field(default=None, max_length=200)
    base_url: str | None = Field(default=None, max_length=500)


class UnlockBody(BaseModel):
    password: SecretStr = Field(max_length=200)


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _is_local_request(request: Request) -> bool:
    # The Host check stops a website that points its own name at 127.0.0.1.
    client = request.client.host if request.client else None
    return _is_loopback(client) and _is_loopback(request.url.hostname)


def _can_edit(request: Request, settings: Settings) -> bool:
    token = request.headers.get("x-settings-pass")
    return _is_local_request(request) or request.app.state.settings_lock.is_open(token, settings.settings_password_hash)


def _require_access(request: Request) -> None:
    if not _can_edit(request, load_settings()):
        raise HTTPException(status_code=403, detail="AI settings are locked. Unlock them and try again.")


def _provider(provider_id: str) -> Provider:
    provider = PROVIDERS.get(provider_id)
    if provider is None:
        raise HTTPException(status_code=404, detail="Unknown AI service")
    return provider


def _ollama_reachable(service: AIService) -> bool:
    try:
        with httpx.Client(timeout=1.5) as client:
            headers = auth_headers(PROVIDERS["local"], service.api_key)
            return client.get(f"{service.base_url}/api/tags", headers=headers).status_code < 500
    except (httpx.HTTPError, httpx.InvalidURL):
        return False


def _ready(provider: Provider, settings: Settings) -> bool:
    if not settings.ai_configured(provider):
        return False
    if provider.kind == "anthropic":
        return claude_sdk_available()
    if provider.kind == "ollama":
        return _ollama_reachable(settings.service(provider.id))
    return True


def ai_status(settings: Settings) -> dict[str, Any]:
    return {
        provider.id: {
            "configured": settings.ai_configured(provider),
            "reachable": _ready(provider, settings),
            "model": settings.service(provider.id).model or None,
            "label": provider.label,
        }
        for provider in PROVIDERS.values()
    }


def _describe(provider: Provider, settings: Settings) -> dict[str, Any]:
    service = settings.service(provider.id)
    return {
        "id": provider.id,
        "label": provider.label,
        "has_key": bool(service.api_key),
        "key_required": provider.key_required,
        "key_env": provider.key_env,
        "keys_url": provider.keys_url,
        "model": service.model,
        "base_url": service.base_url if provider.url_env else None,
        "ready": _ready(provider, settings),
    }


def _clean_url(value: str) -> str:
    url = value.strip().rstrip("/")
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        valid = parts.scheme in {"http", "https"} and parts.hostname and not parts.username and parts.port != 0
    except ValueError:
        valid = False
    if not valid or parts.query or parts.fragment:
        raise HTTPException(status_code=400, detail="Enter a full address, such as http://127.0.0.1:1234/v1.")
    return url


@router.get("")
def get_ai_settings(request: Request) -> dict[str, Any]:
    settings = load_settings()
    return {
        "services": [_describe(provider, settings) for provider in PROVIDERS.values()],
        "editable": _can_edit(request, settings),
        "has_password": bool(settings.settings_password_hash),
    }


@router.post("/unlock")
def unlock_ai_settings(body: UnlockBody, request: Request) -> dict[str, str]:
    stored = load_settings().settings_password_hash
    if not stored:
        raise HTTPException(status_code=400, detail="No settings password has been set.")
    try:
        token = request.app.state.settings_lock.unlock(body.password.get_secret_value(), stored)
    except TooManyAttempts as exc:
        raise HTTPException(status_code=429, detail="Too many wrong passwords. Wait a minute and try again.") from exc
    if token is None:
        raise HTTPException(status_code=403, detail="That password is not right.")
    return {"pass": token}


@router.put("/{provider_id}", dependencies=[Depends(_require_access)])
def put_ai_settings(provider_id: str, body: ServiceBody) -> dict[str, Any]:
    provider = _provider(provider_id)
    changes: dict[str, str] = {}
    if body.api_key is not None:
        key = body.api_key.get_secret_value().strip()
        if not key.isascii() or any(char.isspace() for char in key):
            raise HTTPException(status_code=400, detail="That does not look like an API key. Copy it again without spaces.")
        changes[provider.key_env] = key
        if provider.id == "local" and not key:
            changes["OLLAMA_API"] = ""  # older name for the same key
    if body.model is not None:
        changes[provider.model_env] = body.model.strip()
    if body.base_url is not None and provider.url_env:
        changes[provider.url_env] = _clean_url(body.base_url)
    try:
        if changes:
            save_env(changes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Could not write .env: {exc.strerror}") from exc
    return _describe(provider, load_settings())


@router.post("/{provider_id}/check", dependencies=[Depends(_require_access)])
def check_ai_settings(provider_id: str) -> dict[str, Any]:
    """Ask the service whether the saved key works. No dossier data is sent."""
    provider = _provider(provider_id)
    service = load_settings().service(provider.id)
    if provider.key_required and not service.api_key:
        raise HTTPException(status_code=400, detail="Save a key first.")
    if not service.base_url:
        raise HTTPException(status_code=400, detail="Save an address first.")
    try:
        models = check_service(provider, service)
    except RuntimeError as exc:
        return {"ok": False, "message": str(exc), "models": []}
    return {"ok": True, "message": f"{provider.label} accepted the connection.", "models": models}
