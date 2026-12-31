"""Thin client for the AI services listed in `providers.py`."""

from __future__ import annotations

import importlib.util
import json
from typing import Any

import httpx

from osint_hub.config import AIService, Settings
from osint_hub.providers import Provider, get_provider

# Room for a second attempt when Claude runs out of space. Every supported model allows it.
CLAUDE_RETRY_TOKENS = 64000


def claude_sdk_available() -> bool:
    return importlib.util.find_spec("anthropic") is not None


def query_llm(
    prompt: str,
    provider: str,
    settings: Settings,
    *,
    system: str | None = None,
) -> str:
    spec = get_provider(provider)
    service = settings.service(spec.id)
    if spec.key_required and not service.api_key:
        raise RuntimeError(f"{spec.label} has no API key. Add one in Settings or set {spec.key_env}.")
    if not service.base_url:
        raise RuntimeError(f"{spec.label} has no address. Add one in Settings or set {spec.url_env}.")
    if not service.model:
        raise RuntimeError(f"{spec.label} has no model. Choose one in Settings or set {spec.model_env}.")
    if spec.kind == "anthropic":
        return _query_claude(prompt, service, settings, system=system)

    messages = [{"role": "system", "content": system}] if system else []
    messages.append({"role": "user", "content": prompt})
    if spec.kind == "ollama":
        return _query_ollama(messages, service, settings)
    return _query_openai_compatible(messages, spec, service, settings)


def auth_headers(spec: Provider, api_key: str | None) -> dict[str, str]:
    if spec.kind == "anthropic":
        return {"x-api-key": api_key or "", "anthropic-version": "2023-06-01"}
    return {"Authorization": f"Bearer {api_key}"} if api_key else {}


def _post(label: str, url: str, payload: dict, headers: dict[str, str], timeout: float) -> Any:
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.post(url, json=payload, headers=headers)
    except httpx.TimeoutException as exc:
        setting = "OLLAMA_TIMEOUT" if label == "Ollama" else "AI_TIMEOUT"
        raise RuntimeError(f"{label} did not answer within {timeout:g} seconds. Raise {setting} to wait longer.") from exc
    except httpx.HTTPError as exc:
        raise RuntimeError(f"Could not reach {label} at {url}: {exc}") from exc
    if response.is_error:
        detail = (response.text or response.reason_phrase)[:300]
        raise RuntimeError(f"{label} HTTP {response.status_code} for {url}: {detail}")
    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(f"{label} did not return JSON from {url}. Check its address.") from exc


def _query_ollama(messages: list[dict[str, str]], service: AIService, settings: Settings) -> str:
    payload = {
        "model": service.model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0.2},
    }
    headers = {"Authorization": f"Bearer {service.api_key}"} if service.api_key else {}
    data = _post("Ollama", f"{service.base_url}/api/chat", payload, headers, settings.ollama_timeout)
    message = data.get("message") if isinstance(data, dict) else None
    text = message.get("content") if isinstance(message, dict) else None
    if not text:
        raise RuntimeError(f"Ollama returned no response text: {data!r}"[:400])
    return str(text)


def _query_openai_compatible(
    messages: list[dict[str, str]], spec: Provider, service: AIService, settings: Settings
) -> str:
    # Only the two fields every service accepts: some models reject temperature or max_tokens.
    data = _post(
        spec.label,
        f"{service.base_url}/chat/completions",
        {"model": service.model, "messages": messages},
        auth_headers(spec, service.api_key),
        settings.ai_timeout,
    )
    choices = data.get("choices") if isinstance(data, dict) else None
    choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    text = (choice.get("message") or {}).get("content")
    if not text:
        reason = choice.get("finish_reason") or "no reason given"
        raise RuntimeError(f"{spec.label} returned no response text ({reason}).")
    if choice.get("finish_reason") == "length" and not _json_complete(str(text)):
        raise RuntimeError(f"{spec.label} ran out of space before finishing. Try a model with a longer output limit.")
    return str(text)


def _json_complete(text: str) -> bool:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.split("\n")[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        return False
    try:
        json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return False
    return True


def _message_text(message: object) -> str:
    chunks: list[str] = []
    for block in getattr(message, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            chunks.append(text)
    return "\n".join(chunks)


def _query_claude(prompt: str, service: AIService, settings: Settings, *, system: str | None = None) -> str:
    try:
        import anthropic
    except ImportError as exc:
        raise RuntimeError("Anthropic SDK is not installed. Run: pip install -e '.[web]'") from exc

    client = anthropic.Anthropic(api_key=service.api_key)
    request: dict[str, Any] = {"model": service.model, "messages": [{"role": "user", "content": prompt}]}
    if system:
        request["system"] = system

    limits = [settings.anthropic_max_tokens]
    if limits[0] < CLAUDE_RETRY_TOKENS:
        limits.append(CLAUDE_RETRY_TOKENS)
    for limit in limits:
        # Streaming, because the SDK refuses long requests that do not stream.
        with client.messages.stream(max_tokens=limit, **request) as stream:
            message = stream.get_final_message()
        text = _message_text(message)
        reason = str(getattr(message, "stop_reason", "") or "")
        if reason == "refusal":
            raise RuntimeError(f"Claude declined to analyze this report ({service.model}). Try another model.")
        if reason != "max_tokens" or _json_complete(text):
            if not text:
                raise RuntimeError("Claude returned empty content")
            return text
    raise RuntimeError(f"Claude ran out of space at {limits[-1]} tokens. Raise ANTHROPIC_MAX_TOKENS or try another model.")


def check_service(spec: Provider, service: AIService, *, timeout: float = 15.0) -> list[str]:
    """Confirm the service accepts the key, and return the models it offers."""
    headers = auth_headers(spec, service.api_key)
    if spec.kind == "ollama":
        paths = ["/api/tags"]
    elif spec.kind == "anthropic":
        paths = ["/v1/models?limit=100"]
    else:
        paths = list(dict.fromkeys([spec.check_path, "/models"]))
    data: Any = None
    try:
        with httpx.Client(timeout=timeout) as client:
            for path in paths:
                response = client.get(f"{service.base_url}{path}", headers=headers)
                if response.status_code in {400, 401, 403}:
                    raise RuntimeError(f"{spec.label} rejected this key.")
                if response.is_error or response.is_redirect:
                    raise RuntimeError(f"{spec.label} answered with HTTP {response.status_code}.")
                data = response.json()
    except httpx.InvalidURL as exc:
        raise RuntimeError(f"{spec.label} has an address that is not valid.") from exc
    except httpx.HTTPError as exc:
        raise RuntimeError(f"Could not reach {spec.label} at {service.base_url}.") from exc
    except ValueError as exc:
        raise RuntimeError(f"{spec.label} did not return a model list. Check its address.") from exc

    rows = (data.get("models") or data.get("data") or []) if isinstance(data, dict) else []
    names = [str(row.get("id") or row.get("name") or "") for row in rows if isinstance(row, dict)]
    return [name.removeprefix("models/") for name in names if name]
