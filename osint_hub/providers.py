"""Registry of AI services that can analyze a dossier.

Everything that needs a list of services (settings, CLI, API, analysis files) reads it
from here. Most services accept the OpenAI chat format, so they share one client.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ProviderKind = Literal["anthropic", "ollama", "openai"]


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    kind: ProviderKind
    key_env: str
    model_env: str
    base_url: str = ""
    # Set only when the address can be changed.
    url_env: str | None = None
    default_model: str = ""
    key_required: bool = True
    keys_url: str | None = None
    # Path that fails without a valid key. OpenRouter lists models to anyone.
    check_path: str = "/models"


# Order matters: when a run has several analyses, the first one here is used for ranking.
PROVIDERS: dict[str, Provider] = {
    item.id: item
    for item in (
        Provider(
            id="claude",
            label="Claude",
            kind="anthropic",
            key_env="ANTHROPIC_API_KEY",
            model_env="ANTHROPIC_MODEL",
            base_url="https://api.anthropic.com",
            default_model="claude-opus-5-6",
            keys_url="https://platform.claude.com/settings/keys",
        ),
        Provider(
            id="openai",
            label="OpenAI",
            kind="openai",
            key_env="OPENAI_API_KEY",
            model_env="OPENAI_MODEL",
            base_url="https://api.openai.com/v1",
            keys_url="https://platform.openai.com/api-keys",
        ),
        Provider(
            id="gemini",
            label="Google Gemini",
            kind="openai",
            key_env="GEMINI_API_KEY",
            model_env="GEMINI_MODEL",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai",
            keys_url="https://aistudio.google.com/apikey",
        ),
        Provider(
            id="openrouter",
            label="OpenRouter",
            kind="openai",
            key_env="OPENROUTER_API_KEY",
            model_env="OPENROUTER_MODEL",
            base_url="https://openrouter.ai/api/v1",
            keys_url="https://openrouter.ai/settings/keys",
            check_path="/key",
        ),
        Provider(
            id="mistral",
            label="Mistral",
            kind="openai",
            key_env="MISTRAL_API_KEY",
            model_env="MISTRAL_MODEL",
            base_url="https://api.mistral.ai/v1",
            keys_url="https://console.mistral.ai/api-keys",
        ),
        Provider(
            id="groq",
            label="Groq",
            kind="openai",
            key_env="GROQ_API_KEY",
            model_env="GROQ_MODEL",
            base_url="https://api.groq.com/openai/v1",
            keys_url="https://console.groq.com/keys",
        ),
        Provider(
            id="xai",
            label="xAI Grok",
            kind="openai",
            key_env="XAI_API_KEY",
            model_env="XAI_MODEL",
            base_url="https://api.x.ai/v1",
            keys_url="https://console.x.ai",
        ),
        Provider(
            id="deepseek",
            label="DeepSeek",
            kind="openai",
            key_env="DEEPSEEK_API_KEY",
            model_env="DEEPSEEK_MODEL",
            base_url="https://api.deepseek.com",
            keys_url="https://platform.deepseek.com/api_keys",
        ),
        Provider(
            id="local",
            label="Ollama",
            kind="ollama",
            key_env="OLLAMA_API_KEY",
            model_env="OLLAMA_MODEL",
            base_url="http://127.0.0.1:11434",
            url_env="OLLAMA_BASE_URL",
            default_model="llama3.2",
            key_required=False,
            keys_url="https://ollama.com/settings/keys",
        ),
        Provider(
            id="custom",
            label="Other service",
            kind="openai",
            key_env="CUSTOM_LLM_API_KEY",
            model_env="CUSTOM_LLM_MODEL",
            url_env="CUSTOM_LLM_BASE_URL",
            key_required=False,
        ),
    )
}


def get_provider(provider_id: str) -> Provider:
    try:
        return PROVIDERS[provider_id.lower().strip()]
    except KeyError as exc:
        raise ValueError(f"Unknown provider {provider_id!r}. Use one of: {', '.join(PROVIDERS)}.") from exc
