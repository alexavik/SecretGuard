"""Provider-independent OpenAI/OpenRouter-compatible HTTP client."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Dict, List, Optional

import httpx

from secretguard.config.settings import SecretGuardSettings


class AIProviderError(RuntimeError):
    """Raised when the configured AI provider fails or returns invalid data."""


class AINotConfiguredError(AIProviderError):
    """Raised when AI is disabled or missing an API key."""


class AIProvider(ABC):
    """Abstract interface for AI chat completion providers."""

    @abstractmethod
    def chat_completion(self, messages: List[Dict[str, str]]) -> str:
        """Send redacted chat messages and return assistant text content."""


class OpenAICompatibleProvider(AIProvider):
    """
    Client for OpenAI, OpenRouter, or self-hosted OpenAI-compatible endpoints.

    Never logs Authorization headers or API keys.
    """

    def __init__(
        self,
        settings: SecretGuardSettings,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.settings = settings
        self.transport = transport

    def chat_completion(self, messages: List[Dict[str, str]]) -> str:
        if not self.settings.ai_enabled:
            raise AINotConfiguredError(
                "AI analysis is disabled (SECRETGUARD_AI_ENABLED=false)."
            )
        api_key = self.settings.ai_api_key.strip()
        if not api_key and "localhost" not in self.settings.ai_base_url and "127.0.0.1" not in self.settings.ai_base_url:
            raise AINotConfiguredError(
                "AI_API_KEY is not configured. Set AI_API_KEY in .env or environment variables."
            )

        base_url = self.settings.ai_base_url.rstrip("/")
        url = f"{base_url}/chat/completions"
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "X-Title": "SecretGuard",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload = {
            "model": self.settings.ai_model,
            "messages": messages,
            "max_tokens": self.settings.ai_max_tokens,
            "temperature": 0.2,
        }

        try:
            with httpx.Client(
                timeout=float(self.settings.ai_timeout),
                transport=self.transport,
            ) as client:
                response = client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            raise AIProviderError(
                f"Unable to reach AI provider at {base_url}: {type(exc).__name__}"
            ) from exc

        if response.status_code >= 400:
            raise AIProviderError(
                f"AI provider returned HTTP {response.status_code}."
            )

        try:
            data = response.json()
            return str(data["choices"][0]["message"]["content"])
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIProviderError(
                "AI provider returned an unexpected response structure."
            ) from exc
