"""Optional OpenAI-compatible LLM client.

No key is required: when ``SENTINEL_LLM_API_KEY`` is unset, the enabled flag is
false and callers fall back to deterministic local analysis. Secrets are never
logged.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger("sentinelai.llm")


class LLMClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.enabled = bool(settings.llm_api_key and settings.llm_api_key.strip())

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        max_tokens: int = 800,
        temperature: float = 0.2,
    ) -> str | None:
        """Return the assistant text, or ``None`` when unavailable/failed."""

        if not self.enabled:
            return None
        url = f"{self.settings.llm_base_url.rstrip('/')}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        try:
            response = httpx.post(
                url,
                headers={
                    "Authorization": f"Bearer {self.settings.llm_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self.settings.llm_timeout_seconds,
            )
            response.raise_for_status()
            data = response.json()
            choices = data.get("choices") or []
            if not choices:
                return None
            content = choices[0].get("message", {}).get("content")
            if not isinstance(content, str) or not content.strip():
                return None
            return content.strip()
        except Exception as exc:  # noqa: BLE001 - graceful degradation is intentional
            logger.warning("LLM request failed (%s); using deterministic analysis.", type(exc).__name__)
            return None
