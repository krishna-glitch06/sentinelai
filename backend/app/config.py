"""Application settings loaded from environment variables (prefix ``SENTINEL_``)."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration.

    Every field can be overridden with an environment variable prefixed with
    ``SENTINEL_`` (for example ``SENTINEL_DATABASE_URL``) or via ``backend/.env``.
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SentinelAI"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False
    api_prefix: str = "/api/v1"

    # Storage
    database_url: str = "sqlite:///./data/sentinelai.db"

    # Browser access
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        ]
    )

    # Demo behaviour
    auto_seed: bool = True
    auto_investigate: bool = True
    correlation_window_minutes: int = 1440

    # Detection thresholds
    ml_alert_threshold: float = 0.66
    anomaly_alert_threshold: float = 0.80

    # Optional LLM provider (OpenAI-compatible chat completions)
    llm_api_key: str | None = None
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = 30.0

    # Optional live CVE research (NVD API 2.0 — no key required, rate limited)
    nvd_enabled: bool = True
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_timeout_seconds: float = 6.0

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
