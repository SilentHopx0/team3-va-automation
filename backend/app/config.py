"""Application configuration for the Team 3 VA Automation backend.

All secrets are read from environment variables (or a local ``.env`` file that
is never committed). Values are validated on startup so a misconfigured
deployment fails fast instead of silently accepting insecure input.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def normalize_database_url(url: str) -> str:
    """Return a SQLAlchemy URL that uses the psycopg (v3) driver for PostgreSQL."""
    value = (url or "").strip()
    if not value:
        raise ValueError("DATABASE_URL must not be empty")
    if value.startswith("postgres://"):
        value = "postgresql+psycopg://" + value[len("postgres://") :]
    elif value.startswith("postgresql://"):
        value = "postgresql+psycopg://" + value[len("postgresql://") :]
    elif value.startswith("postgresql+psycopg2://"):
        value = "postgresql+psycopg://" + value[len("postgresql+psycopg2://") :]
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- Required secrets / connection -------------------------------------
    WEBHOOK_SECRET: SecretStr
    WORKER_TOKEN: SecretStr
    DATABASE_URL: str

    # ---- Runtime -----------------------------------------------------------
    APP_ENV: Literal["development", "production", "test"] = "development"
    LOG_LEVEL: str = "INFO"

    # ---- Job queue tuning --------------------------------------------------
    JOB_LEASE_SECONDS: int = Field(default=1800, ge=30, le=86400)
    JOB_MAX_ATTEMPTS: int = Field(default=3, ge=1, le=20)
    JOB_RETRY_BACKOFF_SECONDS: int = Field(default=60, ge=0, le=86400)
    JOB_RETRY_BACKOFF_MAX_SECONDS: int = Field(default=900, ge=0, le=86400)

    # ---- Webhook -----------------------------------------------------------
    WEBHOOK_MAX_BODY_BYTES: int = Field(
        default=2 * 1024 * 1024, ge=1024, le=20 * 1024 * 1024
    )

    # ---- Startup -----------------------------------------------------------
    DB_STARTUP_CHECK: bool = True

    # ---- Optional: notify the personal chat when an event is queued --------
    # The physical worker sends the scanner notifications. When these two
    # values are set here as well, the backend also sends an immediate
    # "queued" notification in a background task (best effort).
    TELEGRAM_BOT_TOKEN: SecretStr | None = None
    TELEGRAM_CHAT_ID: str | None = None
    TELEGRAM_NOTIFY_ON_QUEUE: bool = True

    @field_validator("WEBHOOK_SECRET", "WORKER_TOKEN")
    @classmethod
    def _validate_secret(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if raw != raw.strip():
            raise ValueError("secret must not contain leading or trailing whitespace")
        if len(raw) < 16:
            raise ValueError("secret must be at least 16 characters long")
        return value

    @field_validator("DATABASE_URL")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        normalize_database_url(value)
        return value

    @field_validator("APP_ENV", mode="before")
    @classmethod
    def _normalize_env(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    @field_validator("LOG_LEVEL")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in _LOG_LEVELS:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(_LOG_LEVELS)}")
        return level

    @field_validator("TELEGRAM_CHAT_ID")
    @classmethod
    def _validate_chat_id(cls, value: str | None) -> str | None:
        if value is None:
            return value
        candidate = value.strip()
        if not candidate:
            return None
        if not candidate.isdigit() or int(candidate) <= 0:
            raise ValueError(
                "TELEGRAM_CHAT_ID must be the positive numeric ID of your private "
                "chat with the bot (group chat IDs are negative and are rejected)"
            )
        return candidate

    @model_validator(mode="after")
    def _validate_telegram_pair(self) -> Settings:
        has_token = self.TELEGRAM_BOT_TOKEN is not None
        has_chat = bool(self.TELEGRAM_CHAT_ID)
        if has_token != has_chat:
            raise ValueError(
                "Set both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, or neither"
            )
        return self

    @property
    def sqlalchemy_url(self) -> str:
        return normalize_database_url(self.DATABASE_URL)

    def secret_values(self) -> list[str]:
        """Secret strings that must never appear in logs."""
        values = [
            self.WEBHOOK_SECRET.get_secret_value(),
            self.WORKER_TOKEN.get_secret_value(),
        ]
        if self.TELEGRAM_BOT_TOKEN is not None:
            values.append(self.TELEGRAM_BOT_TOKEN.get_secret_value())
        return values


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
