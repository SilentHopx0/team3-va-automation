"""Worker configuration, validated at startup from environment variables."""

from __future__ import annotations

import os
import re
import socket
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- Backend connection (required) -------------------------------------
    API_BASE_URL: str
    WORKER_TOKEN: SecretStr

    # ---- Worker identity / loop --------------------------------------------
    WORKER_ID: str | None = None
    WORKER_POLL_INTERVAL: float = Field(default=5.0, ge=0.5, le=300)
    WORKER_MAX_RETRIES: int = Field(default=5, ge=0, le=20)
    API_TIMEOUT_SECONDS: float = Field(default=30.0, ge=1, le=300)

    # ---- Telegram (required unless TELEGRAM_ENABLED=false) -----------------
    TELEGRAM_ENABLED: bool = True
    TELEGRAM_BOT_TOKEN: SecretStr | None = None
    TELEGRAM_CHAT_ID: str | None = None
    TELEGRAM_TIMEOUT_SECONDS: float = Field(default=10.0, ge=1, le=60)
    # Attach the plain-text scan report as a document (sendDocument).
    TELEGRAM_SEND_REPORT: bool = True

    # ---- Repository workspace / allowed repositories -----------------------
    REPOSITORY_WORKSPACE: str = "./workspace"
    ALLOWED_REPOSITORIES: str = ""
    GITHUB_TOKEN: SecretStr | None = None
    GIT_TIMEOUT_SECONDS: int = Field(default=180, ge=10, le=1800)

    # ---- Source-code scanners ----------------------------------------------
    ENABLE_SEMGREP: bool = True
    ENABLE_GITLEAKS: bool = True
    ENABLE_TRIVY: bool = True

    SEMGREP_BINARY: str = "semgrep"
    SEMGREP_CONFIG: str = "p/default"
    SEMGREP_TIMEOUT_SECONDS: int = Field(default=600, ge=10, le=7200)

    GITLEAKS_BINARY: str = "gitleaks"
    GITLEAKS_TIMEOUT_SECONDS: int = Field(default=300, ge=10, le=7200)

    TRIVY_BINARY: str = "trivy"
    TRIVY_TIMEOUT_SECONDS: int = Field(default=600, ge=10, le=7200)
    TRIVY_SCANNERS: str = "vuln,misconfig"

    SCAN_REPORT_MAX_BYTES: int = Field(default=20 * 1024 * 1024, ge=1024, le=200 * 1024 * 1024)

    # ---- OpenVAS / Greenbone GMP -------------------------------------------
    ENABLE_OPENVAS: bool = True
    OPENVAS_HOST: str | None = None
    OPENVAS_PORT: int = Field(default=9390, ge=1, le=65535)
    OPENVAS_USERNAME: str | None = None
    OPENVAS_PASSWORD: SecretStr | None = None
    OPENVAS_TARGET_ID: str | None = None
    OPENVAS_SCAN_CONFIG_ID: str | None = None
    OPENVAS_SCANNER_ID: str | None = None
    OPENVAS_TASK_ID: str | None = None
    OPENVAS_MAX_WAIT_SECONDS: int = Field(default=3600, ge=30, le=86400)
    OPENVAS_POLL_INTERVAL: float = Field(default=10.0, ge=1, le=300)
    OPENVAS_SOCKET_TIMEOUT: int = Field(default=60, ge=5, le=600)

    # ---- Logging -----------------------------------------------------------
    LOG_LEVEL: str = "INFO"

    @field_validator("API_BASE_URL")
    @classmethod
    def _validate_api_base_url(cls, value: str) -> str:
        candidate = value.strip().rstrip("/")
        parsed = urlparse(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("API_BASE_URL must be a full http(s) URL")
        hostname = (parsed.hostname or "").lower()
        if parsed.scheme != "https" and hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError(
                "API_BASE_URL must use https:// (http:// is only allowed for localhost)"
            )
        if parsed.username or parsed.password:
            raise ValueError("API_BASE_URL must not contain credentials")
        if parsed.query or parsed.fragment:
            raise ValueError("API_BASE_URL must not contain a query string or fragment")
        return candidate

    @field_validator("WORKER_TOKEN")
    @classmethod
    def _validate_worker_token(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if len(raw) < 16 or raw != raw.strip():
            raise ValueError("WORKER_TOKEN must be at least 16 characters without whitespace")
        return value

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

    @field_validator("LOG_LEVEL")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in _LOG_LEVELS:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(_LOG_LEVELS)}")
        return level

    @field_validator("OPENVAS_TARGET_ID", "OPENVAS_SCAN_CONFIG_ID", "OPENVAS_SCANNER_ID", "OPENVAS_TASK_ID")
    @classmethod
    def _validate_optional_uuid(cls, value: str | None) -> str | None:
        if value is None:
            return value
        candidate = value.strip()
        if not candidate:
            return None
        pattern = re.compile(
            r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
        )
        if not pattern.fullmatch(candidate):
            raise ValueError("must be a Greenbone UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")
        return candidate

    @field_validator("WORKER_ID")
    @classmethod
    def _validate_worker_id(cls, value: str | None) -> str | None:
        if value is None:
            return value
        candidate = value.strip()
        if not candidate:
            return None
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", candidate):
            raise ValueError("WORKER_ID may contain letters, digits, dot, underscore and dash only")
        return candidate

    @model_validator(mode="after")
    def _validate_telegram(self) -> Settings:
        has_token = self.TELEGRAM_BOT_TOKEN is not None
        has_chat = bool(self.TELEGRAM_CHAT_ID)
        if self.TELEGRAM_ENABLED:
            if not (has_token and has_chat):
                raise ValueError(
                    "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required when "
                    "TELEGRAM_ENABLED=true (set TELEGRAM_ENABLED=false for development)"
                )
        elif has_token != has_chat:
            raise ValueError("Set both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, or neither")
        return self

    # ---- Derived helpers ---------------------------------------------------

    @property
    def worker_id(self) -> str:
        if self.WORKER_ID:
            return self.WORKER_ID
        hostname = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:48] or "worker"
        return f"{hostname}-{os.getpid()}"

    @property
    def workspace_path(self) -> Path:
        return Path(self.REPOSITORY_WORKSPACE).expanduser().resolve()

    @property
    def allowed_repositories(self) -> frozenset[str]:
        entries = {
            item.strip().lower()
            for item in self.ALLOWED_REPOSITORIES.split(",")
            if item.strip()
        }
        return frozenset(entries)

    @property
    def source_scanners_enabled(self) -> bool:
        return self.ENABLE_SEMGREP or self.ENABLE_GITLEAKS or self.ENABLE_TRIVY

    def openvas_configured(self) -> bool:
        """True only when every value required to start an authorized scan is set."""
        if not self.ENABLE_OPENVAS:
            return False
        if not (self.OPENVAS_HOST and self.OPENVAS_USERNAME and self.OPENVAS_PASSWORD):
            return False
        if not self.OPENVAS_TARGET_ID:
            return False
        # Either reuse an existing task or create one (needs config + scanner).
        return bool(self.OPENVAS_TASK_ID or (self.OPENVAS_SCAN_CONFIG_ID and self.OPENVAS_SCANNER_ID))

    def secret_values(self) -> list[str]:
        values = [self.WORKER_TOKEN.get_secret_value()]
        for field in ("TELEGRAM_BOT_TOKEN", "OPENVAS_PASSWORD", "GITHUB_TOKEN"):
            secret = getattr(self, field)
            if secret is not None:
                values.append(secret.get_secret_value())
        return values


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
