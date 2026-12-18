"""Pydantic request/response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

CheckStatus = Literal[
    "completed",  # ran and found nothing
    "findings",  # ran and found issues
    "not_installed",  # tool binary is not present on the worker host
    "not_configured",  # tool disabled or missing configuration (e.g. OpenVAS)
    "unavailable",  # tool reachable but currently unavailable (e.g. GMP down)
    "timeout",
    "failed",
    "skipped",
]

ResultStatus = Literal["clean", "findings", "partial", "error"]


class CheckResult(BaseModel):
    """Result of a single security tool run. Bounded in size on purpose."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    status: CheckStatus
    findings_count: int | None = Field(default=None, ge=0, le=1_000_000)
    summary: str = Field(default="", max_length=500)
    exit_code: int | None = None
    duration_seconds: float | None = Field(default=None, ge=0, le=86_400)
    details: dict[str, Any] | None = None

    @field_validator("details")
    @classmethod
    def _limit_details(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > 30:
            raise ValueError("details may contain at most 30 keys")
        for key, item in value.items():
            if len(str(key)) > 64:
                raise ValueError("detail keys must be at most 64 characters")
            if isinstance(item, str) and len(item) > 2000:
                raise ValueError("detail string values must be at most 2000 characters")
            if isinstance(item, (list, tuple, dict)) and len(item) > 50:
                raise ValueError("detail collections must contain at most 50 items")
        return value


class JobResultPayload(BaseModel):
    """Body submitted by the worker to POST /worker/jobs/{job_id}/complete."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=128)
    result_status: ResultStatus
    summary: str = Field(min_length=1, max_length=500)
    checks: list[CheckResult] = Field(default_factory=list, max_length=20)
    metadata: dict[str, Any] | None = None

    @field_validator("metadata")
    @classmethod
    def _limit_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > 20:
            raise ValueError("metadata may contain at most 20 keys")
        return value


class JobFailPayload(BaseModel):
    """Body submitted by the worker to POST /worker/jobs/{job_id}/fail."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=128)
    error_message: str = Field(min_length=1, max_length=2000)
    retryable: bool = True


class JobPublic(BaseModel):
    """Job representation returned to authenticated workers."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    github_delivery_id: str
    repository_full_name: str
    repository_url: str
    event_type: str
    action: str
    pr_number: int | None
    branch: str
    commit_sha: str
    actor: str | None
    status: str
    attempts: int
    max_attempts: int
    result_status: str | None
    result_summary: dict[str, Any] | None
    failure_message: str | None
    worker_id: str | None
    created_at: datetime
    updated_at: datetime
    claimed_at: datetime | None
    next_attempt_at: datetime | None
    lease_expires_at: datetime | None
    completed_at: datetime | None


class JobClaimResponse(BaseModel):
    job: JobPublic | None
    message: str


class JobEventPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    job_id: str
    event: str
    detail: str | None
    worker_id: str | None
    created_at: datetime


class JobHistoryResponse(BaseModel):
    job: JobPublic
    history: list[JobEventPublic]


class JobFailResponse(BaseModel):
    job: JobPublic
    requeued: bool
    message: str


class JobCompleteResponse(BaseModel):
    job: JobPublic
    message: str


class WebhookResponse(BaseModel):
    status: Literal["accepted", "duplicate", "ignored"]
    detail: str
    delivery_id: str
    job_id: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: str
    version: str


class ServiceInfo(BaseModel):
    service: str
    version: str
    environment: str
    endpoints: dict[str, str]
    timestamp: datetime


def parse_job_id(value: str) -> str:
    """Validate a job id path parameter and return its canonical string form."""
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("invalid job id") from exc
