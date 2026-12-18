"""Protected worker API: claim jobs, submit results, report failures."""

from __future__ import annotations

import logging
from uuid import UUID, uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from . import job_service
from .config import Settings
from .database import get_db
from .job_service import JobStateError
from .schemas import (
    JobClaimResponse,
    JobCompleteResponse,
    JobEventPublic,
    JobFailPayload,
    JobFailResponse,
    JobHistoryResponse,
    JobPublic,
    JobResultPayload,
)
from .security import require_worker_token

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/worker", tags=["worker"])


def _parse_job_id(job_id: str) -> str:
    try:
        return str(UUID(job_id))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="job not found"
        ) from None


def _raise_state_error(exc: JobStateError) -> None:
    raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post(
    "/jobs/claim",
    response_model=JobClaimResponse,
    dependencies=[Depends(require_worker_token)],
)
def claim_job(
    request: Request,
    session: Session = Depends(get_db),
    worker_id: str | None = Query(default=None, max_length=128),
    body: dict | None = Body(default=None),
) -> JobClaimResponse:
    """Atomically claim the next available job, if any."""
    settings: Settings = request.app.state.settings

    if body is not None and not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="body must be a JSON object")
    if body and "worker_id" in body:
        candidate = body.get("worker_id")
        if candidate is not None and not isinstance(candidate, str):
            raise HTTPException(status_code=422, detail="worker_id must be a string")
        worker_id = candidate or worker_id

    resolved_worker_id = (worker_id or "").strip() or f"worker-{uuid4().hex[:12]}"
    if len(resolved_worker_id) > 128:
        raise HTTPException(status_code=422, detail="worker_id is too long")

    job = job_service.claim_next_job(
        session,
        worker_id=resolved_worker_id,
        lease_seconds=settings.JOB_LEASE_SECONDS,
    )
    if job is None:
        return JobClaimResponse(job=None, message="no job available")

    logger.info(
        "claimed job id=%s event=%s repo=%s attempt=%s worker=%s",
        job.id,
        job.event_type,
        job.repository_full_name,
        job.attempts,
        resolved_worker_id,
    )
    return JobClaimResponse(job=JobPublic.model_validate(job), message="job claimed")


@router.post(
    "/jobs/{job_id}/complete",
    response_model=JobCompleteResponse,
    dependencies=[Depends(require_worker_token)],
)
def complete_job(
    job_id: str,
    payload: JobResultPayload,
    session: Session = Depends(get_db),
) -> JobCompleteResponse:
    """Submit scan results for a claimed job."""
    canonical_id = _parse_job_id(job_id)
    try:
        job = job_service.complete_job(
            session,
            job_id=canonical_id,
            worker_id=payload.worker_id,
            result_status=payload.result_status,
            summary=payload.summary,
            checks=[check.model_dump(mode="json") for check in payload.checks],
            metadata=payload.metadata,
        )
    except JobStateError as exc:
        _raise_state_error(exc)

    logger.info(
        "completed job id=%s result_status=%s worker=%s",
        job.id,
        job.result_status,
        payload.worker_id,
    )
    return JobCompleteResponse(
        job=JobPublic.model_validate(job), message="job completed"
    )


@router.post(
    "/jobs/{job_id}/fail",
    response_model=JobFailResponse,
    dependencies=[Depends(require_worker_token)],
)
def fail_job(
    job_id: str,
    payload: JobFailPayload,
    request: Request,
    session: Session = Depends(get_db),
) -> JobFailResponse:
    """Report a job failure; retryable failures are re-queued with backoff."""
    settings: Settings = request.app.state.settings
    canonical_id = _parse_job_id(job_id)
    try:
        job, requeued = job_service.fail_job(
            session,
            job_id=canonical_id,
            worker_id=payload.worker_id,
            error_message=payload.error_message,
            retryable=payload.retryable,
            settings=settings,
        )
    except JobStateError as exc:
        _raise_state_error(exc)

    logger.info(
        "failed job id=%s requeued=%s attempts=%s/%s worker=%s",
        job.id,
        requeued,
        job.attempts,
        job.max_attempts,
        payload.worker_id,
    )
    return JobFailResponse(
        job=JobPublic.model_validate(job),
        requeued=requeued,
        message="job re-queued for retry" if requeued else "job marked as failed",
    )


@router.get(
    "/jobs/{job_id}",
    response_model=JobHistoryResponse,
    dependencies=[Depends(require_worker_token)],
)
def job_history(job_id: str, session: Session = Depends(get_db)) -> JobHistoryResponse:
    """Inspect one job and its state-transition history."""
    canonical_id = _parse_job_id(job_id)
    job, events = job_service.get_job_history(session, canonical_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="job not found")
    return JobHistoryResponse(
        job=JobPublic.model_validate(job),
        history=[JobEventPublic.model_validate(event) for event in events],
    )
