"""Persistent job queue: delivery dedupe, atomic claiming, leases, retries, history."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import Settings
from .github_webhook import EventDecision, build_job_values
from .models import Job, JobEvent, JobStatus, WebhookDelivery


def utcnow() -> datetime:
    return datetime.now(UTC)


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; normalise everything to UTC-aware."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


@dataclass
class DeliveryOutcome:
    created: bool
    outcome: str  # accepted | ignored | duplicate
    detail: str
    job: Job | None = None


class JobStateError(Exception):
    """Raised when a worker tries to change a job in an invalid state."""

    def __init__(self, message: str, status_code: int = 409) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def record_delivery(
    session: Session,
    *,
    delivery_id: str,
    event_type: str,
    decision: EventDecision,
    settings: Settings,
) -> DeliveryOutcome:
    """Persist a GitHub delivery and (if accepted) enqueue exactly one job.

    The ``webhook_deliveries.delivery_id`` primary key and the unique
    ``jobs.github_delivery_id`` constraint enforce duplicate protection at the
    database level, so concurrent deliveries of the same event cannot both win.
    """
    existing = session.get(WebhookDelivery, delivery_id)
    if existing is not None:
        return DeliveryOutcome(
            created=False,
            outcome="duplicate",
            detail=f"delivery {delivery_id} was already received ({existing.outcome})",
        )

    job: Job | None = None
    try:
        if decision.accepted:
            job = Job(**build_job_values(decision, delivery_id, settings.JOB_MAX_ATTEMPTS))
            session.add(job)
            session.flush()  # assigns job.id, surfaces unique-violation early
            session.add(
                JobEvent(job_id=job.id, event="queued", detail=decision.detail)
            )
            outcome = "accepted"
            detail = decision.detail
        else:
            outcome = "ignored"
            detail = decision.detail

        session.add(
            WebhookDelivery(
                delivery_id=delivery_id,
                event_type=event_type[:64],
                action=(decision.action or None) and decision.action[:64],
                repository_full_name=(decision.repository_full_name or None)
                and decision.repository_full_name[:255],
                outcome=outcome,
                outcome_detail=detail[:255],
                job_id=job.id if job is not None else None,
            )
        )
        session.commit()
    except IntegrityError:
        session.rollback()
        return DeliveryOutcome(
            created=False,
            outcome="duplicate",
            detail=f"delivery {delivery_id} was already received",
        )
    except Exception:
        session.rollback()
        raise

    return DeliveryOutcome(created=True, outcome=outcome, detail=detail, job=job)


def _candidate_ids(session: Session, now: datetime, limit: int = 5) -> list[str]:
    """Jobs that are pending-and-due, or claimed with an expired lease."""
    stmt = (
        select(Job.id)
        .where(
            ((Job.status == JobStatus.PENDING) & ((Job.next_attempt_at.is_(None)) | (Job.next_attempt_at <= now)))
            | ((Job.status == JobStatus.CLAIMED) & (Job.lease_expires_at.is_not(None)) & (Job.lease_expires_at < now))
        )
        .order_by(Job.created_at.asc())
        .limit(limit)
    )
    return list(session.execute(stmt).scalars().all())


def claim_next_job(
    session: Session,
    *,
    worker_id: str,
    lease_seconds: int,
) -> Job | None:
    """Atomically claim the next available job for ``worker_id``.

    Uses a conditional UPDATE (``WHERE status = 'pending' OR lease expired``)
    and checks the affected row count. This is atomic on PostgreSQL: the
    UPDATE re-evaluates its WHERE clause after acquiring the row lock, so two
    workers racing for the same job cannot both see ``rowcount == 1``.
    """
    now = utcnow()
    lease_expires_at = now + timedelta(seconds=lease_seconds)

    for candidate_id in _candidate_ids(session, now):
        prior = session.get(Job, candidate_id)
        prior_status = prior.status if prior is not None else None

        result = session.execute(
            update(Job)
            .where(
                Job.id == candidate_id,
                (
                    (Job.status == JobStatus.PENDING)
                    & ((Job.next_attempt_at.is_(None)) | (Job.next_attempt_at <= now))
                )
                | (
                    (Job.status == JobStatus.CLAIMED)
                    & (Job.lease_expires_at.is_not(None))
                    & (Job.lease_expires_at < now)
                ),
            )
            .values(
                status=JobStatus.CLAIMED,
                worker_id=worker_id,
                claimed_at=now,
                lease_expires_at=lease_expires_at,
                next_attempt_at=None,
                attempts=Job.attempts + 1,
                updated_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount != 1:
            session.rollback()
            continue

        session.add(
            JobEvent(
                job_id=candidate_id,
                event="claimed_reclaimed_lease" if prior_status == JobStatus.CLAIMED else "claimed",
                detail=f"worker={worker_id} lease={lease_seconds}s",
                worker_id=worker_id,
            )
        )
        session.commit()
        job = session.get(Job, candidate_id)
        if job is not None:
            session.refresh(job)
        return job

    session.rollback()
    return None


def _load_claimed_job(session: Session, job_id: str, worker_id: str) -> Job:
    job = session.get(Job, job_id)
    if job is None:
        raise JobStateError("job not found", status_code=404)
    if job.status != JobStatus.CLAIMED:
        raise JobStateError(
            f"job is '{job.status}', not 'claimed'; it cannot be updated", status_code=409
        )
    if job.worker_id != worker_id:
        raise JobStateError("job is claimed by a different worker", status_code=409)
    return job


def complete_job(
    session: Session,
    *,
    job_id: str,
    worker_id: str,
    result_status: str,
    summary: str,
    checks: list[dict],
    metadata: dict | None,
    now: datetime | None = None,
) -> Job:
    now = now or utcnow()
    job = _load_claimed_job(session, job_id, worker_id)

    job.status = JobStatus.COMPLETED
    job.result_status = result_status
    job.result_summary = {
        "summary": summary,
        "checks": checks,
        "metadata": metadata or {},
    }
    job.failure_message = None
    job.completed_at = now
    job.lease_expires_at = None
    job.updated_at = now
    session.add(
        JobEvent(
            job_id=job.id,
            event="completed",
            detail=f"result_status={result_status} summary={summary}"[:1000],
            worker_id=worker_id,
        )
    )
    session.commit()
    session.refresh(job)
    return job


def fail_job(
    session: Session,
    *,
    job_id: str,
    worker_id: str,
    error_message: str,
    retryable: bool,
    settings: Settings,
    now: datetime | None = None,
) -> tuple[Job, bool]:
    """Record a failure. Returns ``(job, requeued)``.

    Retryable failures are re-queued with exponential backoff until the job
    reaches ``max_attempts``; everything else is marked permanently failed.
    """
    now = now or utcnow()
    job = _load_claimed_job(session, job_id, worker_id)

    job.failure_message = error_message[:2000]
    job.lease_expires_at = None
    job.updated_at = now

    will_requeue = bool(retryable) and job.attempts < job.max_attempts
    if will_requeue:
        backoff = settings.JOB_RETRY_BACKOFF_SECONDS * (2 ** max(0, job.attempts - 1))
        backoff = min(backoff, settings.JOB_RETRY_BACKOFF_MAX_SECONDS)
        job.status = JobStatus.PENDING
        job.worker_id = None
        job.next_attempt_at = now + timedelta(seconds=backoff)
        detail = f"retryable failure, attempt {job.attempts}/{job.max_attempts}, retry in {backoff}s: {error_message}"
    else:
        job.status = JobStatus.FAILED
        job.result_status = "error"
        job.completed_at = now
        job.next_attempt_at = None
        detail = f"permanent failure: {error_message}"

    session.add(
        JobEvent(
            job_id=job.id,
            event="requeued" if will_requeue else "failed",
            detail=detail[:1000],
            worker_id=worker_id,
        )
    )
    session.commit()
    session.refresh(job)
    return job, will_requeue


def requeue_expired_leases(session: Session, now: datetime | None = None) -> int:
    """Return claimed jobs whose lease expired back to pending (housekeeping)."""
    now = now or utcnow()
    result = session.execute(
        update(Job)
        .where(
            Job.status == JobStatus.CLAIMED,
            Job.lease_expires_at.is_not(None),
            Job.lease_expires_at < now,
        )
        .values(
            status=JobStatus.PENDING,
            worker_id=None,
            lease_expires_at=None,
            next_attempt_at=now,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    session.commit()
    return int(result.rowcount or 0)


def get_job_history(session: Session, job_id: str) -> tuple[Job | None, list[JobEvent]]:
    job = session.get(Job, job_id)
    if job is None:
        return None, []
    events = list(
        session.execute(
            select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.id.asc())
        ).scalars()
    )
    return job, events
