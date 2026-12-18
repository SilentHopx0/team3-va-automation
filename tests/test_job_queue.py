"""Tests for the persistent job queue: dedupe, claiming, leases, retries, history."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    SHA_HEAD,
    post_webhook,
    push_payload,
    worker_headers,
)


def _enqueue_push(client, delivery_id="delivery-1"):
    response = post_webhook(
        client, "push", push_payload(), delivery_id=delivery_id
    )
    assert response.status_code == 202, response.text
    return response.json()["job_id"]


def _claim(client, worker_id="worker-a"):
    response = client.post(
        "/worker/jobs/claim", json={"worker_id": worker_id}, headers=worker_headers()
    )
    assert response.status_code == 200, response.text
    return response.json()["job"]


# ---------------------------------------------------------------------------
# Persistence & duplicate protection
# ---------------------------------------------------------------------------


def test_accepted_event_creates_persistent_job(client, db_session):
    from app.models import Job, JobEvent
    from sqlalchemy import select

    job_id = _enqueue_push(client, "delivery-persist")
    job = db_session.get(Job, job_id)
    assert job is not None
    assert job.status == "pending"
    assert job.repository_full_name == "team4/capstone-app"
    assert job.repository_url == "https://github.com/team4/capstone-app"
    assert job.event_type == "push"
    assert job.action == "push"
    assert job.branch == "main"
    assert job.commit_sha == SHA_HEAD
    assert job.actor == "developer"
    assert job.attempts == 0
    assert job.max_attempts == 3
    assert job.created_at is not None
    assert job.pr_number is None

    events = db_session.execute(
        select(JobEvent).where(JobEvent.job_id == job_id)
    ).scalars().all()
    assert [event.event for event in events] == ["queued"]


def test_duplicate_delivery_id_is_rejected_safely(client, db_session):
    from app.models import Job, WebhookDelivery
    from sqlalchemy import func, select

    first = post_webhook(client, "push", push_payload(), delivery_id="duplicate-1")
    assert first.status_code == 202
    assert first.json()["status"] == "accepted"

    second = post_webhook(client, "push", push_payload(), delivery_id="duplicate-1")
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert second.json()["job_id"] is None

    jobs = db_session.execute(select(func.count()).select_from(Job)).scalar_one()
    deliveries = db_session.execute(
        select(func.count()).select_from(WebhookDelivery)
    ).scalar_one()
    assert jobs == 1
    assert deliveries == 1


def test_duplicate_ignored_delivery_is_also_deduplicated(client):
    payload = push_payload("refs/heads/feature/other")
    first = post_webhook(client, "push", payload, delivery_id="dup-ignored")
    assert first.status_code == 202
    assert first.json()["status"] == "ignored"

    second = post_webhook(client, "push", payload, delivery_id="dup-ignored")
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"


def test_database_unique_constraint_blocks_duplicate_job_rows(client, db_session):
    from app.models import Job
    from sqlalchemy.exc import IntegrityError

    job_id = _enqueue_push(client, "unique-delivery-check")
    original = db_session.get(Job, job_id)
    clone = Job(
        id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        github_delivery_id=original.github_delivery_id,
        repository_full_name=original.repository_full_name,
        repository_url=original.repository_url,
        event_type="push",
        action="push",
        branch="main",
        commit_sha=SHA_HEAD,
        status="pending",
    )
    db_session.add(clone)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


# ---------------------------------------------------------------------------
# Claiming
# ---------------------------------------------------------------------------


def test_claim_returns_oldest_pending_job_and_marks_it_claimed(client, db_session):
    from app.models import Job

    first_id = _enqueue_push(client, "order-1")
    second_id = _enqueue_push(client, "order-2")

    job = _claim(client, "worker-a")
    assert job is not None
    assert job["id"] == first_id
    assert job["status"] == "claimed"
    assert job["worker_id"] == "worker-a"
    assert job["attempts"] == 1
    assert job["claimed_at"] is not None
    assert job["lease_expires_at"] is not None

    row = db_session.get(Job, first_id)
    db_session.refresh(row)
    assert row.status == "claimed"

    next_job = _claim(client, "worker-b")
    assert next_job["id"] == second_id


def test_claim_returns_none_when_queue_is_empty(client):
    response = client.post(
        "/worker/jobs/claim", json={"worker_id": "w"}, headers=worker_headers()
    )
    assert response.status_code == 200
    assert response.json()["job"] is None
    assert response.json()["message"] == "no job available"


def test_two_workers_cannot_claim_the_same_job(client):
    _enqueue_push(client, "single-job")
    first = _claim(client, "worker-a")
    second = client.post(
        "/worker/jobs/claim", json={"worker_id": "worker-b"}, headers=worker_headers()
    )
    assert first is not None
    assert second.json()["job"] is None


def test_claimed_job_with_active_lease_is_not_reclaimed(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "active-lease")
    _claim(client, "worker-a")

    row = db_session.get(Job, job_id)
    row.lease_expires_at = datetime.now(UTC) + timedelta(minutes=10)
    db_session.commit()

    assert _claim(client, "worker-b") is None


def test_expired_lease_is_reclaimed_by_another_worker(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "expired-lease")
    _claim(client, "worker-a")

    # Simulate a worker crash: lease expired ten minutes ago.
    row = db_session.get(Job, job_id)
    row.lease_expires_at = datetime.now(UTC) - timedelta(minutes=10)
    db_session.commit()

    second = _claim(client, "worker-b")
    assert second is not None
    assert second["id"] == job_id
    assert second["worker_id"] == "worker-b"
    assert second["attempts"] == 2
    assert second["status"] == "claimed"


def test_requeue_expired_leases_helper(client, db_session):
    from app.job_service import requeue_expired_leases
    from app.models import Job

    job_id = _enqueue_push(client, "housekeeping")
    _claim(client, "worker-a")
    row = db_session.get(Job, job_id)
    row.lease_expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.commit()

    count = requeue_expired_leases(db_session)
    assert count == 1
    db_session.expire_all()
    row = db_session.get(Job, job_id)
    assert row.status == "pending"
    assert row.worker_id is None


def test_claim_accepts_worker_id_query_parameter(client):
    _enqueue_push(client, "query-param")
    response = client.post(
        "/worker/jobs/claim?worker_id=query-worker", headers=worker_headers()
    )
    assert response.status_code == 200
    assert response.json()["job"]["worker_id"] == "query-worker"


def test_claim_generates_worker_id_when_omitted(client):
    _enqueue_push(client, "generated-id")
    response = client.post("/worker/jobs/claim", headers=worker_headers())
    assert response.status_code == 200
    assert response.json()["job"]["worker_id"].startswith("worker-")


# ---------------------------------------------------------------------------
# Completion
# ---------------------------------------------------------------------------


def test_job_completion_persists_results_and_history(client, db_session):
    from app.job_service import get_job_history

    job_id = _enqueue_push(client, "complete-1")
    _claim(client, "worker-a")

    payload = {
        "worker_id": "worker-a",
        "result_status": "findings",
        "summary": "2 finding(s) reported by Semgrep, Gitleaks",
        "checks": [
            {
                "name": "Semgrep",
                "status": "findings",
                "findings_count": 1,
                "summary": "1 static-analysis finding",
                "exit_code": 1,
                "duration_seconds": 1.25,
            },
            {
                "name": "OpenVAS",
                "status": "not_configured",
                "summary": "not configured: missing OPENVAS_TARGET_ID",
            },
        ],
        "metadata": {"worker_host": "worker-a"},
    }
    response = client.post(
        f"/worker/jobs/{job_id}/complete", json=payload, headers=worker_headers()
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["job"]["status"] == "completed"
    assert body["job"]["result_status"] == "findings"
    assert body["job"]["completed_at"] is not None
    assert body["job"]["lease_expires_at"] is None
    assert body["job"]["result_summary"]["summary"].startswith("2 finding(s)")
    assert body["job"]["result_summary"]["checks"][0]["name"] == "Semgrep"

    db_session.expire_all()
    job, events = get_job_history(db_session, job_id)
    assert [event.event for event in events] == ["queued", "claimed", "completed"]
    assert job.attempts == 1


def test_completed_job_cannot_be_claimed_again(client):
    _enqueue_push(client, "no-reclaim")
    job_id = _claim(client, "worker-a")["id"]
    client.post(
        f"/worker/jobs/{job_id}/complete",
        json={
            "worker_id": "worker-a",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [],
        },
        headers=worker_headers(),
    )
    assert _claim(client, "worker-b") is None


def test_complete_rejects_wrong_worker(client):
    _enqueue_push(client, "wrong-worker")
    job_id = _claim(client, "worker-a")["id"]
    response = client.post(
        f"/worker/jobs/{job_id}/complete",
        json={
            "worker_id": "worker-b",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [],
        },
        headers=worker_headers(),
    )
    assert response.status_code == 409


def test_complete_rejects_pending_job(client):
    job_id = _enqueue_push(client, "pending-complete")
    response = client.post(
        f"/worker/jobs/{job_id}/complete",
        json={
            "worker_id": "worker-a",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [],
        },
        headers=worker_headers(),
    )
    assert response.status_code == 409


def test_complete_rejects_unknown_job(client):
    response = client.post(
        "/worker/jobs/11111111-1111-1111-1111-111111111111/complete",
        json={
            "worker_id": "worker-a",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [],
        },
        headers=worker_headers(),
    )
    assert response.status_code == 404


def test_complete_rejects_malformed_job_id(client):
    response = client.post(
        "/worker/jobs/not-a-uuid/complete",
        json={
            "worker_id": "worker-a",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [],
        },
        headers=worker_headers(),
    )
    assert response.status_code == 404


def test_complete_validates_check_status_values(client):
    job_id = _enqueue_push(client, "bad-check-status")
    _claim(client, "worker-a")
    response = client.post(
        f"/worker/jobs/{job_id}/complete",
        json={
            "worker_id": "worker-a",
            "result_status": "clean",
            "summary": "no findings",
            "checks": [{"name": "Semgrep", "status": "totally-fine"}],
        },
        headers=worker_headers(),
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Failure & retry
# ---------------------------------------------------------------------------


def test_retryable_failure_requeues_job_with_backoff(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "retry-1")
    _claim(client, "worker-a")

    response = client.post(
        f"/worker/jobs/{job_id}/fail",
        json={
            "worker_id": "worker-a",
            "error_message": "git fetch failed: connection reset",
            "retryable": True,
        },
        headers=worker_headers(),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["requeued"] is True
    assert body["job"]["status"] == "pending"
    assert body["job"]["worker_id"] is None
    assert body["job"]["attempts"] == 1
    assert body["job"]["failure_message"].startswith("git fetch failed")
    assert body["job"]["next_attempt_at"] is not None

    row = db_session.get(Job, job_id)
    db_session.refresh(row)
    due = row.next_attempt_at
    if due.tzinfo is None:
        due = due.replace(tzinfo=UTC)
    assert due > datetime.now(UTC) + timedelta(seconds=30)


def test_requeued_job_is_not_immediately_claimable(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "backoff-check")
    _claim(client, "worker-a")
    client.post(
        f"/worker/jobs/{job_id}/fail",
        json={"worker_id": "worker-a", "error_message": "temporary", "retryable": True},
        headers=worker_headers(),
    )
    # Backoff is 60s by default: another claim must not pick it up yet.
    assert _claim(client, "worker-b") is None

    # Once the backoff timestamp passes, the job becomes claimable again.
    row = db_session.get(Job, job_id)
    row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
    db_session.commit()
    reclaimed = _claim(client, "worker-b")
    assert reclaimed is not None
    assert reclaimed["id"] == job_id
    assert reclaimed["attempts"] == 2


def test_permanent_failure_marks_job_failed(client, db_session):
    from app.job_service import get_job_history

    job_id = _enqueue_push(client, "permanent-1")
    _claim(client, "worker-a")

    response = client.post(
        f"/worker/jobs/{job_id}/fail",
        json={
            "worker_id": "worker-a",
            "error_message": "repository not allowed",
            "retryable": False,
        },
        headers=worker_headers(),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["requeued"] is False
    assert body["job"]["status"] == "failed"
    assert body["job"]["result_status"] == "error"
    assert body["job"]["completed_at"] is not None
    assert body["job"]["failure_message"] == "repository not allowed"

    assert _claim(client, "worker-b") is None
    db_session.expire_all()
    _, events = get_job_history(db_session, job_id)
    assert [event.event for event in events] == ["queued", "claimed", "failed"]


def test_retryable_failure_stops_after_max_attempts(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "max-attempts")
    for attempt in range(1, 4):
        claimed = _claim(client, f"worker-{attempt}")
        assert claimed is not None and claimed["id"] == job_id
        assert claimed["attempts"] == attempt

        response = client.post(
            f"/worker/jobs/{job_id}/fail",
            json={
                "worker_id": f"worker-{attempt}",
                "error_message": f"temporary failure {attempt}",
                "retryable": True,
            },
            headers=worker_headers(),
        )
        body = response.json()
        if attempt < 3:
            assert body["requeued"] is True
            row = db_session.get(Job, job_id)
            row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
            db_session.commit()
        else:
            assert body["requeued"] is False
            assert body["job"]["status"] == "failed"

    db_session.expire_all()
    row = db_session.get(Job, job_id)
    assert row.status == "failed"
    assert row.attempts == 3


def test_backoff_grows_exponentially(client, db_session):
    from app.models import Job

    job_id = _enqueue_push(client, "backoff-growth")
    delays = []
    for attempt in (1, 2):
        _claim(client, f"w{attempt}")
        before = datetime.now(UTC)
        client.post(
            f"/worker/jobs/{job_id}/fail",
            json={"worker_id": f"w{attempt}", "error_message": "x", "retryable": True},
            headers=worker_headers(),
        )
        db_session.expire_all()
        row = db_session.get(Job, job_id)
        due = row.next_attempt_at
        if due.tzinfo is None:
            due = due.replace(tzinfo=UTC)
        delays.append((due - before).total_seconds())
        row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        db_session.commit()

    # 60s then 120s (base 60 * 2^(attempt-1))
    assert 50 <= delays[0] <= 75
    assert 110 <= delays[1] <= 135


def test_fail_rejects_wrong_worker(client):
    job_id = _enqueue_push(client, "fail-wrong-worker")
    _claim(client, "worker-a")
    response = client.post(
        f"/worker/jobs/{job_id}/fail",
        json={"worker_id": "worker-b", "error_message": "x", "retryable": True},
        headers=worker_headers(),
    )
    assert response.status_code == 409


# ---------------------------------------------------------------------------
# Job history endpoint
# ---------------------------------------------------------------------------


def test_job_history_endpoint_requires_auth_and_returns_events(client):
    job_id = _enqueue_push(client, "history-1")
    _claim(client, "worker-a")

    unauth = client.get(f"/worker/jobs/{job_id}")
    assert unauth.status_code == 401

    response = client.get(f"/worker/jobs/{job_id}", headers=worker_headers())
    assert response.status_code == 200
    body = response.json()
    assert body["job"]["id"] == job_id
    assert [event["event"] for event in body["history"]] == ["queued", "claimed"]
    assert body["history"][1]["worker_id"] == "worker-a"
