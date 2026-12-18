"""Tests for GitHub event filtering (pull_request actions and push refs)."""

from __future__ import annotations

import pytest
from conftest import (
    SHA_HEAD,
    SHA_MERGE,
    SHA_PR,
    post_webhook,
    pull_request_payload,
    push_payload,
)


def _jobs(client, db_session):
    from app.models import Job
    from sqlalchemy import select

    db_session.expire_all()
    return db_session.execute(select(Job).order_by(Job.created_at)).scalars().all()


# ---------------------------------------------------------------------------
# Pull request events
# ---------------------------------------------------------------------------


def test_pull_request_opened_is_queued(client, db_session):
    response = post_webhook(
        client, "pull_request", pull_request_payload("opened"), delivery_id="pr-opened"
    )
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "accepted"
    assert body["job_id"] is not None

    jobs = _jobs(client, db_session)
    assert len(jobs) == 1
    job = jobs[0]
    assert job.event_type == "pull_request"
    assert job.action == "opened"
    assert job.pr_number == 12
    assert job.branch == "feature/login"
    assert job.commit_sha == SHA_PR
    assert job.actor == "developer"


def test_pull_request_synchronize_is_queued(client, db_session):
    response = post_webhook(
        client,
        "pull_request",
        pull_request_payload("synchronize"),
        delivery_id="pr-sync",
    )
    assert response.status_code == 202
    jobs = _jobs(client, db_session)
    assert len(jobs) == 1
    assert jobs[0].action == "synchronize"
    assert jobs[0].pr_number == 12


def test_pull_request_reopened_is_queued(client, db_session):
    response = post_webhook(
        client,
        "pull_request",
        pull_request_payload("reopened"),
        delivery_id="pr-reopened",
    )
    assert response.status_code == 202
    jobs = _jobs(client, db_session)
    assert len(jobs) == 1
    assert jobs[0].action == "reopened"


def test_merged_pull_request_is_queued_on_merge_commit(client, db_session):
    response = post_webhook(
        client,
        "pull_request",
        pull_request_payload("closed", merged=True),
        delivery_id="pr-merged",
    )
    assert response.status_code == 202
    jobs = _jobs(client, db_session)
    assert len(jobs) == 1
    job = jobs[0]
    assert job.action == "closed"
    assert job.event_type == "pull_request"
    assert job.pr_number == 12
    # Merged PRs are assessed on the commit that landed in the base branch.
    assert job.commit_sha == SHA_MERGE
    assert job.branch == "main"


def test_merged_pull_request_falls_back_to_head_sha_when_merge_sha_missing(
    client, db_session
):
    payload = pull_request_payload("closed", merged=True)
    payload["pull_request"]["merge_commit_sha"] = None
    response = post_webhook(client, "pull_request", payload, delivery_id="pr-merged-nosh")
    assert response.status_code == 202
    jobs = _jobs(client, db_session)
    assert jobs[0].commit_sha == SHA_PR
    assert jobs[0].branch == "main"


def test_unmerged_closed_pull_request_is_ignored(client, db_session):
    response = post_webhook(
        client,
        "pull_request",
        pull_request_payload("closed", merged=False),
        delivery_id="pr-closed-unmerged",
    )
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"
    assert "without merge" in response.json()["detail"]
    assert _jobs(client, db_session) == []


@pytest.mark.parametrize(
    "action",
    ["edited", "labeled", "assigned", "review_requested", "ready_for_review", "comment"],
)
def test_unrelated_pull_request_actions_are_ignored(client, db_session, action):
    response = post_webhook(
        client,
        "pull_request",
        pull_request_payload(action),
        delivery_id=f"pr-ignore-{action}",
    )
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"
    assert _jobs(client, db_session) == []


# ---------------------------------------------------------------------------
# Push events
# ---------------------------------------------------------------------------


def test_push_to_main_is_queued(client, db_session):
    response = post_webhook(
        client, "push", push_payload("refs/heads/main"), delivery_id="push-main"
    )
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"

    jobs = _jobs(client, db_session)
    assert len(jobs) == 1
    job = jobs[0]
    assert job.event_type == "push"
    assert job.action == "push"
    assert job.branch == "main"
    assert job.commit_sha == SHA_HEAD
    assert job.pr_number is None


@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/develop",
        "refs/heads/feature/login",
        "refs/heads/main-backup",
        "refs/tags/v1.0.0",
    ],
)
def test_push_to_other_refs_is_ignored(client, db_session, ref):
    response = post_webhook(
        client, "push", push_payload(ref), delivery_id=f"push-{ref.replace('/', '-')}"
    )
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"
    assert "non-main" in response.json()["detail"]
    assert _jobs(client, db_session) == []


def test_branch_deletion_push_is_ignored(client, db_session):
    payload = push_payload("refs/heads/main", after="0" * 40)
    response = post_webhook(client, "push", payload, delivery_id="push-delete-main")
    assert response.status_code == 202
    assert response.json()["status"] == "ignored"
    assert _jobs(client, db_session) == []


# ---------------------------------------------------------------------------
# Unsupported events
# ---------------------------------------------------------------------------


def test_other_event_types_are_ignored_not_errored(client, db_session):
    for event in ("issues", "issue_comment", "ping", "release"):
        response = post_webhook(
            client, event, {"zen": "Keep it logically awesome."}, delivery_id=f"ev-{event}"
        )
        assert response.status_code == 202, event
        assert response.json()["status"] == "ignored"
    assert _jobs(client, db_session) == []


def test_ignored_deliveries_are_recorded_for_audit(client, db_session):
    from app.models import WebhookDelivery

    post_webhook(
        client, "push", push_payload("refs/heads/other"), delivery_id="audit-ignored"
    )
    db_session.expire_all()
    delivery = db_session.get(WebhookDelivery, "audit-ignored")
    assert delivery is not None
    assert delivery.outcome == "ignored"
    assert delivery.job_id is None


def test_ignored_event_with_malformed_json_still_requires_signature(client):
    """Filtering happens after signature verification, never before."""
    response = post_webhook(
        client, "ping", {"zen": "hi"}, delivery_id="ping-bad-sig", signature="sha256=" + "0" * 64
    )
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# Unit-level filtering
# ---------------------------------------------------------------------------


def test_event_label_helper():
    from app.github_webhook import event_label

    assert event_label("pull_request", "opened") == "Pull Request Opened"
    assert event_label("pull_request", "synchronize") == "Pull Request Synchronized"
    assert event_label("pull_request", "reopened") == "Pull Request Reopened"
    assert event_label("pull_request", "closed") == "Pull Request Merged"
    assert event_label("push", "push") == "Push to main"


def test_payload_validation_strips_unnecessary_personal_data(client, db_session):
    from app.models import Job
    from sqlalchemy import select

    payload = pull_request_payload("opened")
    payload["pull_request"]["user"]["email"] = "secret@example.com"
    payload["sender"]["email"] = "secret@example.com"
    post_webhook(client, "pull_request", payload, delivery_id="pr-pii")

    db_session.expire_all()
    row = db_session.execute(select(Job)).scalars().one()
    dumped = str(row.__dict__)
    assert "secret@example.com" not in dumped


def test_length_limits_are_enforced_on_payload_strings(client):
    payload = push_payload()
    payload["repository"]["full_name"] = "team4/" + "a" * 300
    response = post_webhook(client, "push", payload, delivery_id="too-long-name")
    assert response.status_code == 400
