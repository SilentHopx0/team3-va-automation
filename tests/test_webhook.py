"""Tests for GitHub webhook signature verification and header validation."""

from __future__ import annotations

import json

import pytest
from conftest import (
    SHA_HEAD,
    WEBHOOK_SECRET,
    make_signature,
    post_webhook,
    push_payload,
)


def test_valid_signature_is_accepted(client):
    response = post_webhook(client, "push", push_payload())
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"


def test_invalid_signature_is_rejected(client):
    response = post_webhook(
        client, "push", push_payload(), signature="sha256=" + "0" * 64
    )
    assert response.status_code == 401
    assert "signature" in response.json()["detail"].lower()


def test_signature_computed_with_wrong_secret_is_rejected(client):
    response = post_webhook(
        client, "push", push_payload(), secret="wrong-secret-0123456789abcdef"
    )
    assert response.status_code == 401


def test_missing_signature_header_is_rejected(client):
    response = post_webhook(client, "push", push_payload(), signature=None)
    assert response.status_code == 401
    assert "X-Hub-Signature-256" in response.json()["detail"]


def test_malformed_signature_formats_are_rejected(client):
    for bad in (
        "sha256=tooshort",
        "sha1=" + "a" * 40,
        "sha256=" + "z" * 64,
        "not-a-signature",
        "sha256= " + "a" * 64,
    ):
        response = post_webhook(client, "push", push_payload(), signature=bad)
        assert response.status_code == 401, bad


def test_missing_event_header_is_rejected(client):
    body = json.dumps(push_payload()).encode()
    response = client.post(
        "/webhook/github",
        content=body,
        headers={
            "X-Hub-Signature-256": make_signature(WEBHOOK_SECRET, body),
            "X-GitHub-Delivery": "delivery-no-event",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 400
    assert "X-GitHub-Event" in response.json()["detail"]


def test_missing_delivery_header_is_rejected(client):
    body = json.dumps(push_payload()).encode()
    response = client.post(
        "/webhook/github",
        content=body,
        headers={
            "X-Hub-Signature-256": make_signature(WEBHOOK_SECRET, body),
            "X-GitHub-Event": "push",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 400
    assert "X-GitHub-Delivery" in response.json()["detail"]


def test_invalid_event_header_value_is_rejected(client):
    response = post_webhook(client, "push; rm -rf /", push_payload())
    assert response.status_code == 400


def test_invalid_delivery_header_value_is_rejected(client):
    response = post_webhook(
        client, "push", push_payload(), delivery_id="bad delivery id!!"
    )
    assert response.status_code == 400


def test_invalid_json_is_rejected(client):
    body = b"{not valid json"
    response = client.post(
        "/webhook/github",
        content=body,
        headers={
            "X-Hub-Signature-256": make_signature(WEBHOOK_SECRET, body),
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "delivery-bad-json",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 400


def test_signature_is_verified_before_payload_parsing(client):
    """A bad signature on malformed JSON must yield 401, not 400."""
    body = b"{not valid json"
    response = client.post(
        "/webhook/github",
        content=body,
        headers={
            "X-Hub-Signature-256": "sha256=" + "1" * 64,
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "delivery-badsig-badjson",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 401


def test_oversized_payload_is_rejected(client, app):
    client.app.state.settings.WEBHOOK_MAX_BODY_BYTES = 64
    body = json.dumps(push_payload()).encode()
    response = client.post(
        "/webhook/github",
        content=body,
        headers={
            "X-Hub-Signature-256": make_signature(WEBHOOK_SECRET, body),
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "delivery-too-large",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 413


def test_malformed_payload_is_rejected_after_valid_signature(client):
    response = post_webhook(client, "push", {"ref": "refs/heads/main"})
    assert response.status_code == 400
    assert "invalid payload" in response.json()["detail"]


@pytest.mark.parametrize(
    "payload",
    [
        {"repository": {"full_name": "bad name/with spaces"}, "ref": "refs/heads/main", "after": SHA_HEAD},
        {"repository": {"full_name": "a/b"}, "ref": "refs/heads/main", "after": "not-a-sha"},
        {"repository": {"full_name": "a/b"}, "ref": "refs/heads/main", "after": SHA_HEAD, "commits": "not-a-list"},
    ],
)
def test_malformed_payload_fields_are_rejected(client, payload):
    response = post_webhook(client, "push", payload)
    assert response.status_code == 400


def test_non_github_repository_url_is_not_trusted(client, db_session):
    from app.models import Job
    from sqlalchemy import select

    payload = push_payload()
    payload["repository"]["html_url"] = "https://evil.example/team4/capstone-app"
    response = post_webhook(client, "push", payload, delivery_id="evil-repo-url")
    assert response.status_code == 202
    db_session.expire_all()
    job = db_session.execute(select(Job)).scalars().one()
    assert job.repository_url == "https://github.com/team4/capstone-app"


def test_verification_unit_helpers():
    from app.security import compute_signature, verify_github_signature

    body = b'{"hello":"world"}'
    signature = compute_signature(WEBHOOK_SECRET, body)
    assert verify_github_signature(WEBHOOK_SECRET, body, signature) is True
    assert verify_github_signature(WEBHOOK_SECRET, body, signature.upper()) is False
    assert verify_github_signature(WEBHOOK_SECRET, body + b" ", signature) is False
    assert verify_github_signature(WEBHOOK_SECRET, body, None) is False
    assert verify_github_signature(WEBHOOK_SECRET, body, "") is False
