"""Security tests: worker auth, secret redaction, config validation, path safety."""

from __future__ import annotations

import logging

import pytest
from conftest import WORKER_TOKEN, worker_headers
from pydantic import ValidationError

# ---------------------------------------------------------------------------
# Worker endpoint authentication
# ---------------------------------------------------------------------------


def test_worker_claim_requires_token(client):
    response = client.post("/worker/jobs/claim", json={"worker_id": "w1"})
    assert response.status_code == 401


def test_worker_claim_rejects_wrong_token(client):
    response = client.post(
        "/worker/jobs/claim",
        json={"worker_id": "w1"},
        headers=worker_headers("wrong-token-0123456789abcdef"),
    )
    assert response.status_code == 401


def test_worker_claim_rejects_wrong_auth_scheme(client):
    response = client.post(
        "/worker/jobs/claim",
        json={"worker_id": "w1"},
        headers={"Authorization": f"Basic {WORKER_TOKEN}"},
    )
    assert response.status_code == 401


def test_worker_claim_accepts_bearer_token(client):
    response = client.post(
        "/worker/jobs/claim", json={"worker_id": "w1"}, headers=worker_headers()
    )
    assert response.status_code == 200
    assert response.json()["job"] is None


def test_worker_claim_accepts_x_worker_token_header(client):
    response = client.post(
        "/worker/jobs/claim",
        json={"worker_id": "w1"},
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert response.status_code == 200


def test_worker_job_id_paths_require_auth(client):
    for method, path in (
        ("post", "/worker/jobs/11111111-1111-1111-1111-111111111111/complete"),
        ("post", "/worker/jobs/11111111-1111-1111-1111-111111111111/fail"),
        ("get", "/worker/jobs/11111111-1111-1111-1111-111111111111"),
    ):
        response = getattr(client, method)(path, headers={"Authorization": "Bearer nope"})
        assert response.status_code == 401, path


# ---------------------------------------------------------------------------
# Backend config validation
# ---------------------------------------------------------------------------


def test_backend_settings_rejects_weak_secrets():
    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(
            WEBHOOK_SECRET="short",
            WORKER_TOKEN="test-worker-token-0123456789abcdef",
            DATABASE_URL="sqlite:///x.db",
        )
    with pytest.raises(ValidationError):
        Settings(
            WEBHOOK_SECRET="test-webhook-secret-0123456789abcdef",
            WORKER_TOKEN="short",
            DATABASE_URL="sqlite:///x.db",
        )


def test_backend_settings_normalize_database_url():
    from app.config import Settings, normalize_database_url

    assert (
        normalize_database_url("postgres://u:p@h:5432/db")
        == "postgresql+psycopg://u:p@h:5432/db"
    )
    assert (
        normalize_database_url("postgresql://u:p@h:5432/db")
        == "postgresql+psycopg://u:p@h:5432/db"
    )
    settings = Settings(
        WEBHOOK_SECRET="test-webhook-secret-0123456789abcdef",
        WORKER_TOKEN="test-worker-token-0123456789abcdef",
        DATABASE_URL="postgresql://u:p@h:5432/db",
    )
    assert settings.sqlalchemy_url.startswith("postgresql+psycopg://")


def test_backend_settings_rejects_group_telegram_chat_id():
    from app.config import Settings

    with pytest.raises(Exception) as excinfo:
        Settings(
            WEBHOOK_SECRET="test-webhook-secret-0123456789abcdef",
            WORKER_TOKEN="test-worker-token-0123456789abcdef",
            DATABASE_URL="sqlite:///x.db",
            TELEGRAM_BOT_TOKEN="123456:AAabcdefghijklmnopqrstuvwxyz123456789",
            TELEGRAM_CHAT_ID="-100123456789",
        )
    assert "private chat" in str(excinfo.value).lower()


def test_backend_settings_requires_both_telegram_values():
    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(
            WEBHOOK_SECRET="test-webhook-secret-0123456789abcdef",
            WORKER_TOKEN="test-worker-token-0123456789abcdef",
            DATABASE_URL="sqlite:///x.db",
            TELEGRAM_CHAT_ID="123456789",
        )


def test_secret_str_is_not_exposed_by_repr():
    from app.config import Settings

    secrets_value = "super-secret-webhook-0123456789abcdef"
    settings = Settings(
        WEBHOOK_SECRET=secrets_value,
        WORKER_TOKEN="test-worker-token-0123456789abcdef",
        DATABASE_URL="sqlite:///x.db",
    )
    assert secrets_value not in repr(settings)


# ---------------------------------------------------------------------------
# Logging redaction
# ---------------------------------------------------------------------------


def test_redaction_filter_removes_secrets_and_tokens():
    from app.logging_config import SecretRedactionFilter, redact_text

    token = "123456789:AAabcdefghijklmnopqrstuvwxyz123456789"
    secret = "webhook-secret-value-0123456789"
    text = f"secret={secret} token=bot{token} sig=sha256={'a' * 64}"
    redacted = redact_text(text, [secret])
    assert secret not in redacted
    assert token not in redacted
    assert "a" * 64 not in redacted
    assert "[REDACTED]" in redacted

    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1, "leaking %s", (secret,), None
    )
    assert SecretRedactionFilter([secret]).filter(record) is True
    assert secret not in record.getMessage()


# ---------------------------------------------------------------------------
# Worker config validation
# ---------------------------------------------------------------------------


def _worker_settings(**overrides):
    from conftest import worker_module

    WorkerSettings = worker_module("config").Settings

    base = dict(
        API_BASE_URL="https://va.example.up.railway.app",
        WORKER_TOKEN="test-worker-token-0123456789abcdef",
        TELEGRAM_ENABLED=True,
        TELEGRAM_BOT_TOKEN="123456789:AAabcdefghijklmnopqrstuvwxyz123456789",
        TELEGRAM_CHAT_ID="123456789",
    )
    base.update(overrides)
    return WorkerSettings(**base)


def test_worker_settings_requires_telegram_when_enabled():
    with pytest.raises(ValidationError):
        _worker_settings(TELEGRAM_BOT_TOKEN=None, TELEGRAM_CHAT_ID=None)


def test_worker_settings_allows_disabling_telegram():
    settings = _worker_settings(
        TELEGRAM_ENABLED=False, TELEGRAM_BOT_TOKEN=None, TELEGRAM_CHAT_ID=None
    )
    assert settings.TELEGRAM_ENABLED is False


def test_worker_settings_rejects_plain_http_for_remote_backend():
    with pytest.raises(Exception) as excinfo:
        _worker_settings(API_BASE_URL="http://railway.example.com")
    assert "https" in str(excinfo.value).lower()


def test_worker_settings_allows_localhost_http():
    settings = _worker_settings(API_BASE_URL="http://localhost:8000")
    assert settings.API_BASE_URL == "http://localhost:8000"


def test_worker_settings_rejects_group_chat_id():
    with pytest.raises(Exception) as excinfo:
        _worker_settings(TELEGRAM_CHAT_ID="-100987654321")
    assert "private chat" in str(excinfo.value).lower()


def test_worker_settings_parses_allow_list_and_rejects_bad_uuids():
    settings = _worker_settings(
        ALLOWED_REPOSITORIES="team4/app, Team4/Other-App ,",
        ENABLE_OPENVAS=False,
    )
    assert settings.allowed_repositories == frozenset({"team4/app", "team4/other-app"})
    with pytest.raises(ValidationError):
        _worker_settings(OPENVAS_TARGET_ID="not-a-uuid")


def test_worker_settings_openvas_configured_requires_target():
    settings = _worker_settings(
        ENABLE_OPENVAS=True,
        OPENVAS_HOST="100.64.0.5",
        OPENVAS_USERNAME="admin",
        OPENVAS_PASSWORD="gmppassword",
        OPENVAS_TARGET_ID=None,
        OPENVAS_TASK_ID="11111111-1111-1111-1111-111111111111",
    )
    assert settings.openvas_configured() is False


def test_worker_settings_openvas_configured_with_task_id():
    settings = _worker_settings(
        ENABLE_OPENVAS=True,
        OPENVAS_HOST="100.64.0.5",
        OPENVAS_USERNAME="admin",
        OPENVAS_PASSWORD="gmppassword",
        OPENVAS_TARGET_ID="22222222-2222-2222-2222-222222222222",
        OPENVAS_TASK_ID="11111111-1111-1111-1111-111111111111",
    )
    assert settings.openvas_configured() is True


# ---------------------------------------------------------------------------
# Repository allow-list / clone safety
# ---------------------------------------------------------------------------


def test_repository_allow_list_blocks_unapproved_repositories(tmp_path):
    from conftest import worker_module

    repo = worker_module("repo")
    RepositoryFetcher = repo.RepositoryFetcher
    RepositoryNotAllowed = repo.RepositoryNotAllowed

    fetcher = RepositoryFetcher(
        workspace=tmp_path,
        allowed_repositories=frozenset({"team4/capstone-app"}),
    )
    with pytest.raises(RepositoryNotAllowed):
        fetcher.validate_target("attacker/malware")
    with pytest.raises(RepositoryNotAllowed):
        fetcher.validate_target("team4/capstone-app/../../etc")

    name, url = fetcher.validate_target("team4/capstone-app")
    assert name == "team4/capstone-app"
    assert url == "https://github.com/team4/capstone-app.git"


def test_repository_fetch_blocked_when_allow_list_empty(tmp_path):
    from conftest import worker_module

    repo = worker_module("repo")
    RepositoryFetcher = repo.RepositoryFetcher
    RepositoryNotAllowed = repo.RepositoryNotAllowed

    fetcher = RepositoryFetcher(workspace=tmp_path, allowed_repositories=frozenset())
    with pytest.raises(RepositoryNotAllowed):
        fetcher.validate_target("team4/capstone-app")


def test_repository_fetch_rejects_invalid_commit_sha(tmp_path):
    from conftest import worker_module

    repo = worker_module("repo")
    RepositoryError = repo.RepositoryError
    RepositoryFetcher = repo.RepositoryFetcher

    fetcher = RepositoryFetcher(
        workspace=tmp_path, allowed_repositories=frozenset({"team4/capstone-app"})
    )
    with pytest.raises(RepositoryError):
        fetcher.fetch(
            repository_full_name="team4/capstone-app",
            commit_sha="--upload-pack=evil",
            branch="main",
        )
