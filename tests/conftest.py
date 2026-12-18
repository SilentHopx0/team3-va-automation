"""Shared pytest fixtures.

Tests use an in-memory SQLite database and mocked external services
(Telegram, git, OpenVAS/GMP). No real Railway deployment, Telegram account or
OpenVAS installation is required.

A real PostgreSQL instance can be used by setting TEST_DATABASE_URL; the same
tests then run against PostgreSQL to validate the real locking semantics.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
WORKER_DIR = ROOT / "worker"

# ``app.main`` builds a module-level app at import time and intentionally fails
# fast without configuration. Give the test process safe placeholder env values;
# every test that needs specific settings constructs its own Settings object.
os.environ.setdefault("WEBHOOK_SECRET", "test-webhook-secret-0123456789abcdef")
os.environ.setdefault("WORKER_TOKEN", "test-worker-token-0123456789abcdef")
os.environ.setdefault("DATABASE_URL", "sqlite:///./.pytest-import-placeholder.db")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("LOG_LEVEL", "WARNING")
os.environ.setdefault("DB_STARTUP_CHECK", "false")

for path in (str(BACKEND_DIR),):
    if path not in sys.path:
        sys.path.insert(0, path)
# The backend ``app`` package must win over the worker's identically named one;
# worker modules are always imported through the ``worker_app`` alias below.
while str(WORKER_DIR) in sys.path:
    sys.path.remove(str(WORKER_DIR))


def _register_worker_package() -> None:
    """Register the worker's ``app`` package as ``worker_app`` once per process."""
    if "worker_app" in sys.modules:
        return
    spec = importlib.util.spec_from_file_location(
        "worker_app",
        WORKER_DIR / "app" / "__init__.py",
        submodule_search_locations=[str(WORKER_DIR / "app")],
    )
    assert spec is not None and spec.loader is not None
    package = importlib.util.module_from_spec(spec)
    sys.modules["worker_app"] = package
    spec.loader.exec_module(package)


def worker_module(name: str) -> ModuleType:
    """Import a worker module under the alias package ``worker_app``.

    Both the backend and the worker use a top-level package named ``app``, so
    the worker package is registered under a separate name for tests.
    """
    _register_worker_package()
    return importlib.import_module(f"worker_app.{name}")


_register_worker_package()


WEBHOOK_SECRET = "test-webhook-secret-0123456789abcdef"
WORKER_TOKEN = "test-worker-token-0123456789abcdef"

SHA_HEAD = "a" * 40
SHA_MERGE = "b" * 40
SHA_PR = "c" * 40


def make_signature(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def repo_payload() -> dict[str, Any]:
    return {
        "id": 123456789,
        "full_name": "team4/capstone-app",
        "html_url": "https://github.com/team4/capstone-app",
        "private": True,
    }


def pull_request_payload(
    action: str = "opened",
    *,
    number: int = 12,
    merged: bool = False,
    head_ref: str = "feature/login",
    head_sha: str = SHA_PR,
    merge_commit_sha: str = SHA_MERGE,
    sender: str = "developer",
) -> dict[str, Any]:
    return {
        "action": action,
        "number": number,
        "pull_request": {
            "number": number,
            "merged": merged,
            "merge_commit_sha": merge_commit_sha if merged else None,
            "head": {"ref": head_ref, "sha": head_sha},
            "base": {"ref": "main", "sha": SHA_HEAD},
            "user": {"login": sender, "email": "developer@example.com"},
        },
        "repository": repo_payload(),
        "sender": {"login": sender},
    }


def push_payload(
    ref: str = "refs/heads/main",
    *,
    after: str = SHA_HEAD,
    sender: str = "developer",
) -> dict[str, Any]:
    return {
        "ref": ref,
        "before": "0" * 40,
        "after": after,
        "repository": repo_payload(),
        "pusher": {"name": "developer", "email": "developer@example.com"},
        "sender": {"login": sender},
        "commits": [],
    }


@pytest.fixture()
def settings(tmp_path: Path):
    """Backend Settings pointing at an isolated SQLite database."""
    from app.config import Settings

    database_url = (
        "sqlite:///" + str(tmp_path / "test.db")
    )
    return Settings(
        WEBHOOK_SECRET=WEBHOOK_SECRET,
        WORKER_TOKEN=WORKER_TOKEN,
        DATABASE_URL=database_url,
        APP_ENV="test",
        LOG_LEVEL="WARNING",
        DB_STARTUP_CHECK=True,
        JOB_LEASE_SECONDS=300,
        JOB_MAX_ATTEMPTS=3,
        JOB_RETRY_BACKOFF_SECONDS=60,
        JOB_RETRY_BACKOFF_MAX_SECONDS=900,
    )


@pytest.fixture()
def app(settings):
    from app.database import Base
    from app.main import create_app

    application = create_app(settings)
    Base.metadata.create_all(application.state.engine)
    yield application
    application.state.engine.dispose()


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def db_session(app):
    factory = app.state.sessionmaker
    session = factory()
    try:
        yield session
    finally:
        session.close()


def post_webhook(
    client: TestClient,
    event: str = "pull_request",
    payload: dict[str, Any] | None = None,
    *,
    delivery_id: str | None = None,
    signature: str | None = "auto",
    secret: str = WEBHOOK_SECRET,
    extra_headers: dict[str, str] | None = None,
):
    """POST a webhook the way GitHub would, with automatic signing."""
    import uuid as uuidlib

    if payload is None:
        payload = pull_request_payload()
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery_id or str(uuidlib.uuid4()),
    }
    if signature == "auto":
        headers["X-Hub-Signature-256"] = make_signature(secret, body)
    elif isinstance(signature, str):
        headers["X-Hub-Signature-256"] = signature
    if extra_headers:
        headers.update(extra_headers)
    return client.post("/webhook/github", content=body, headers=headers)


def worker_headers(token: str = WORKER_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def worker_token() -> str:
    return WORKER_TOKEN
