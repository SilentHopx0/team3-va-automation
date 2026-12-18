"""Integration tests against a REAL PostgreSQL database (and optionally a live HTTP server).

These tests are skipped unless TEST_DATABASE_URL is set, e.g.:

    TEST_DATABASE_URL=postgresql://va@127.0.0.1:55432/va pytest tests/test_integration.py

They validate what SQLite cannot: PostgreSQL row locking under concurrent
claim attempts, the Alembic migration, real HTTP between worker and backend,
and a real ``git`` checkout of a repository.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import (
    ROOT,
    WEBHOOK_SECRET,
    WORKER_TOKEN,
    make_signature,
    worker_module,
)

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="TEST_DATABASE_URL not set; skipping real PostgreSQL integration tests",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pg_schema(tmp_path_factory):
    """Run the real Alembic migration against TEST_DATABASE_URL once per module."""
    database_url = TEST_DATABASE_URL.replace("postgresql://", "postgresql+psycopg://")
    if database_url.startswith("postgres://"):
        database_url = database_url.replace("postgres://", "postgresql+psycopg://")

    # Drop and recreate the public schema so each run is clean.
    import psycopg

    raw = TEST_DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(raw, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE")
        conn.execute("CREATE SCHEMA public")

    env = dict(os.environ)
    env["DATABASE_URL"] = TEST_DATABASE_URL
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(ROOT / "backend"),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return database_url


@pytest.fixture()
def pg_settings(pg_schema):
    from app.config import Settings

    return Settings(
        WEBHOOK_SECRET=WEBHOOK_SECRET,
        WORKER_TOKEN=WORKER_TOKEN,
        DATABASE_URL=pg_schema,
        APP_ENV="test",
        LOG_LEVEL="WARNING",
        DB_STARTUP_CHECK=True,
        JOB_LEASE_SECONDS=300,
        JOB_MAX_ATTEMPTS=3,
        JOB_RETRY_BACKOFF_SECONDS=60,
    )


@pytest.fixture()
def pg_app(pg_settings):
    from app.main import create_app

    application = create_app(pg_settings)
    yield application
    application.state.engine.dispose()


@pytest.fixture()
def pg_client(pg_app):
    from fastapi.testclient import TestClient

    with TestClient(pg_app) as client:
        yield client


def _clean_tables(pg_app):
    from sqlalchemy import text

    with pg_app.state.engine.begin() as conn:
        conn.execute(text("TRUNCATE job_events, webhook_deliveries, jobs CASCADE"))


# ---------------------------------------------------------------------------
# PostgreSQL-level concurrency
# ---------------------------------------------------------------------------


def test_concurrent_claims_only_one_worker_wins_postgres(pg_app, pg_settings):
    """N threads race to claim one job against real PostgreSQL row locking."""
    from app import job_service
    from app.github_webhook import EventDecision
    from app.models import Job, JobStatus
    from sqlalchemy import select

    _clean_tables(pg_app)
    factory = pg_app.state.sessionmaker

    # Enqueue exactly one job.
    session = factory()
    try:
        decision = EventDecision(
            accepted=True,
            detail="push to main accepted",
            event_type="push",
            action="push",
            repository_full_name="team4/capstone-app",
            repository_url="https://github.com/team4/capstone-app",
            branch="main",
            commit_sha="a" * 40,
            actor="developer",
        )
        outcome = job_service.record_delivery(
            session,
            delivery_id="pg-race-delivery",
            event_type="push",
            decision=decision,
            settings=pg_settings,
        )
        assert outcome.created and outcome.job is not None
        job_id = outcome.job.id
    finally:
        session.close()

    barrier = threading.Barrier(8)
    winners: list[str] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(worker_id: str) -> None:
        own_session = factory()
        try:
            barrier.wait(timeout=10)
            claimed = job_service.claim_next_job(
                own_session, worker_id=worker_id, lease_seconds=120
            )
            if claimed is not None:
                with lock:
                    winners.append(worker_id)
        except BaseException as exc:  # pragma: no cover - failure path
            with lock:
                errors.append(exc)
        finally:
            own_session.close()

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors, errors
    assert winners == [winners[0]] if winners else False
    assert len(winners) == 1

    verify = factory()
    try:
        job = verify.get(Job, job_id)
        assert job is not None
        assert job.status == JobStatus.CLAIMED
        assert job.worker_id == winners[0]
        assert job.attempts == 1
        events = verify.execute(
            select(Job)
        ).scalars().all()
        assert len(events) == 1
    finally:
        verify.close()


def test_duplicate_delivery_insert_is_atomic_on_postgres(pg_app, pg_settings):
    """Two concurrent records of the same delivery id: only one wins."""
    from app import job_service
    from app.github_webhook import EventDecision
    from sqlalchemy.exc import IntegrityError

    _clean_tables(pg_app)
    factory = pg_app.state.sessionmaker
    decision = EventDecision(
        accepted=True,
        detail="push to main accepted",
        event_type="push",
        action="push",
        repository_full_name="team4/capstone-app",
        repository_url="https://github.com/team4/capstone-app",
        branch="main",
        commit_sha="a" * 40,
        actor="developer",
    )

    barrier = threading.Barrier(6)
    results: list[str] = []
    lock = threading.Lock()

    def record() -> None:
        session = factory()
        try:
            barrier.wait(timeout=10)
            outcome = job_service.record_delivery(
                session,
                delivery_id="pg-dup-delivery",
                event_type="push",
                decision=decision,
                settings=pg_settings,
            )
            with lock:
                results.append(outcome.outcome)
        except IntegrityError:  # pragma: no cover - race path
            with lock:
                results.append("integrity_error")
        finally:
            session.close()

    threads = [threading.Thread(target=record) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert results.count("accepted") == 1
    assert all(r in ("accepted", "duplicate", "integrity_error") for r in results)


# ---------------------------------------------------------------------------
# Real HTTP end-to-end: live uvicorn backend + worker over HTTP + real git
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _make_local_git_repo(path: Path) -> tuple[str, str]:
    """Create a local git repository with one commit. Returns (branch, sha)."""
    path.mkdir(parents=True, exist_ok=True)
    (path / "app.py").write_text("print('hello world')\n", encoding="utf-8")
    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "HOME": str(path.parent),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )

    def git(*args: str) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(path),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return completed.stdout.strip()

    git("init", "-q", "-b", "main")
    git("add", "app.py")
    git("commit", "-q", "-m", "initial")
    sha = git("rev-parse", "HEAD")
    return "main", sha


def test_real_git_checkout_with_allow_listed_local_repository(tmp_path):
    """Exercise the real git init/fetch/checkout path of RepositoryFetcher."""
    repo = worker_module("repo")

    source_repo = tmp_path / "source-repo"
    branch, sha = _make_local_git_repo(source_repo)

    fetcher = repo.RepositoryFetcher(
        workspace=tmp_path / "workspace",
        allowed_repositories=frozenset({"team4/capstone-app"}),
    )
    # Patch only the URL builder so the local repo can be fetched; every other
    # safeguard (argv-only subprocess, timeout, detached checkout, SHA check)
    # remains active.
    original_validate = fetcher.validate_target

    def local_validate(full_name: str):
        original_validate(full_name)
        return full_name, str(source_repo)

    fetcher.validate_target = local_validate  # type: ignore[method-assign]
    original_base_args = fetcher._base_git_args

    def allow_file_protocol():
        args = original_base_args()
        return [
            "protocol.file.allow=always" if item == "protocol.file.allow=never" else item
            for item in args
        ]

    fetcher._base_git_args = allow_file_protocol  # type: ignore[method-assign]

    checkout = fetcher.fetch(
        repository_full_name="team4/capstone-app",
        commit_sha=sha,
        branch=branch,
    )
    assert checkout.path.is_dir()
    assert (checkout.path / "app.py").read_text(encoding="utf-8").strip() == "print('hello world')"
    assert not (checkout.path / ".git").exists()
    assert checkout.commit_sha == sha


def test_full_pipeline_over_real_http_and_postgres(tmp_path, pg_schema):
    """Live uvicorn backend + worker HTTP client + real git + stub scanner binaries."""
    repo = worker_module("repo")
    main_mod = worker_module("main")
    api_mod = worker_module("api_client")

    source_repo = tmp_path / "source-repo"
    _branch, sha = _make_local_git_repo(source_repo)

    port = _free_port()
    backend_env = dict(os.environ)
    backend_env.update(
        {
            "WEBHOOK_SECRET": WEBHOOK_SECRET,
            "WORKER_TOKEN": WORKER_TOKEN,
            "DATABASE_URL": pg_schema,
            "APP_ENV": "test",
            "LOG_LEVEL": "WARNING",
            "DB_STARTUP_CHECK": "true",
        }
    )
    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT / "backend"),
        env=backend_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Wait for the server to become healthy.
        import httpx

        base_url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 30
        healthy = False
        while time.monotonic() < deadline:
            try:
                response = httpx.get(f"{base_url}/health", timeout=2.0)
                if response.status_code == 200:
                    healthy = True
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.25)
        assert healthy, "backend did not become healthy"

        # Clean the DB, then send a real signed webhook over HTTP.
        psycopg_raw = pg_schema.replace("postgresql+psycopg://", "postgresql://")
        import psycopg

        with psycopg.connect(psycopg_raw, autocommit=True) as conn:
            conn.execute("TRUNCATE job_events, webhook_deliveries, jobs CASCADE")

        body = json.dumps(
            {
                "ref": "refs/heads/main",
                "after": sha,
                "repository": {
                    "full_name": "team4/capstone-app",
                    "html_url": "https://github.com/team4/capstone-app",
                },
                "sender": {"login": "developer"},
            }
        ).encode()
        webhook_response = httpx.post(
            f"{base_url}/webhook/github",
            content=body,
            headers={
                "X-GitHub-Event": "push",
                "X-GitHub-Delivery": "http-e2e-delivery",
                "X-Hub-Signature-256": make_signature(WEBHOOK_SECRET, body),
                "Content-Type": "application/json",
            },
            timeout=10.0,
        )
        assert webhook_response.status_code == 202, webhook_response.text
        assert webhook_response.json()["status"] == "accepted"

        # Worker settings pointing at the live HTTP backend.
        Settings = worker_module("config").Settings
        settings = Settings(
            API_BASE_URL=base_url,
            WORKER_TOKEN=WORKER_TOKEN,
            TELEGRAM_ENABLED=False,
            REPOSITORY_WORKSPACE=str(tmp_path / "workspace"),
            ALLOWED_REPOSITORIES="team4/capstone-app",
            ENABLE_SEMGREP=True,
            ENABLE_GITLEAKS=False,
            ENABLE_TRIVY=False,
            ENABLE_OPENVAS=False,
            WORKER_ID="integration-worker",
        )
        (tmp_path / "workspace").mkdir()

        # Stub semgrep binary producing one finding.
        fake_semgrep = tmp_path / "fake-semgrep"
        fake_semgrep.write_text(
            "#!/bin/sh\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$prev\" = \"--output\" ]; then out=\"$arg\"; fi\n"
            "  prev=\"$arg\"\n"
            "done\n"
            "echo '{\"results\":[{\"check_id\":\"test.rule\",'"
            "'\"extra\":{\"severity\":\"ERROR\"}}],\"errors\":[]}' > \"$out\"\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake_semgrep.chmod(0o755)
        settings = settings.model_copy(update={"SEMGREP_BINARY": str(fake_semgrep)})

        # Local repository fetch (same patching trick as the unit test).
        def local_fetch(self, *, repository_full_name, commit_sha, branch):
            self.validate_target(repository_full_name)
            args = self._base_git_args()
            patched = [
                "protocol.file.allow=always" if item == "protocol.file.allow=never" else item
                for item in args
            ]
            original = self._base_git_args
            self._base_git_args = lambda: patched  # type: ignore[method-assign]
            try:
                original_validate = self.validate_target
                self.validate_target = lambda name: (name, str(source_repo))  # type: ignore[method-assign]
                try:
                    return repo.RepositoryFetcher.fetch(
                        self,
                        repository_full_name=repository_full_name,
                        commit_sha=commit_sha,
                        branch=branch,
                    )
                finally:
                    self.validate_target = original_validate  # type: ignore[method-assign]
            finally:
                self._base_git_args = original  # type: ignore[method-assign]

        fetcher = repo.RepositoryFetcher(
            workspace=settings.workspace_path,
            allowed_repositories=settings.allowed_repositories,
        )
        fetcher.fetch = local_fetch.__get__(fetcher, repo.RepositoryFetcher)  # type: ignore[method-assign]

        client = api_mod.WorkerApiClient(base_url, WORKER_TOKEN, timeout=10.0, max_retries=2)

        class _SilentNotifier:
            def notify_job_started(self, job):
                pass

            def notify_new_event(self, job, **kwargs):
                pass

            def notify_scan_completed(self, *args, **kwargs):
                pass

            def notify_scan_failed(self, *args, **kwargs):
                pass

            def notify_vulnerabilities(self, *args, **kwargs):
                pass

        processor = worker_module("processor").JobProcessor(
            settings, fetcher=fetcher, notifier=None
        )
        worker = main_mod.Worker(
            settings, client=client, processor=processor, notifier=_SilentNotifier()
        )
        try:
            assert worker.run_once() is True
        finally:
            client.close()

        # Verify the job is completed in PostgreSQL with the finding persisted.
        with psycopg.connect(psycopg_raw) as conn:
            row = conn.execute(
                "SELECT status, result_status, result_summary FROM jobs WHERE github_delivery_id = %s",
                ("http-e2e-delivery",),
            ).fetchone()
        assert row is not None
        status, result_status, result_summary = row
        assert status == "completed"
        assert result_status == "findings"
        summary = result_summary if isinstance(result_summary, dict) else json.loads(result_summary)
        checks = {check["name"]: check["status"] for check in summary["checks"]}
        assert checks["Semgrep"] == "findings"
        assert checks["OpenVAS"] == "not_configured"

        # Job history is persisted too.
        with psycopg.connect(psycopg_raw) as conn:
            events = [
                r[0]
                for r in conn.execute(
                    "SELECT event FROM job_events ORDER BY id"
                ).fetchall()
            ]
        assert events == ["queued", "claimed", "completed"]
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            server.kill()
        if server.stdout:
            server.stdout.close()
        if server.stderr:
            server.stderr.close()
