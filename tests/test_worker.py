"""Tests for the physical worker: API client, Telegram, scanners, OpenVAS, pipeline."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import worker_module

SHA = "d" * 40


def _worker_settings(tmp_path: Path, **overrides):
    Settings = worker_module("config").Settings
    base = dict(
        API_BASE_URL="https://va.example.up.railway.app",
        WORKER_TOKEN="test-worker-token-0123456789abcdef",
        TELEGRAM_ENABLED=False,
        REPOSITORY_WORKSPACE=str(tmp_path / "workspace"),
        ALLOWED_REPOSITORIES="team4/capstone-app",
        ENABLE_SEMGREP=False,
        ENABLE_GITLEAKS=False,
        ENABLE_TRIVY=False,
        ENABLE_OPENVAS=False,
    )
    base.update(overrides)
    return Settings(**base)


def _job(**overrides) -> dict[str, Any]:
    base = {
        "id": "11111111-1111-1111-1111-111111111111",
        "github_delivery_id": "delivery-abc",
        "repository_full_name": "team4/capstone-app",
        "repository_url": "https://github.com/team4/capstone-app",
        "event_type": "pull_request",
        "action": "opened",
        "pr_number": 12,
        "branch": "feature/login",
        "commit_sha": SHA,
        "actor": "developer",
        "status": "claimed",
        "attempts": 1,
        "max_attempts": 3,
        "result_status": None,
        "result_summary": None,
        "failure_message": None,
        "worker_id": "worker-test",
        "created_at": datetime.now(UTC).isoformat(),
        "updated_at": datetime.now(UTC).isoformat(),
        "claimed_at": datetime.now(UTC).isoformat(),
        "next_attempt_at": None,
        "lease_expires_at": None,
        "completed_at": None,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Worker API client
# ---------------------------------------------------------------------------


def test_api_client_claim_and_auth_header():
    from worker_app.api_client import WorkerApiClient

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"job": _job(), "message": "job claimed"})

    transport = httpx.MockTransport(handler)
    with WorkerApiClient(
        "https://va.example.up.railway.app", "token-1234567890abcdef", transport=transport
    ) as client:
        result = client.claim_job("worker-test")

    assert result.job is not None and result.job["id"].startswith("11111111")
    request = seen[0]
    assert request.headers["Authorization"] == "Bearer token-1234567890abcdef"
    assert request.url.path == "/worker/jobs/claim"
    assert json.loads(request.content) == {"worker_id": "worker-test"}


def test_api_client_retries_transient_500(monkeypatch):
    from worker_app.api_client import WorkerApiClient

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503, json={"detail": "unavailable"})
        return httpx.Response(200, json={"job": None, "message": "no job available"})

    transport = httpx.MockTransport(handler)
    sleeps: list[float] = []
    monkeypatch.setattr("worker_app.api_client.time.sleep", sleeps.append)

    with WorkerApiClient(
        "https://va.example.up.railway.app",
        "token-1234567890abcdef",
        transport=transport,
        max_retries=3,
        backoff_base=0.01,
    ) as client:
        result = client.claim_job("w")

    assert result.job is None
    assert calls["n"] == 3
    assert len(sleeps) == 2


def test_api_client_does_not_retry_auth_failures(monkeypatch):
    from worker_app.api_client import BackendError, WorkerApiClient

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(401, json={"detail": "invalid worker token"})

    monkeypatch.setattr("worker_app.api_client.time.sleep", lambda _: None)
    with WorkerApiClient(
        "https://va.example.up.railway.app",
        "bad-token-0123456789abcdef",
        transport=httpx.MockTransport(handler),
        max_retries=3,
    ) as client, pytest.raises(BackendError) as excinfo:
        client.claim_job("w")

    assert excinfo.value.status_code == 401
    assert calls["n"] == 1


def test_api_client_reports_unavailable_after_network_errors(monkeypatch):
    from worker_app.api_client import BackendUnavailable, WorkerApiClient

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr("worker_app.api_client.time.sleep", lambda _: None)
    with WorkerApiClient(
        "https://va.example.up.railway.app",
        "token-1234567890abcdef",
        transport=httpx.MockTransport(handler),
        max_retries=2,
    ) as client, pytest.raises(BackendUnavailable):
        client.claim_job("w")


def test_api_client_complete_and_fail_payloads():
    from worker_app.api_client import WorkerApiClient

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"job": {}, "message": "ok", "requeued": True})

    with WorkerApiClient(
        "https://va.example.up.railway.app",
        "token-1234567890abcdef",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.complete_job(
            _job()["id"],
            worker_id="w",
            result_status="clean",
            summary="all good",
            checks=[{"name": "Semgrep", "status": "completed"}],
            metadata={"worker_host": "w"},
        )
        client.fail_job(_job()["id"], worker_id="w", error_message="boom", retryable=True)

    complete_body = json.loads(requests[0].content)
    assert requests[0].url.path.endswith("/complete")
    assert complete_body["result_status"] == "clean"
    assert complete_body["checks"] == [{"name": "Semgrep", "status": "completed"}]

    fail_body = json.loads(requests[1].content)
    assert requests[1].url.path.endswith("/fail")
    assert fail_body == {"worker_id": "w", "error_message": "boom", "retryable": True}


# ---------------------------------------------------------------------------
# Telegram notifications
# ---------------------------------------------------------------------------


class _FakeTelegram:
    def __init__(self):
        self.sent: list[dict[str, Any]] = []
        self.urls: list[str] = []
        self.documents: list[dict[str, Any]] = []

    def post(
        self,
        url: str,
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        timeout: float | None = None,
    ):
        self.urls.append(url)
        if files:
            self.documents.append({"data": data, "files": files})
        else:
            self.sent.append(json or {})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    def get(self, url: str, timeout: float | None = None):
        return httpx.Response(200, json={"ok": True, "result": {"username": "team3_va_bot"}})


def test_telegram_sends_to_private_chat_only():
    from worker_app.telegram import TelegramNotifier

    fake = _FakeTelegram()
    notifier = TelegramNotifier(
        "123456789:AAabcdefghijklmnopqrstuvwxyz123456789",
        "987654321",
        client=fake,
    )
    assert notifier.notify_new_event(_job()) is True
    assert len(fake.sent) == 1
    payload = fake.sent[0]
    assert payload["chat_id"] == "987654321"
    assert "Team 3 — VA Notification" in payload["text"]
    assert "Repository: team4/capstone-app" in payload["text"]
    assert "PR: #12" in payload["text"]
    assert "Status: Queued" in payload["text"]
    assert "123456789:AA" not in payload["text"]
    assert "bot123456789:" in fake.urls[0]


def test_telegram_rejects_group_chat_id():
    from worker_app.telegram import TelegramNotifier

    with pytest.raises(ValueError):
        TelegramNotifier("123456:token", "-100123456789")


def test_telegram_disabled_does_not_send():
    from worker_app.telegram import TelegramNotifier

    fake = _FakeTelegram()
    notifier = TelegramNotifier(None, None, enabled=False, client=fake)
    assert notifier.send_message("hello") is False
    assert fake.sent == []


def test_telegram_completed_message_contains_check_lines():
    from worker_app.telegram import build_scan_completed_message

    checks = [
        {"name": "Semgrep", "status": "completed", "findings_count": 0},
        {"name": "Gitleaks", "status": "findings", "findings_count": 2},
        {"name": "Trivy", "status": "not_installed"},
        {"name": "OpenVAS", "status": "not_configured"},
    ]
    text = build_scan_completed_message(_job(), checks, "findings")
    assert "Scan Completed" in text
    assert "Semgrep: Completed (0 findings)" in text
    assert "Gitleaks: Findings Detected (2 findings)" in text
    assert "Trivy: Not Installed" in text
    assert "OpenVAS: Not Configured" in text
    assert "Commit: " + "d" * 12 in text


def test_telegram_failure_message_never_includes_stack_or_secrets():
    from worker_app.telegram import build_scan_failed_message

    text = build_scan_failed_message(
        _job(), "Repository not allowed: team4/capstone-app", permanent=True
    )
    assert "Scan Failed" in text
    assert "Status: Failed" in text
    assert "Reason: Repository not allowed" in text
    assert "test-worker-token" not in text


def test_telegram_http_failure_is_swallowed_and_logged():
    from worker_app.telegram import TelegramNotifier

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": False, "description": "chat not found"})

    notifier = TelegramNotifier(
        "123456789:AAabcdefghijklmnopqrstuvwxyz123456789",
        "987654321",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert notifier.send_message("x") is False


def test_telegram_network_error_is_not_raised():
    from worker_app.telegram import TelegramNotifier

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network")

    notifier = TelegramNotifier(
        "123456789:AAabcdefghijklmnopqrstuvwxyz123456789",
        "987654321",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert notifier.send_message("x") is False


# ---------------------------------------------------------------------------
# Source-code scanners (with fake executable tools)
# ---------------------------------------------------------------------------


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def _scanner_config(tmp_path: Path, **overrides):
    ScannerConfig = worker_module("source_scanner").ScannerConfig
    base = dict(
        workspace=tmp_path,
        enable_semgrep=True,
        enable_gitleaks=True,
        enable_trivy=True,
        semgrep_binary=str(tmp_path / "missing-semgrep"),
        gitleaks_binary=str(tmp_path / "missing-gitleaks"),
        trivy_binary=str(tmp_path / "missing-trivy"),
    )
    base.update(overrides)
    return ScannerConfig(**base)


def test_missing_scanner_binaries_report_not_installed(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()

    cfg = _scanner_config(tmp_path)
    outcomes = source_scanner.run_source_scanners(project, cfg, artifacts)

    assert [o.name for o in outcomes] == ["Semgrep", "Gitleaks", "Trivy"]
    assert all(o.status == "not_installed" for o in outcomes)
    assert all("not installed" in o.summary for o in outcomes)
    # A tool that did not run must never look like a clean pass.
    assert source_scanner.aggregate_result_status(outcomes) == "partial"


def test_disabled_scanners_report_skipped(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    cfg = _scanner_config(
        tmp_path, enable_semgrep=False, enable_gitleaks=False, enable_trivy=False
    )
    outcomes = source_scanner.run_source_scanners(project, cfg, artifacts)
    assert [o.status for o in outcomes] == ["skipped", "skipped", "skipped"]
    assert source_scanner.aggregate_result_status(outcomes) == "partial"


def test_semgrep_findings_are_parsed(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()

    report = {
        "results": [
            {
                "check_id": "python.lang.security.audit.eval-detected",
                "path": "app.py",
                "extra": {"severity": "ERROR"},
            },
            {
                "check_id": "python.lang.correctness.useless-eqeq",
                "path": "app.py",
                "extra": {"severity": "WARNING"},
            },
        ],
        "errors": [],
    }
    semgrep = _write_executable(
        tmp_path / "semgrep",
        "#!/bin/sh\n"
        f"cat > {artifacts / 'semgrep.json'} <<'EOF'\n{json.dumps(report)}\nEOF\n"
        "exit 1\n",
    )
    cfg = _scanner_config(
        tmp_path,
        semgrep_binary=str(semgrep),
        enable_gitleaks=False,
        enable_trivy=False,
    )
    outcome = source_scanner.run_semgrep(project, cfg, artifacts)
    assert outcome.status == "findings"
    assert outcome.findings_count == 2
    assert outcome.exit_code == 1
    assert outcome.details["severity_counts"]["ERROR"] == 1
    assert outcome.details["severity_counts"]["WARNING"] == 1
    assert "python.lang.security.audit.eval-detected" in outcome.details["sample_rules"]


def test_semgrep_clean_run(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    semgrep = _write_executable(
        tmp_path / "semgrep",
        "#!/bin/sh\n"
        f"echo '{{\"results\": [], \"errors\": []}}' > {artifacts / 'semgrep.json'}\n"
        "exit 0\n",
    )
    cfg = _scanner_config(
        tmp_path, semgrep_binary=str(semgrep), enable_gitleaks=False, enable_trivy=False
    )
    outcome = source_scanner.run_semgrep(project, cfg, artifacts)
    assert outcome.status == "completed"
    assert outcome.findings_count == 0


def test_semgrep_timeout_is_reported(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    semgrep = _write_executable(tmp_path / "semgrep", "#!/bin/sh\nsleep 5\n")
    cfg = _scanner_config(
        tmp_path,
        semgrep_binary=str(semgrep),
        semgrep_timeout=1,
        enable_gitleaks=False,
        enable_trivy=False,
    )
    outcome = source_scanner.run_semgrep(project, cfg, artifacts)
    assert outcome.status == "timeout"


def test_gitleaks_v8_list_report_is_parsed(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    report = [
        {"RuleID": "generic-api-key", "File": "config/settings.py", "Secret": "REDACTED"}
    ]
    gitleaks = _write_executable(
        tmp_path / "gitleaks",
        "#!/bin/sh\n"
        f"cat > {artifacts / 'gitleaks.json'} <<'EOF'\n{json.dumps(report)}\nEOF\n"
        "exit 2\n",
    )
    cfg = _scanner_config(
        tmp_path,
        gitleaks_binary=str(gitleaks),
        enable_semgrep=False,
        enable_trivy=False,
    )
    outcome = source_scanner.run_gitleaks(project, cfg, artifacts)
    assert outcome.status == "findings"
    assert outcome.findings_count == 1
    assert outcome.details["rules"] == ["generic-api-key"]
    assert outcome.details["files"] == ["config/settings.py"]


def test_gitleaks_new_dict_report_format_is_parsed(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    report = {"findings": [{"rule_id": "aws-access-key", "file": "deploy.sh"}]}
    gitleaks = _write_executable(
        tmp_path / "gitleaks",
        "#!/bin/sh\n"
        f"cat > {artifacts / 'gitleaks.json'} <<'EOF'\n{json.dumps(report)}\nEOF\n"
        "exit 2\n",
    )
    cfg = _scanner_config(
        tmp_path,
        gitleaks_binary=str(gitleaks),
        enable_semgrep=False,
        enable_trivy=False,
    )
    outcome = source_scanner.run_gitleaks(project, cfg, artifacts)
    assert outcome.status == "findings"
    assert outcome.findings_count == 1
    assert outcome.details["rules"] == ["aws-access-key"]


def test_trivy_vulnerabilities_are_counted_by_severity(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    report = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL"},
                    {"VulnerabilityID": "CVE-2", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-3", "Severity": "LOW"},
                ],
                "Misconfigurations": [
                    {"ID": "AVD-1", "Severity": "MEDIUM"},
                ],
            }
        ]
    }
    trivy = _write_executable(
        tmp_path / "trivy",
        "#!/bin/sh\n"
        f"cat > {artifacts / 'trivy.json'} <<'EOF'\n{json.dumps(report)}\nEOF\n"
        "exit 0\n",
    )
    cfg = _scanner_config(
        tmp_path,
        trivy_binary=str(trivy),
        enable_semgrep=False,
        enable_gitleaks=False,
    )
    outcome = source_scanner.run_trivy(project, cfg, artifacts)
    assert outcome.status == "findings"
    assert outcome.findings_count == 4
    assert outcome.details["severity_counts"]["CRITICAL"] == 1
    assert outcome.details["severity_counts"]["HIGH"] == 1
    assert outcome.details["severity_counts"]["MEDIUM"] == 1
    assert outcome.details["severity_counts"]["LOW"] == 1


def test_scanner_nonzero_exit_without_report_is_failure(tmp_path):
    source_scanner = worker_module("source_scanner")
    project = tmp_path / "project"
    project.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    trivy = _write_executable(
        tmp_path / "trivy", "#!/bin/sh\necho 'FATAL: vulnerability DB not found' >&2\nexit 1\n"
    )
    cfg = _scanner_config(
        tmp_path, trivy_binary=str(trivy), enable_semgrep=False, enable_gitleaks=False
    )
    outcome = source_scanner.run_trivy(project, cfg, artifacts)
    assert outcome.status == "failed"
    assert "DB not found" in outcome.summary


def test_aggregate_result_status_rules():
    source_scanner = worker_module("source_scanner")
    CheckOutcome = source_scanner.CheckOutcome

    assert source_scanner.aggregate_result_status([]) == "error"
    assert (
        source_scanner.aggregate_result_status(
            [CheckOutcome("Semgrep", "completed", 0)]
        )
        == "clean"
    )
    assert (
        source_scanner.aggregate_result_status(
            [CheckOutcome("Semgrep", "completed", 0), CheckOutcome("Gitleaks", "findings", 2)]
        )
        == "findings"
    )
    assert (
        source_scanner.aggregate_result_status(
            [CheckOutcome("Semgrep", "completed", 0), CheckOutcome("Trivy", "not_installed")]
        )
        == "partial"
    )
    assert (
        source_scanner.aggregate_result_status(
            [CheckOutcome("Semgrep", "failed"), CheckOutcome("Trivy", "timeout")]
        )
        == "error"
    )


def test_scanner_env_does_not_leak_worker_secrets(monkeypatch, tmp_path):
    source_scanner = worker_module("source_scanner")
    monkeypatch.setenv("WORKER_TOKEN", "secret-token-value-0123456789")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456:AAsecret")
    env = source_scanner._clean_env()
    assert "WORKER_TOKEN" not in env
    assert "TELEGRAM_BOT_TOKEN" not in env
    assert env["SEMGREP_SEND_METRICS"] == "off"


# ---------------------------------------------------------------------------
# OpenVAS integration (mocked GMP)
# ---------------------------------------------------------------------------


class _FakeGmp:
    def __init__(self, *, task_statuses=None, report_xml="", auth_error=None, create_id="new-task-id"):
        self.task_statuses = list(task_statuses or ["Done"])
        self.report_xml = report_xml
        self.auth_error = auth_error
        self.create_id = create_id
        self.calls: list[str] = []
        self.deleted: list[str] = []
        self.started: list[str] = []
        self.stopped: list[str] = []

    def __enter__(self):
        self.calls.append("enter")
        return self

    def __exit__(self, *exc):
        self.calls.append("exit")
        return False

    def authenticate(self, username, password):
        self.calls.append("authenticate")
        if self.auth_error:
            raise self.auth_error

    def create_task(self, **kwargs):
        self.calls.append("create_task")
        self.create_kwargs = kwargs
        create_id = self.create_id

        class _R:
            def get(self, key, default=None):
                return create_id if key == "id" else default

        return _R()

    def start_task(self, task_id):
        self.calls.append("start_task")
        self.started.append(str(task_id))

    def get_task(self, task_id):
        status = self.task_statuses.pop(0) if len(self.task_statuses) > 1 else self.task_statuses[0]
        from lxml import etree

        xml = (
            f'<get_tasks_response status="200"><task id="{task_id}">'
            f"<status>{status}</status>"
            '<last_report><report id="report-123"/></last_report>'
            "</task></get_tasks_response>"
        )
        return etree.fromstring(xml)

    def get_report(self, report_id, details=True):
        from lxml import etree

        return etree.fromstring(self.report_xml or "<get_reports_response/>")

    def delete_task(self, task_id, ultimate=False):
        self.calls.append("delete_task")
        self.deleted.append(str(task_id))

    def stop_task(self, task_id):
        self.stopped.append(str(task_id))


def _openvas_config(**overrides):
    OpenVASConfig = worker_module("openvas_scanner").OpenVASConfig
    base = dict(
        enabled=True,
        host="100.64.0.5",
        port=9390,
        username="admin",
        password="gmppassword",
        target_id="22222222-2222-2222-2222-222222222222",
        scan_config_id="33333333-3333-3333-3333-333333333333",
        scanner_id="44444444-4444-4444-4444-444444444444",
        task_id=None,
        max_wait_seconds=5,
        poll_interval=0.01,
        timeout=5,
    )
    base.update(overrides)
    return OpenVASConfig(**base)


def test_openvas_not_configured_reports_accurately():
    OpenVASScanner = worker_module("openvas_scanner").OpenVASScanner
    scanner = OpenVASScanner(_openvas_config(enabled=False))
    outcome = scanner.run("job-1")
    assert outcome.status == "not_configured"
    assert "ENABLE_OPENVAS=false" in outcome.summary

    scanner = OpenVASScanner(_openvas_config(target_id=None))
    outcome = scanner.run("job-1")
    assert outcome.status == "not_configured"
    assert "OPENVAS_TARGET_ID" in outcome.summary


def test_openvas_creates_task_starts_scans_and_collects_report():
    openvas = worker_module("openvas_scanner")
    report_xml = (
        '<get_reports_response status="200"><report id="report-123"><results>'
        "<result><severity>9.5</severity></result>"
        "<result><severity>7.4</severity></result>"
        "<result><severity>4.2</severity></result>"
        "<result><severity>0.0</severity></result>"
        "</results></report></get_reports_response>"
    )
    fake = _FakeGmp(task_statuses=["Running", "Done"], report_xml=report_xml)
    scanner = openvas.OpenVASScanner(_openvas_config(), gmp_factory=lambda cfg: fake)

    outcome = scanner.run("job-abc")

    assert outcome.status == "findings"
    assert outcome.findings_count == 3  # log-level (0.0) results excluded
    assert outcome.details["severity_counts"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 0,
        "log": 1,
    }
    assert fake.started == ["new-task-id"]
    assert fake.deleted == ["new-task-id"]  # temporary task cleaned up
    assert fake.create_kwargs["target_id"] == "22222222-2222-2222-2222-222222222222"


def test_openvas_clean_report_completes():
    openvas = worker_module("openvas_scanner")
    report_xml = (
        '<get_reports_response status="200"><report id="r"><results>'
        "<result><severity>0.0</severity></result>"
        "</results></report></get_reports_response>"
    )
    fake = _FakeGmp(report_xml=report_xml)
    scanner = openvas.OpenVASScanner(_openvas_config(), gmp_factory=lambda cfg: fake)
    outcome = scanner.run("job-abc")
    assert outcome.status == "completed"
    assert outcome.findings_count == 0


def test_openvas_unreachable_is_reported_as_unavailable():
    openvas = worker_module("openvas_scanner")
    fake = _FakeGmp(auth_error=ConnectionRefusedError("connection refused"))
    scanner = openvas.OpenVASScanner(_openvas_config(), gmp_factory=lambda cfg: fake)
    outcome = scanner.run("job-abc")
    assert outcome.status == "unavailable"
    assert "not reachable" in outcome.summary


def test_openvas_auth_failure_is_reported_as_unavailable():
    openvas = worker_module("openvas_scanner")
    fake = _FakeGmp(auth_error=RuntimeError("GMP error: authentication failed"))
    scanner = openvas.OpenVASScanner(_openvas_config(), gmp_factory=lambda cfg: fake)
    outcome = scanner.run("job-abc")
    assert outcome.status == "unavailable"
    assert "authentication failed" in outcome.summary.lower()


def test_openvas_timeout_stops_task_and_reports_failure():
    openvas = worker_module("openvas_scanner")
    fake = _FakeGmp(task_statuses=["Running"])
    clock_values = iter([0.0, 100.0, 100.0, 100.0, 100.0])
    scanner = openvas.OpenVASScanner(
        _openvas_config(max_wait_seconds=5, poll_interval=0.01),
        gmp_factory=lambda cfg: fake,
        sleeper=lambda _: None,
        clock=lambda: next(clock_values, 100.0),
    )
    outcome = scanner.run("job-abc")
    assert outcome.status == "failed"
    assert "did not finish" in outcome.summary
    assert fake.stopped == ["new-task-id"]
    assert fake.deleted == ["new-task-id"]


def test_openvas_existing_task_is_not_deleted():
    openvas = worker_module("openvas_scanner")
    fake = _FakeGmp(report_xml='<get_reports_response status="200"/>')
    scanner = openvas.OpenVASScanner(
        _openvas_config(task_id="55555555-5555-5555-5555-555555555555"),
        gmp_factory=lambda cfg: fake,
    )
    outcome = scanner.run("job-abc")
    assert outcome.status == "completed"
    assert fake.deleted == []
    assert fake.started == ["55555555-5555-5555-5555-555555555555"]
    assert "create_task" not in fake.calls


def test_openvas_target_never_comes_from_job_data():
    """The OpenVAS config has no reference to job payload fields."""
    OpenVASConfig = worker_module("openvas_scanner").OpenVASConfig

    config = OpenVASConfig(target_id="22222222-2222-2222-2222-222222222222")
    assert config.target_id == "22222222-2222-2222-2222-222222222222"
    fields = set(OpenVASConfig.__dataclass_fields__)
    assert "repository_url" not in fields
    assert "repository_full_name" not in fields
    assert "commit_sha" not in fields


# ---------------------------------------------------------------------------
# End-to-end processor with a mocked checkout + scanners
# ---------------------------------------------------------------------------


class _FakeFetcher:
    def __init__(self, project_path: Path):
        self.project_path = project_path
        self.calls: list[dict[str, Any]] = []

    def fetch(self, *, repository_full_name: str, commit_sha: str, branch: str):
        from worker_app.repo import Checkout

        self.calls.append(
            {
                "repository_full_name": repository_full_name,
                "commit_sha": commit_sha,
                "branch": branch,
            }
        )
        return Checkout(path=self.project_path, commit_sha=commit_sha)


class _FakeOpenVAS:
    def __init__(self, outcome):
        self.outcome = outcome
        self.job_ids: list[str] = []

    def run(self, job_id: str):
        self.job_ids.append(job_id)
        return self.outcome


def test_processor_runs_all_checks_and_aggregates(tmp_path, monkeypatch):
    processor_mod = worker_module("processor")
    source_scanner = worker_module("source_scanner")

    project = tmp_path / "checkout"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n")

    settings = _worker_settings(
        tmp_path,
        ENABLE_SEMGREP=True,
        ENABLE_GITLEAKS=True,
        ENABLE_TRIVY=True,
        REPOSITORY_WORKSPACE=str(tmp_path / "workspace"),
    )
    (tmp_path / "workspace").mkdir()

    fake_fetcher = _FakeFetcher(project)
    fake_openvas = _FakeOpenVAS(source_scanner.CheckOutcome("OpenVAS", "not_configured"))
    processor = processor_mod.JobProcessor(
        settings, fetcher=fake_fetcher, openvas=fake_openvas, notifier=None
    )
    # Scanners point at missing binaries -> not_installed
    monkeypatch.setattr(
        processor_mod, "run_source_scanners", lambda p, cfg, a: [
            source_scanner.CheckOutcome("Semgrep", "not_installed", summary="not installed"),
            source_scanner.CheckOutcome("Gitleaks", "completed", 0, "no secrets detected"),
            source_scanner.CheckOutcome("Trivy", "timeout", summary="timed out"),
        ]
    )

    result = processor.process(_job())

    assert fake_fetcher.calls == [
        {
            "repository_full_name": "team4/capstone-app",
            "commit_sha": SHA,
            "branch": "feature/login",
        }
    ]
    assert fake_openvas.job_ids == ["11111111-1111-1111-1111-111111111111"]
    # Semgrep not_installed + Trivy timeout + OpenVAS not_configured -> partial
    assert result.result_status == "partial"
    names = [c["name"] for c in result.checks]
    assert names == ["Semgrep", "Gitleaks", "Trivy", "OpenVAS"]
    assert result.metadata["worker_host"]


def test_processor_clean_when_all_checks_ran(tmp_path, monkeypatch):
    processor_mod = worker_module("processor")
    source_scanner = worker_module("source_scanner")

    project = tmp_path / "checkout"
    project.mkdir()
    settings = _worker_settings(
        tmp_path,
        ENABLE_SEMGREP=True,
        REPOSITORY_WORKSPACE=str(tmp_path / "workspace"),
    )
    (tmp_path / "workspace").mkdir()

    processor = processor_mod.JobProcessor(
        settings,
        fetcher=_FakeFetcher(project),
        openvas=_FakeOpenVAS(source_scanner.CheckOutcome("OpenVAS", "not_configured")),
        notifier=None,
    )
    monkeypatch.setattr(
        processor_mod,
        "run_source_scanners",
        lambda p, cfg, a: [
            source_scanner.CheckOutcome("Semgrep", "completed", 0, "no findings"),
            source_scanner.CheckOutcome("Gitleaks", "completed", 0),
            source_scanner.CheckOutcome("Trivy", "completed", 0),
        ],
    )
    # OpenVAS "not_configured" makes the overall result partial, not clean.
    result = processor.process(_job())
    assert result.result_status == "partial"
    assert "not available: OpenVAS" in result.summary


def test_processor_does_not_misreport_findings_as_clean(tmp_path, monkeypatch):
    processor_mod = worker_module("processor")
    source_scanner = worker_module("source_scanner")

    project = tmp_path / "checkout"
    project.mkdir()
    settings = _worker_settings(
        tmp_path,
        ENABLE_SEMGREP=True,
        REPOSITORY_WORKSPACE=str(tmp_path / "workspace"),
    )
    (tmp_path / "workspace").mkdir()

    processor = processor_mod.JobProcessor(
        settings,
        fetcher=_FakeFetcher(project),
        openvas=_FakeOpenVAS(source_scanner.CheckOutcome("OpenVAS", "not_configured")),
        notifier=None,
    )
    monkeypatch.setattr(
        processor_mod,
        "run_source_scanners",
        lambda p, cfg, a: [
            source_scanner.CheckOutcome("Gitleaks", "findings", 3, "3 secrets"),
        ],
    )
    result = processor.process(_job())
    assert result.result_status == "findings"
    assert "Gitleaks" in result.summary
    assert "3 finding" in result.summary


def test_processor_repository_error_propagates_for_failure_report(tmp_path):
    processor_mod = worker_module("processor")
    repo_mod = worker_module("repo")

    class _RejectingFetcher:
        def fetch(self, **kwargs):
            raise repo_mod.RepositoryNotAllowed("repository not allowed")

    settings = _worker_settings(tmp_path, REPOSITORY_WORKSPACE=str(tmp_path / "workspace"))
    (tmp_path / "workspace").mkdir()
    processor = processor_mod.JobProcessor(
        settings,
        fetcher=_RejectingFetcher(),
        openvas=_FakeOpenVAS(None),
        notifier=None,
    )
    with pytest.raises(repo_mod.RepositoryNotAllowed):
        processor.process(_job())


# ---------------------------------------------------------------------------
# Worker loop behaviour
# ---------------------------------------------------------------------------


def test_worker_loop_survives_backend_errors_and_stops_gracefully(tmp_path, monkeypatch):
    main_mod = worker_module("main")
    api_mod = worker_module("api_client")

    settings = _worker_settings(
        tmp_path, WORKER_POLL_INTERVAL=0.5, REPOSITORY_WORKSPACE=str(tmp_path / "ws")
    )
    calls = {"n": 0}

    class _FailingClient:
        def claim_job(self, worker_id):
            calls["n"] += 1
            if calls["n"] == 1:
                raise api_mod.BackendUnavailable("temporary network failure")
            return api_mod.ClaimResult(job=None, message="no job available")

        def close(self):
            pass

    worker = main_mod.Worker(settings, client=_FailingClient(), processor=object())
    # Force the loop to exit after a couple of iterations.
    original_sleep = worker._sleep

    def _sleep_once(seconds):
        if calls["n"] >= 3:
            worker._stop = True
        original_sleep(0.01)

    worker._sleep = _sleep_once
    worker.run_forever()
    assert calls["n"] >= 2


def test_worker_handles_claimed_job_and_submits_result(tmp_path):
    main_mod = worker_module("main")
    api_mod = worker_module("api_client")
    processor_mod = worker_module("processor")

    settings = _worker_settings(tmp_path, REPOSITORY_WORKSPACE=str(tmp_path / "ws"))
    (tmp_path / "ws").mkdir()

    completed: list[dict[str, Any]] = []

    class _Client:
        def claim_job(self, worker_id):
            return api_mod.ClaimResult(job=_job(), message="job claimed")

        def complete_job(self, job_id, **kwargs):
            completed.append({"job_id": job_id, **kwargs})
            return {"job": {}, "message": "ok"}

        def fail_job(self, job_id, **kwargs):
            raise AssertionError("fail_job should not be called for a healthy processor")

        def close(self):
            pass

    class _Processor:
        def process(self, job):
            return processor_mod.ProcessResult(
                result_status="clean",
                summary="all checks completed with no findings",
                checks=[{"name": "Semgrep", "status": "completed"}],
                metadata={"worker_host": "test"},
            )

        def notify_result(self, job, result):
            pass

        def notify_failure(self, job, reason, *, permanent):
            pass

    class _Notifier:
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

    worker = main_mod.Worker(
        settings, client=_Client(), processor=_Processor(), notifier=_Notifier()
    )
    handled = worker.run_once()
    assert handled is True
    assert len(completed) == 1
    assert completed[0]["job_id"] == _job()["id"]
    assert completed[0]["result_status"] == "clean"


def test_worker_reports_permanent_failure_for_disallowed_repo(tmp_path):
    main_mod = worker_module("main")
    api_mod = worker_module("api_client")
    repo_mod = worker_module("repo")

    settings = _worker_settings(tmp_path, REPOSITORY_WORKSPACE=str(tmp_path / "ws"))
    (tmp_path / "ws").mkdir()
    failures: list[dict[str, Any]] = []

    class _Client:
        def claim_job(self, worker_id):
            return api_mod.ClaimResult(job=_job(), message="job claimed")

        def complete_job(self, job_id, **kwargs):
            raise AssertionError("complete_job should not be called")

        def fail_job(self, job_id, **kwargs):
            failures.append({"job_id": job_id, **kwargs})
            return {"job": {}, "requeued": False}

        def close(self):
            pass

    class _Processor:
        def process(self, job):
            raise repo_mod.RepositoryNotAllowed("repository 'x/y' is not in ALLOWED_REPOSITORIES")

        def notify_result(self, job, result):
            pass

        def notify_failure(self, job, reason, *, permanent):
            failures[-1]["notified_permanent"] = permanent

    class _Notifier:
        def notify_job_started(self, job):
            pass

        def notify_scan_completed(self, *args, **kwargs):
            pass

        def notify_scan_failed(self, *args, **kwargs):
            pass

        def notify_vulnerabilities(self, *args, **kwargs):
            pass

    worker = main_mod.Worker(
        settings, client=_Client(), processor=_Processor(), notifier=_Notifier()
    )
    worker.run_once()

    assert len(failures) == 1
    assert failures[0]["retryable"] is False
    assert failures[0]["notified_permanent"] is True
    assert "not in ALLOWED_REPOSITORIES" in failures[0]["error_message"]


# ---------------------------------------------------------------------------
# Config check CLI
# ---------------------------------------------------------------------------


def test_check_configuration_warns_when_allow_list_empty(tmp_path, capsys):
    main_mod = worker_module("main")
    settings = _worker_settings(
        tmp_path, ALLOWED_REPOSITORIES="", ENABLE_OPENVAS=False
    )
    assert main_mod._check_configuration(settings) == 1
    output = capsys.readouterr()
    assert "ALLOWED_REPOSITORIES is empty" in output.err
    assert "disabled" in output.out


# ---------------------------------------------------------------------------
# Telegram scan report document
# ---------------------------------------------------------------------------


def test_report_filename_is_safe():
    report = worker_module("report")
    name = report.report_filename(
        {"id": "11111111-1111-1111-1111-111111111111", "commit_sha": "d" * 40}
    )
    assert name == "team3-va-report-11111111-dddddddd.txt"
    weird = report.report_filename({"id": "../../etc/passwd", "commit_sha": "z" * 40})
    assert "/" not in weird and ".." not in weird and weird.endswith(".txt")


def test_scan_report_contains_check_summaries_without_source_or_secrets():
    report = worker_module("report")
    checks = [
        {
            "name": "Semgrep",
            "status": "findings",
            "findings_count": 2,
            "summary": "2 static-analysis finding(s)",
            "exit_code": 1,
            "duration_seconds": 1.5,
            "details": {
                "findings": 2,
                "severity_counts": {"ERROR": 1, "WARNING": 1},
                "sample_rules": ["python.lang.security.audit.eval-detected"],
            },
        },
        {
            "name": "Gitleaks",
            "status": "findings",
            "findings_count": 1,
            "summary": "1 potential secret(s) detected",
            "details": {"rules": ["generic-api-key"], "files": ["config/settings.py"]},
        },
        {
            "name": "OpenVAS",
            "status": "not_configured",
            "summary": "not configured: missing OPENVAS_TARGET_ID",
        },
    ]
    text = report.build_scan_report(_job(), checks, "findings", "3 finding(s)")
    assert "Team 3 — Vulnerability Assessment Report" in text
    assert "Repository:  team4/capstone-app" in text
    assert "Result:      Findings Detected" in text
    assert "[Findings Detected] Semgrep — 2 finding(s)" in text
    assert "severity: ERROR=1, WARNING=1" in text
    assert "rules: python.lang.security.audit.eval-detected" in text
    assert "[Not Configured] OpenVAS" in text
    assert "OPENVAS_TARGET_ID" in text
    # No token-like material or raw payload bodies.
    assert "test-worker-token" not in text
    assert "TELEGRAM_BOT_TOKEN" not in text


def test_notify_scan_report_sends_document_to_same_private_chat():
    from worker_app.telegram import TelegramNotifier

    fake = _FakeTelegram()
    notifier = TelegramNotifier(
        "123456789:AAabcdefghijklmnopqrstuvwxyz123456789", "987654321", client=fake
    )
    checks = [{"name": "Semgrep", "status": "completed", "findings_count": 0}]
    assert notifier.notify_scan_report(_job(), checks, "clean", "all checks clean") is True
    assert len(fake.documents) == 1
    document = fake.documents[0]
    assert document["data"]["chat_id"] == "987654321"
    filename, payload, content_type = document["files"]["document"]
    assert filename == "team3-va-report-11111111-dddddddd.txt"
    assert content_type.startswith("text/plain")
    body = payload.decode("utf-8")
    assert "Team 3 — Vulnerability Assessment Report" in body
    assert "Semgrep" in body
    assert fake.urls[-1].endswith("/sendDocument")


def test_notify_scan_report_respects_disabled_flag():
    from worker_app.telegram import TelegramNotifier

    fake = _FakeTelegram()
    notifier = TelegramNotifier(
        "123456789:AAabcdefghijklmnopqrstuvwxyz123456789",
        "987654321",
        send_report_files=False,
        client=fake,
    )
    assert notifier.send_report_files is False
    assert notifier.notify_scan_report(_job(), [], "clean") is True  # direct call still works
    assert notifier.enabled


def test_processor_notify_result_attaches_report_when_enabled():
    processor_mod = worker_module("processor")

    class _Notifier:
        send_report_files = True

        def __init__(self):
            self.calls: list[str] = []

        def notify_scan_completed(self, *args, **kwargs):
            self.calls.append("completed")

        def notify_vulnerabilities(self, *args, **kwargs):
            self.calls.append("vulnerabilities")

        def notify_scan_report(self, job, checks, status, summary):
            self.calls.append("report")
            assert status == "clean"
            assert summary == "all good"

    notifier = _Notifier()
    processor = processor_mod.JobProcessor(
        _worker_settings(Path("/tmp")), notifier=notifier
    )
    result = processor_mod.ProcessResult(
        result_status="clean", summary="all good", checks=[], metadata={}
    )
    processor.notify_result(_job(), result)
    assert notifier.calls == ["completed", "report"]


def test_processor_notify_result_skips_report_when_disabled():
    processor_mod = worker_module("processor")

    class _Notifier:
        send_report_files = False

        def __init__(self):
            self.calls: list[str] = []

        def notify_scan_completed(self, *args, **kwargs):
            self.calls.append("completed")

        def notify_vulnerabilities(self, *args, **kwargs):
            self.calls.append("vulnerabilities")

        def notify_scan_report(self, *args, **kwargs):
            self.calls.append("report")

    notifier = _Notifier()
    processor = processor_mod.JobProcessor(
        _worker_settings(Path("/tmp")), notifier=notifier
    )
    result = processor_mod.ProcessResult(
        result_status="clean", summary="all good", checks=[], metadata={}
    )
    processor.notify_result(_job(), result)
    assert notifier.calls == ["completed"]
