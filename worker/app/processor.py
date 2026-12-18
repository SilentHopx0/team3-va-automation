"""Job processing pipeline: fetch -> source scans -> OpenVAS -> submit result.

This module contains no polling logic; ``processor.process(job)`` handles one
claimed job dict end-to-end and returns the submitted result payload.
"""

from __future__ import annotations

import logging
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import Settings
from .openvas_scanner import OpenVASConfig, OpenVASScanner
from .repo import RepositoryFetcher
from .source_scanner import (
    CheckOutcome,
    ScannerConfig,
    aggregate_result_status,
    run_source_scanners,
)
from .telegram import TelegramNotifier

logger = logging.getLogger(__name__)


@dataclass
class ProcessResult:
    result_status: str
    summary: str
    checks: list[dict[str, Any]]
    metadata: dict[str, Any]


class JobProcessor:
    def __init__(
        self,
        settings: Settings,
        *,
        fetcher: RepositoryFetcher | None = None,
        openvas: OpenVASScanner | None = None,
        notifier: TelegramNotifier | None = None,
    ) -> None:
        self.settings = settings
        self.notifier = notifier
        self.fetcher = fetcher or RepositoryFetcher(
            workspace=settings.workspace_path,
            allowed_repositories=settings.allowed_repositories,
            github_token=(
                settings.GITHUB_TOKEN.get_secret_value()
                if settings.GITHUB_TOKEN is not None
                else None
            ),
            timeout_seconds=settings.GIT_TIMEOUT_SECONDS,
        )
        self.openvas = openvas or OpenVASScanner(self._openvas_config())

    def _openvas_config(self) -> OpenVASConfig:
        s = self.settings
        return OpenVASConfig(
            enabled=s.ENABLE_OPENVAS,
            host=s.OPENVAS_HOST,
            port=s.OPENVAS_PORT,
            username=s.OPENVAS_USERNAME,
            password=s.OPENVAS_PASSWORD.get_secret_value() if s.OPENVAS_PASSWORD else None,
            target_id=s.OPENVAS_TARGET_ID,
            scan_config_id=s.OPENVAS_SCAN_CONFIG_ID,
            scanner_id=s.OPENVAS_SCANNER_ID,
            task_id=s.OPENVAS_TASK_ID,
            max_wait_seconds=s.OPENVAS_MAX_WAIT_SECONDS,
            poll_interval=s.OPENVAS_POLL_INTERVAL,
            timeout=s.OPENVAS_SOCKET_TIMEOUT,
        )

    def _scanner_config(self) -> ScannerConfig:
        s = self.settings
        return ScannerConfig(
            workspace=s.workspace_path,
            enable_semgrep=s.ENABLE_SEMGREP,
            enable_gitleaks=s.ENABLE_GITLEAKS,
            enable_trivy=s.ENABLE_TRIVY,
            semgrep_binary=s.SEMGREP_BINARY,
            semgrep_config=s.SEMGREP_CONFIG,
            semgrep_timeout=s.SEMGREP_TIMEOUT_SECONDS,
            gitleaks_binary=s.GITLEAKS_BINARY,
            gitleaks_timeout=s.GITLEAKS_TIMEOUT_SECONDS,
            trivy_binary=s.TRIVY_BINARY,
            trivy_scanners=s.TRIVY_SCANNERS,
            trivy_timeout=s.TRIVY_TIMEOUT_SECONDS,
            report_max_bytes=s.SCAN_REPORT_MAX_BYTES,
        )

    # ------------------------------------------------------------------ process

    def process(self, job: dict[str, Any]) -> ProcessResult:
        """Run all configured checks for a claimed job.

        Repository-level problems (not allowed, clone failure) raise
        ``RepositoryError`` subclasses so the worker loop can report the job as
        failed with the correct retryable flag. Scanner problems never raise:
        they become check results.
        """
        job_id = str(job["id"])
        repository = str(job.get("repository_full_name", ""))
        commit_sha = str(job.get("commit_sha", ""))
        branch = str(job.get("branch") or "main")

        artifacts = self.settings.workspace_path / f"artifacts-{uuid.uuid4().hex}"
        checkout_path: Path | None = None

        try:
            checkout = self.fetcher.fetch(
                repository_full_name=repository,
                commit_sha=commit_sha,
                branch=branch,
            )
            checkout_path = checkout.path
            artifacts.mkdir(parents=True, exist_ok=True, mode=0o700)

            outcomes: list[CheckOutcome] = []
            if self.settings.source_scanners_enabled:
                outcomes.extend(
                    run_source_scanners(checkout.path, self._scanner_config(), artifacts)
                )
            else:
                logger.warning("all source-code scanners are disabled")

            outcomes.append(self.openvas.run(job_id))
            return self._build_result(outcomes)
        finally:
            if checkout_path is not None:
                shutil.rmtree(checkout_path, ignore_errors=True)
                parent = checkout_path.parent
                if parent.is_dir() and parent.name.startswith("va-eval-"):
                    shutil.rmtree(parent, ignore_errors=True)
            shutil.rmtree(artifacts, ignore_errors=True)

    def _build_result(self, outcomes: list[CheckOutcome]) -> ProcessResult:
        checks = [outcome.as_dict() for outcome in outcomes]
        result_status = aggregate_result_status(outcomes)

        ran = sum(1 for o in outcomes if o.status in {"completed", "findings"})
        with_findings = [o for o in outcomes if o.status == "findings"]
        total_findings = sum(o.findings_count or 0 for o in with_findings)

        if result_status == "findings":
            summary = (
                f"{total_findings} finding(s) reported by "
                + ", ".join(o.name for o in with_findings)
            )
        elif result_status == "clean":
            summary = f"all {ran} check(s) completed with no findings"
        elif result_status == "partial":
            missing = [
                o.name
                for o in outcomes
                if o.status in {"not_installed", "not_configured", "unavailable", "skipped"}
            ]
            summary = (
                f"{ran} check(s) ran; "
                + ("not available: " + ", ".join(missing) if missing else "some checks did not complete")
            )
        else:
            failed = [o.name for o in outcomes if o.status in {"failed", "timeout"}]
            summary = (
                "no checks completed successfully"
                + (f" ({', '.join(failed)} failed)" if failed else "")
            )

        return ProcessResult(
            result_status=result_status,
            summary=summary[:500],
            checks=checks,
            metadata={"worker_host": self.settings.worker_id},
        )

    # ------------------------------------------------------------- notifications

    def notify_started(self, job: dict[str, Any]) -> None:
        if self.notifier is not None:
            self.notifier.notify_job_started(job)

    def notify_result(self, job: dict[str, Any], result: ProcessResult) -> None:
        if self.notifier is None:
            return
        self.notifier.notify_scan_completed(job, result.checks, result.result_status)
        if result.result_status == "findings":
            self.notifier.notify_vulnerabilities(job, result.checks)
        if getattr(self.notifier, "send_report_files", True) and hasattr(
            self.notifier, "notify_scan_report"
        ):
            self.notifier.notify_scan_report(
                job, result.checks, result.result_status, result.summary
            )

    def notify_failure(self, job: dict[str, Any], reason: str, *, permanent: bool) -> None:
        if self.notifier is not None:
            self.notifier.notify_scan_failed(job, reason, permanent=permanent)
