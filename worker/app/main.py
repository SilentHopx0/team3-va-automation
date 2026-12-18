"""Physical scanner worker main loop.

Usage:
    python -m app.main          # run the polling worker (from worker/)
    python -m app.main --once    # claim and process at most one job, then exit
    python -m app.main --check   # validate configuration and tool availability

The worker only makes OUTBOUND HTTPS connections to the Railway backend. It
never listens on a port and never exposes GMP/OpenVAS to the network.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from typing import Any

from .api_client import BackendError, WorkerApiClient
from .config import Settings, get_settings
from .logging_config import setup_logging
from .openvas_scanner import OpenVASScanner
from .processor import JobProcessor, ProcessResult
from .repo import RepositoryError, RepositoryNotAllowed
from .source_scanner import tool_path
from .telegram import TelegramNotifier

logger = logging.getLogger("worker")


class Worker:
    def __init__(
        self,
        settings: Settings,
        *,
        client: WorkerApiClient | None = None,
        processor: JobProcessor | None = None,
        notifier: TelegramNotifier | None = None,
    ) -> None:
        self.settings = settings
        self.worker_id = settings.worker_id
        self._stop = False
        self.notifier = notifier or TelegramNotifier(
            settings.TELEGRAM_BOT_TOKEN.get_secret_value()
            if settings.TELEGRAM_BOT_TOKEN is not None
            else None,
            settings.TELEGRAM_CHAT_ID,
            enabled=settings.TELEGRAM_ENABLED,
            timeout=settings.TELEGRAM_TIMEOUT_SECONDS,
            send_report_files=settings.TELEGRAM_SEND_REPORT,
        )
        self.client = client or WorkerApiClient(
            settings.API_BASE_URL,
            settings.WORKER_TOKEN.get_secret_value(),
            timeout=settings.API_TIMEOUT_SECONDS,
            max_retries=settings.WORKER_MAX_RETRIES,
        )
        self.processor = processor or JobProcessor(
            settings, notifier=self.notifier
        )

    # ---- lifecycle ---------------------------------------------------------

    def request_stop(self, *_args: Any) -> None:
        logger.info("shutdown requested; finishing current job then exiting")
        self._stop = True

    def install_signal_handlers(self) -> None:
        signal.signal(signal.SIGINT, self.request_stop)
        signal.signal(signal.SIGTERM, self.request_stop)

    # ---- main loop ---------------------------------------------------------

    def run_forever(self) -> None:
        logger.info(
            "worker %s polling %s every %.1fs",
            self.worker_id,
            self.settings.API_BASE_URL,
            self.settings.WORKER_POLL_INTERVAL,
        )
        try:
            while not self._stop:
                try:
                    worked = self.run_once()
                except BackendError as exc:
                    logger.error("backend error: %s", exc.message)
                    worked = False
                except Exception:
                    logger.exception("unexpected error in worker loop; continuing")
                    worked = False
                if self._stop:
                    break
                if not worked:
                    self._sleep(self.settings.WORKER_POLL_INTERVAL)
        finally:
            self.close()
            logger.info("worker stopped")

    def _sleep(self, seconds: float) -> None:
        # Sleep in short slices so SIGINT/SIGTERM is honoured quickly.
        deadline = time.monotonic() + max(0.0, seconds)
        while not self._stop and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    def run_once(self) -> bool:
        """Claim and process at most one job. Returns True if a job was handled."""
        claim = self.client.claim_job(self.worker_id)
        if claim.job is None:
            return False
        job = claim.job
        self._handle_job(job)
        return True

    # ---- one job -----------------------------------------------------------

    def _handle_job(self, job: dict[str, Any]) -> None:
        job_id = str(job["id"])
        logger.info(
            "claimed job %s (%s %s %s)",
            job_id,
            job.get("repository_full_name"),
            job.get("event_type"),
            job.get("commit_sha", "")[:12],
        )
        self.notifier.notify_job_started(job)

        try:
            result: ProcessResult = self.processor.process(job)
        except RepositoryNotAllowed as exc:
            self._report_failure(job, str(exc), retryable=False)
            return
        except RepositoryError as exc:
            self._report_failure(job, str(exc), retryable=bool(exc.retryable))
            return
        except Exception as exc:
            logger.exception("job %s processing crashed", job_id)
            self._report_failure(
                job, f"unexpected processor error: {type(exc).__name__}", retryable=True
            )
            return

        logger.info(
            "job %s processed: result_status=%s checks=%s",
            job_id,
            result.result_status,
            [(c.get("name"), c.get("status")) for c in result.checks],
        )

        try:
            self.client.complete_job(
                job_id,
                worker_id=self.worker_id,
                result_status=result.result_status,
                summary=result.summary,
                checks=result.checks,
                metadata=result.metadata,
            )
        except BackendError as exc:
            logger.error(
                "could not submit result for job %s: %s", job_id, exc.message
            )
            return

        self.processor.notify_result(job, result)

    def _report_failure(self, job: dict[str, Any], reason: str, *, retryable: bool) -> None:
        job_id = str(job["id"])
        try:
            response = self.client.fail_job(
                job_id,
                worker_id=self.worker_id,
                error_message=reason,
                retryable=retryable,
            )
            requeued = bool(response.get("requeued", False))
        except BackendError as exc:
            logger.error("could not report failure for job %s: %s", job_id, exc.message)
            requeued = False
        logger.warning(
            "job %s failed (retryable=%s, requeued=%s): %s",
            job_id,
            retryable,
            requeued,
            reason,
        )
        self.processor.notify_failure(job, reason, permanent=not requeued)

    def close(self) -> None:
        self.client.close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _check_configuration(settings: Settings) -> int:
    """Print a human-readable configuration and tool availability summary."""
    print(f"Worker ID:            {settings.worker_id}")
    print(f"API base URL:         {settings.API_BASE_URL}")
    print(f"Workspace:            {settings.workspace_path}")
    allowed = settings.allowed_repositories
    print(f"Allowed repositories: {', '.join(sorted(allowed)) if allowed else '(none - jobs will fail)'}")

    print("Telegram:             " + ("configured" if settings.TELEGRAM_ENABLED else "disabled"))
    if settings.TELEGRAM_ENABLED and settings.TELEGRAM_CHAT_ID:
        print(f"Telegram chat:        private chat {settings.TELEGRAM_CHAT_ID}")

    for label, enabled, binary in (
        ("Semgrep", settings.ENABLE_SEMGREP, settings.SEMGREP_BINARY),
        ("Gitleaks", settings.ENABLE_GITLEAKS, settings.GITLEAKS_BINARY),
        ("Trivy", settings.ENABLE_TRIVY, settings.TRIVY_BINARY),
    ):
        if not enabled:
            print(f"{label:<21} disabled")
        elif tool_path(binary):
            print(f"{label:<21} enabled - found {tool_path(binary)}")
        else:
            print(f"{label:<21} enabled - binary '{binary}' NOT FOUND")

    openvas = OpenVASScanner(_openvas_config_from_settings(settings))
    disabled = openvas.status_if_disabled()
    if disabled is None:
        print(
            f"OpenVAS:              configured (manager {settings.OPENVAS_HOST}:{settings.OPENVAS_PORT}, "
            f"target {settings.OPENVAS_TARGET_ID})"
        )
    else:
        print(f"OpenVAS:              {disabled.summary}")

    if not allowed:
        print("\nWARNING: ALLOWED_REPOSITORIES is empty; every job will fail.", file=sys.stderr)
        return 1
    return 0


def _openvas_config_from_settings(settings: Settings):
    from .openvas_scanner import OpenVASConfig

    return OpenVASConfig(
        enabled=settings.ENABLE_OPENVAS,
        host=settings.OPENVAS_HOST,
        port=settings.OPENVAS_PORT,
        username=settings.OPENVAS_USERNAME,
        password=settings.OPENVAS_PASSWORD.get_secret_value() if settings.OPENVAS_PASSWORD else None,
        target_id=settings.OPENVAS_TARGET_ID,
        scan_config_id=settings.OPENVAS_SCAN_CONFIG_ID,
        scanner_id=settings.OPENVAS_SCANNER_ID,
        task_id=settings.OPENVAS_TASK_ID,
        max_wait_seconds=settings.OPENVAS_MAX_WAIT_SECONDS,
        poll_interval=settings.OPENVAS_POLL_INTERVAL,
        timeout=settings.OPENVAS_SOCKET_TIMEOUT,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Team 3 VA physical scanner worker")
    parser.add_argument("--once", action="store_true", help="process at most one job and exit")
    parser.add_argument("--check", action="store_true", help="validate configuration and exit")
    args = parser.parse_args(argv)

    try:
        settings = get_settings()
    except Exception as exc:
        print(f"Configuration error:\n{exc}", file=sys.stderr)
        return 2

    setup_logging(settings.LOG_LEVEL, settings.secret_values())

    if args.check:
        return _check_configuration(settings)

    worker = Worker(settings)
    worker.install_signal_handlers()

    if args.once:
        try:
            handled = worker.run_once()
            print("processed one job" if handled else "no job available")
            return 0
        except BackendError as exc:
            print(f"backend error: {exc.message}", file=sys.stderr)
            return 1
        finally:
            worker.close()

    worker.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
