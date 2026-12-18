"""Personal Telegram notifications via the Bot API.

Sends only to the single private chat configured with TELEGRAM_CHAT_ID.
Group chats (negative IDs) are rejected at config validation time.
Messages never include tokens, secrets or scanner output content.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

import httpx

from .report import build_scan_report, report_filename

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"
MAX_MESSAGE_LENGTH = 3500

# Display names for scanner check statuses in reports.
_STATUS_LABELS = {
    "completed": "Completed",
    "findings": "Findings Detected",
    "not_installed": "Not Installed",
    "not_configured": "Not Configured",
    "unavailable": "Unavailable",
    "timeout": "Timed Out",
    "failed": "Failed",
    "skipped": "Skipped",
}


class TelegramError(Exception):
    """Raised (internally) when the Telegram API rejects a message."""


def _trim(text: str, limit: int = MAX_MESSAGE_LENGTH) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 20].rstrip() + "\n...[truncated]"


def _format_check_line(check: dict[str, Any]) -> str:
    name = str(check.get("name", "check"))
    status = str(check.get("status", "skipped"))
    label = _STATUS_LABELS.get(status, status.replace("_", " ").title())
    count = check.get("findings_count")
    if isinstance(count, int) and status in {"completed", "findings"}:
        suffix = "finding" if count == 1 else "findings"
        return f"{name}: {label} ({count} {suffix})"
    return f"{name}: {label}"


def _event_title(job: dict[str, Any]) -> str:
    event_type = job.get("event_type", "")
    action = job.get("action", "")
    if event_type == "pull_request":
        return {
            "opened": "Pull Request Opened",
            "synchronize": "Pull Request Synchronized",
            "reopened": "Pull Request Reopened",
            "closed": "Pull Request Merged",
        }.get(action, f"Pull Request {action}".strip())
    if event_type == "push":
        return "Push to main"
    return f"{event_type} {action}".strip()


def _job_header(job: dict[str, Any]) -> list[str]:
    lines = [
        f"Repository: {job.get('repository_full_name', 'unknown')}",
        f"Event: {_event_title(job)}",
    ]
    if job.get("pr_number") is not None:
        lines.append(f"PR: #{job['pr_number']}")
    if job.get("actor"):
        lines.append(f"Actor: {job['actor']}")
    commit = str(job.get("commit_sha") or "")
    if commit:
        lines.append(f"Commit: {commit[:12]}")
    return lines


def build_new_event_message(job: dict[str, Any], *, status_text: str = "Queued") -> str:
    title = "New Pull Request" if job.get("event_type") == "pull_request" else "New Push"
    lines = [title, "Team 3 — VA Notification", ""]
    lines.extend(_job_header(job))
    lines.append(f"Status: {status_text}")
    return _trim("\n".join(lines))


def build_job_started_message(job: dict[str, Any]) -> str:
    lines = ["Scan Started", "Team 3 — VA Notification", ""]
    lines.extend(_job_header(job))
    lines.append(f"Job: {job.get('id', 'unknown')}")
    lines.append(f"Attempt: {job.get('attempts', 1)}/{job.get('max_attempts', 1)}")
    lines.append("Status: Running")
    return _trim("\n".join(lines))


def build_scan_completed_message(
    job: dict[str, Any], checks: Sequence[dict[str, Any]], result_status: str = "clean"
) -> str:
    lines = ["Scan Completed", "Team 3 — VA Report", ""]
    lines.extend(_job_header(job))
    for check in checks:
        lines.append(_format_check_line(check))
    lines.append("")
    status_text = {
        "clean": "Completed",
        "findings": "Completed — Findings Detected",
        "partial": "Completed — Partial Coverage",
        "error": "Completed with Errors",
    }.get(result_status, result_status or "Completed")
    lines.append(f"Status: {status_text}")
    return _trim("\n".join(lines))


def build_scan_failed_message(
    job: dict[str, Any], reason: str, *, permanent: bool = True
) -> str:
    lines = ["Scan Failed", "Team 3 — VA Alert", ""]
    lines.append(f"Repository: {job.get('repository_full_name', 'unknown')}")
    lines.append(f"Job: {job.get('id', 'unknown')}")
    lines.append(f"Status: {'Failed' if permanent else 'Retry Scheduled'}")
    lines.append(f"Reason: {reason[:400]}")
    return _trim("\n".join(lines))


def build_vulnerability_alert_message(
    job: dict[str, Any], checks: Sequence[dict[str, Any]]
) -> str:
    findings = [c for c in checks if c.get("status") == "findings"]
    lines = ["Vulnerability Detected", "Team 3 — VA Alert", ""]
    lines.extend(_job_header(job))
    for check in findings:
        lines.append(f"- {_format_check_line(check)}")
    lines.append("")
    lines.append("Review the job result in the VA system for details.")
    return _trim("\n".join(lines))


class TelegramNotifier:
    """Sends messages to one personal chat. Failures are logged, never raised."""

    def __init__(
        self,
        bot_token: str | None,
        chat_id: str | None,
        *,
        enabled: bool = True,
        timeout: float = 10.0,
        send_report_files: bool = True,
        client: httpx.Client | None = None,
    ) -> None:
        self.enabled = bool(enabled and bot_token and chat_id)
        self.send_report_files = bool(self.enabled and send_report_files)
        self._token = bot_token or ""
        self.chat_id = chat_id or ""
        self.timeout = timeout
        self._client = client

        if self.enabled and (not self.chat_id.isdigit() or int(self.chat_id) <= 0):
            raise ValueError("Telegram chat id must be a positive integer (private chat)")

    def _post(self, url: str, payload: dict[str, Any]) -> bool:
        try:
            if self._client is not None:
                response = self._client.post(url, json=payload, timeout=self.timeout)
            else:
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.post(url, json=payload)
        except httpx.HTTPError as exc:
            logger.warning("telegram send failed: %s", type(exc).__name__)
            return False

        if response.status_code != 200:
            logger.warning("telegram send failed with HTTP %s", response.status_code)
            return False
        try:
            data = response.json()
        except ValueError:
            return False
        if not data.get("ok", False):
            logger.warning("telegram API rejected the message")
            return False
        return True

    def send_message(self, text: str) -> bool:
        """Send one text message to the configured private chat."""
        if not self.enabled:
            logger.debug("telegram disabled; skipping notification")
            return False
        url = f"{TELEGRAM_API_BASE}/bot{self._token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": _trim(text),
            "disable_web_page_preview": True,
        }
        return self._post(url, payload)

    def send_document(self, filename: str, content: str, *, caption: str = "") -> bool:
        """Send a plain-text file to the configured private chat (sendDocument)."""
        if not self.enabled:
            logger.debug("telegram disabled; skipping report document")
            return False
        url = f"{TELEGRAM_API_BASE}/bot{self._token}/sendDocument"
        data: dict[str, Any] = {"chat_id": self.chat_id}
        if caption:
            data["caption"] = caption[:1024]
        files = {
            "document": (
                filename,
                content.encode("utf-8"),
                "text/plain; charset=utf-8",
            )
        }
        try:
            if self._client is not None:
                response = self._client.post(url, data=data, files=files, timeout=self.timeout)
            else:
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.post(url, data=data, files=files)
        except httpx.HTTPError as exc:
            logger.warning("telegram sendDocument failed: %s", type(exc).__name__)
            return False
        if response.status_code != 200:
            logger.warning("telegram sendDocument failed with HTTP %s", response.status_code)
            return False
        try:
            payload = response.json()
        except ValueError:
            return False
        if not payload.get("ok", False):
            logger.warning("telegram API rejected the report document")
            return False
        return True

    def notify_scan_report(
        self,
        job: dict[str, Any],
        checks: Sequence[dict[str, Any]],
        result_status: str,
        summary: str = "",
    ) -> bool:
        """Attach the full plain-text scan report to the chat."""
        report = build_scan_report(job, list(checks), result_status, summary)
        return self.send_document(
            report_filename(job),
            report,
            caption=f"Team 3 — VA Report: {job.get('repository_full_name', 'unknown')}",
        )

    # ---- higher-level notifications ---------------------------------------

    def notify_new_event(self, job: dict[str, Any], *, status_text: str = "Queued") -> bool:
        return self.send_message(build_new_event_message(job, status_text=status_text))

    def notify_job_started(self, job: dict[str, Any]) -> bool:
        return self.send_message(build_job_started_message(job))

    def notify_scan_completed(
        self, job: dict[str, Any], checks: Sequence[dict[str, Any]], result_status: str
    ) -> bool:
        return self.send_message(
            build_scan_completed_message(job, checks, result_status)
        )

    def notify_scan_failed(
        self, job: dict[str, Any], reason: str, *, permanent: bool = True
    ) -> bool:
        return self.send_message(
            build_scan_failed_message(job, reason, permanent=permanent)
        )

    def notify_vulnerabilities(
        self, job: dict[str, Any], checks: Sequence[dict[str, Any]]
    ) -> bool:
        return self.send_message(build_vulnerability_alert_message(job, checks))

    def get_me(self) -> dict[str, Any] | None:
        """Call getMe (used by the test-notification helper)."""
        if not self._token:
            return None
        url = f"{TELEGRAM_API_BASE}/bot{self._token}/getMe"
        try:
            if self._client is not None:
                response = self._client.get(url, timeout=self.timeout)
            else:
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.get(url)
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("telegram getMe failed: %s", type(exc).__name__)
            return None
        if not data.get("ok"):
            return None
        return data.get("result")
