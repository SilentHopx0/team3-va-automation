"""Best-effort Telegram "event queued" notification from the backend.

The physical worker is the primary notification sender. This module exists so
an accepted GitHub event can be announced immediately after it is queued when
TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are also configured on Railway.

It never retries indefinitely, never raises into request handling, and never
logs the bot token.
"""

from __future__ import annotations

import logging

import httpx

from .config import Settings
from .github_webhook import event_label
from .models import Job

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"
TELEGRAM_TIMEOUT_SECONDS = 10.0


def build_queue_message(job: Job) -> str:
    lines = [
        "New Pull Request" if job.event_type == "pull_request" else "New Push",
        "Team 3 — VA Notification",
        "",
        f"Event: {event_label(job.event_type, job.action)}",
        f"Repository: {job.repository_full_name}",
    ]
    if job.pr_number is not None:
        lines.append(f"PR: #{job.pr_number}")
    if job.actor:
        lines.append(f"Actor: {job.actor}")
    lines.append(f"Branch: {job.branch}")
    lines.append(f"Commit: {job.commit_sha[:12]}")
    lines.append("Status: Queued")
    return "\n".join(lines)


def send_queue_notification(settings: Settings, job: Job) -> bool:
    """Send a short notification to the configured personal chat (best effort)."""
    if (
        settings.TELEGRAM_BOT_TOKEN is None
        or not settings.TELEGRAM_CHAT_ID
        or not settings.TELEGRAM_NOTIFY_ON_QUEUE
    ):
        return False

    token = settings.TELEGRAM_BOT_TOKEN.get_secret_value()
    url = f"{TELEGRAM_API_BASE}/bot{token}/sendMessage"
    payload = {
        "chat_id": settings.TELEGRAM_CHAT_ID,
        "text": build_queue_message(job),
        "disable_web_page_preview": True,
        "disable_notification": False,
    }
    try:
        with httpx.Client(timeout=TELEGRAM_TIMEOUT_SECONDS) as client:
            response = client.post(url, json=payload)
        if response.status_code != 200:
            logger.warning(
                "telegram queue notification failed with HTTP %s", response.status_code
            )
            return False
        return True
    except httpx.HTTPError as exc:
        logger.warning("telegram queue notification failed: %s", type(exc).__name__)
        return False
