"""Send a test notification to the configured personal Telegram chat.

Usage (from worker/):
    python -m app.send_test_notification

Reads TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID (and optionally
TELEGRAM_ENABLED=false) from the environment or worker/.env. Prints the bot
username (from getMe) and whether the message was accepted. Never prints the
token.
"""

from __future__ import annotations

import sys

from .config import get_settings
from .logging_config import setup_logging
from .telegram import TelegramNotifier


def main() -> int:
    try:
        settings = get_settings()
    except Exception as exc:
        print(f"Configuration error:\n{exc}", file=sys.stderr)
        return 2

    setup_logging(settings.LOG_LEVEL, settings.secret_values())

    if not settings.TELEGRAM_ENABLED:
        print("TELEGRAM_ENABLED is false; nothing to send.")
        return 1

    notifier = TelegramNotifier(
        settings.TELEGRAM_BOT_TOKEN.get_secret_value() if settings.TELEGRAM_BOT_TOKEN else None,
        settings.TELEGRAM_CHAT_ID,
        enabled=settings.TELEGRAM_ENABLED,
        timeout=settings.TELEGRAM_TIMEOUT_SECONDS,
    )

    me = notifier.get_me()
    if me:
        print(f"Bot: @{me.get('username', 'unknown')}")
    else:
        print("Could not reach the Telegram Bot API (check TELEGRAM_BOT_TOKEN and network).")
        return 1

    ok = notifier.send_message(
        "Team 3 — VA Notification\n\n"
        "This is a test notification from the Team 3 Vulnerability Assessment worker.\n"
        "If you received this, personal Telegram notifications are configured correctly."
    )
    if ok:
        print(f"Test notification sent to private chat {settings.TELEGRAM_CHAT_ID}.")
        return 0
    print(
        "Telegram rejected the message. Confirm you have started a private chat with "
        "the bot (/start) and that TELEGRAM_CHAT_ID is your own numeric user id."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
