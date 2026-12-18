"""Logging setup with secret redaction.

Every log record passes through a filter that removes known secret values and
common token shapes before anything is written to stdout.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Sequence

_PATTERNS = (
    (re.compile(r"sha256=[0-9a-fA-F]{64}"), "sha256=[REDACTED]"),
    (re.compile(r"\bbot\d{4,}:[A-Za-z0-9_-]{20,}\b"), "bot[REDACTED]"),
)


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Replace secret values and token-like patterns in ``text``."""
    if not text:
        return text
    result = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            result = result.replace(secret, "[REDACTED]")
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class SecretRedactionFilter(logging.Filter):
    """Logging filter that redacts secrets from messages and tracebacks."""

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if s and len(s) >= 4)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        record.msg = redact_text(message, self._secrets)
        record.args = ()
        if record.exc_info and not record.exc_text:
            formatter = logging.Formatter()
            record.exc_text = redact_text(
                formatter.formatException(record.exc_info), self._secrets
            )
        record.exc_info = None
        return True


def setup_logging(level: str = "INFO", secrets: Sequence[str] = ()) -> None:
    """Configure root logging with a single redacting stdout handler."""
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    handler.addFilter(SecretRedactionFilter(secrets))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper() if isinstance(level, str) else level)

    # Third-party HTTP clients log full request URLs at INFO level, which can
    # contain bot tokens. Keep them quiet.
    for name in ("httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)
