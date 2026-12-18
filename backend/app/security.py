"""Security primitives: GitHub webhook signature verification and worker auth."""

from __future__ import annotations

import hashlib
import hmac

from fastapi import Header, HTTPException, Request, status

from .config import Settings

SIGNATURE_HEADER = "X-Hub-Signature-256"
EVENT_HEADER = "X-GitHub-Event"
DELIVERY_HEADER = "X-GitHub-Delivery"

_SIGNATURE_PREFIX = "sha256="
_HEX_DIGITS = frozenset("0123456789abcdef")


def compute_signature(secret: str, body: bytes) -> str:
    """Compute the GitHub-compatible ``sha256=<hex>`` signature for a payload."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"{_SIGNATURE_PREFIX}{digest}"


def verify_github_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Verify ``X-Hub-Signature-256`` using HMAC-SHA256 in constant time.

    Returns ``False`` for a missing, malformed or mismatching signature. The
    comparison itself never short-circuits on content.
    """
    if not signature_header or not isinstance(signature_header, str):
        return False
    candidate = signature_header.strip()
    if not candidate.startswith(_SIGNATURE_PREFIX):
        return False
    provided_hex = candidate[len(_SIGNATURE_PREFIX) :]
    if len(provided_hex) != 64 or any(ch not in _HEX_DIGITS for ch in provided_hex):
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided_hex)


def extract_worker_token(
    authorization: str | None, x_worker_token: str | None
) -> str | None:
    """Return the worker token from ``Authorization: Bearer`` or ``X-Worker-Token``."""
    if authorization:
        parts = authorization.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
        return None
    if x_worker_token and x_worker_token.strip():
        return x_worker_token.strip()
    return None


def token_matches(expected: str, provided: str | None) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(
        expected.encode("utf-8"), provided.encode("utf-8", errors="ignore")
    )


def require_worker_token(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_worker_token: str | None = Header(default=None, alias="X-Worker-Token"),
) -> str:
    """FastAPI dependency that enforces worker authentication."""
    settings: Settings = request.app.state.settings
    provided = extract_worker_token(authorization, x_worker_token)
    expected = settings.WORKER_TOKEN.get_secret_value()
    if not token_matches(expected, provided):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid worker token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "worker"
