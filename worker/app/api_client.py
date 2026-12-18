"""HTTP client for the Railway backend worker API.

All calls authenticate with the WORKER_TOKEN bearer token, use explicit
timeouts, and retry transient network failures with exponential backoff.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class BackendError(Exception):
    """Raised when the backend rejects a worker request."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class BackendUnavailable(BackendError):
    """Raised when the backend cannot be reached after all retries."""


class TransientBackendError(BackendError):
    """Raised for 5xx responses that may succeed when retried."""


@dataclass
class ClaimResult:
    job: dict[str, Any] | None
    message: str


class WorkerApiClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 30.0,
        max_retries: int = 5,
        backoff_base: float = 1.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.backoff_base = backoff_base
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout),
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": "team3-va-worker/1.0",
                "Accept": "application/json",
            },
            transport=transport,
        )

    def __enter__(self) -> WorkerApiClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # ---- transport ---------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        retry: bool = True,
    ) -> dict[str, Any]:
        attempts = 1 + (self.max_retries if retry else 0)
        last_error: Exception | None = None

        for attempt in range(1, attempts + 1):
            try:
                response = self._client.request(method, path, json=json)
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_error = exc
                if attempt < attempts:
                    delay = min(self.backoff_base * (2 ** (attempt - 1)), 30.0)
                    logger.warning(
                        "%s %s network error (%s); retry %s/%s in %.1fs",
                        method,
                        path,
                        type(exc).__name__,
                        attempt,
                        attempts - 1,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise BackendUnavailable(
                    f"backend unreachable after {attempts} attempts ({type(exc).__name__})"
                ) from exc

            if response.status_code in (401, 403):
                raise BackendError("worker authentication failed", response.status_code)
            if response.status_code == 409:
                raise BackendError("job state conflict", response.status_code)
            if response.status_code == 404:
                raise BackendError("not found", response.status_code)
            if response.status_code >= 500:
                last_error = TransientBackendError(
                    f"backend returned HTTP {response.status_code}",
                    response.status_code,
                )
                if attempt < attempts:
                    delay = min(self.backoff_base * (2 ** (attempt - 1)), 30.0)
                    logger.warning(
                        "%s %s HTTP %s; retry %s/%s in %.1fs",
                        method,
                        path,
                        response.status_code,
                        attempt,
                        attempts - 1,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise last_error
            if response.status_code >= 400:
                raise BackendError(
                    f"backend rejected request with HTTP {response.status_code}",
                    response.status_code,
                )

            try:
                data = response.json()
            except ValueError as exc:
                raise BackendError("backend returned invalid JSON", response.status_code) from exc
            if not isinstance(data, dict):
                raise BackendError("backend returned an unexpected payload", response.status_code)
            return data

        raise BackendUnavailable(
            f"backend unreachable ({type(last_error).__name__ if last_error else 'unknown'})"
        )

    # ---- API ---------------------------------------------------------------

    def claim_job(self, worker_id: str) -> ClaimResult:
        data = self._request("POST", "/worker/jobs/claim", json={"worker_id": worker_id})
        job = data.get("job")
        if job is not None and not isinstance(job, dict):
            raise BackendError("backend returned a malformed job")
        return ClaimResult(job=job, message=str(data.get("message", "")))

    def complete_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        result_status: str,
        summary: str,
        checks: list[dict[str, Any]],
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/worker/jobs/{job_id}/complete",
            json={
                "worker_id": worker_id,
                "result_status": result_status,
                "summary": summary,
                "checks": checks,
                "metadata": metadata,
            },
        )

    def fail_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        error_message: str,
        retryable: bool = True,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/worker/jobs/{job_id}/fail",
            json={
                "worker_id": worker_id,
                "error_message": error_message,
                "retryable": retryable,
            },
        )

    def get_job(self, job_id: str) -> dict[str, Any]:
        return self._request("GET", f"/worker/jobs/{job_id}", retry=False)
