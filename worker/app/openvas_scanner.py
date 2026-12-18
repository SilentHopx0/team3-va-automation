"""OpenVAS / Greenbone integration over the Greenbone Management Protocol (GMP).

Safety model
------------
* The scan target is NEVER derived from webhook data. It must be an explicitly
  configured, authorized target (OPENVAS_TARGET_ID) that already exists on the
  Team 3 Greenbone manager.
* GMP is reached over the private network only (Tailscale or localhost/Unix
  socket). This module connects outbound; it never listens on a port.
* When OpenVAS is disabled, unconfigured, unreachable, or authentication fails,
  the result accurately reports that state so the job can still complete with
  the remaining security checks.
* A scan is asynchronous: start task -> poll -> collect report -> count
  findings per severity. If a new task was created for the job, it is removed
  afterwards on a best-effort basis.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .source_scanner import CheckOutcome

logger = logging.getLogger(__name__)

_TASK_DONE = "Done"
_TASK_RUNNING_STATES = {"Requested", "Queued", "Running", "Stopped"}
_TASK_INTERRUPTED = "Interrupted"
_TERMINAL_STATES = {_TASK_DONE, _TASK_INTERRUPTED}

_DEFAULT_POLL_INTERVAL = 10.0
_MAX_WAIT_SECONDS = 3600


class OpenVASUnavailable(Exception):
    """Greenbone manager unreachable or refused credentials."""


class OpenVASError(Exception):
    """Greenbone manager rejected a command or returned an unexpected reply."""


@dataclass
class OpenVASConfig:
    enabled: bool = True
    host: str | None = None
    port: int = 9390
    username: str | None = None
    password: str | None = None
    target_id: str | None = None
    scan_config_id: str | None = None
    scanner_id: str | None = None
    task_id: str | None = None
    max_wait_seconds: int = _MAX_WAIT_SECONDS
    poll_interval: float = _DEFAULT_POLL_INTERVAL
    timeout: int = 60

    def missing_fields(self) -> list[str]:
        missing: list[str] = []
        if not self.host:
            missing.append("OPENVAS_HOST")
        if not self.username:
            missing.append("OPENVAS_USERNAME")
        if not self.password:
            missing.append("OPENVAS_PASSWORD")
        if not self.target_id:
            missing.append("OPENVAS_TARGET_ID (an explicitly authorized scan target)")
        if not self.task_id and not (self.scan_config_id and self.scanner_id):
            missing.append("OPENVAS_TASK_ID or (OPENVAS_SCAN_CONFIG_ID and OPENVAS_SCANNER_ID)")
        return missing

    def is_configured(self) -> bool:
        return self.enabled and not self.missing_fields()


# ---------------------------------------------------------------------------
# XML helpers (work with lxml elements returned by python-gvm)
# ---------------------------------------------------------------------------


def _text(element: Any, *path: str) -> str:
    current = element
    for step in path:
        if current is None:
            return ""
        find = getattr(current, "find", None)
        current = find(step) if find is not None else None
    if current is None:
        return ""
    text = getattr(current, "text", None)
    return (text or "").strip()


def _first_task(root: Any) -> Any:
    """Return the <task> element from a get_task(s) response."""
    if root is None:
        return None
    tag = getattr(root, "tag", "")
    if tag == "task":
        return root
    if getattr(root, "iter", None) is not None:
        for element in root.iter("task"):
            return element
    return None


def _extract_report_id(task_el: Any) -> str | None:
    """Return the report id from last_report (preferred) or current_report."""
    if task_el is None:
        return None
    for container in ("last_report", "current_report"):
        node = task_el.find(container) if hasattr(task_el, "find") else None
        if node is None:
            continue
        report = node.find("report") if hasattr(node, "find") else None
        if report is not None:
            report_id = report.get("id") or report.findtext("report_id")
            if report_id:
                return str(report_id).strip()
        if node.text and node.text.strip():
            # Some responses put the report id directly in the container text.
            return node.text.strip()
    return None


def _count_report_results(root: Any) -> dict[str, int]:
    """Count vulnerability results by severity from a get_report response."""
    counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "log": 0}
    if root is None:
        return counts
    iterator = root.iter("result") if hasattr(root, "iter") else []
    for result in iterator:
        severity_text = _text(result, "severity") or "0"
        try:
            severity = float(severity_text)
        except ValueError:
            severity = 0.0
        counts["total"] += 1
        if severity >= 9.0:
            counts["critical"] += 1
        elif severity >= 7.0:
            counts["high"] += 1
        elif severity >= 4.0:
            counts["medium"] += 1
        elif severity > 0.0:
            counts["low"] += 1
        else:
            counts["log"] += 1
    return counts


def _default_gmp_factory(config: OpenVASConfig) -> Any:
    """Create a python-gvm GMP context manager for the configured manager."""
    try:
        from gvm.connections import TLSConnection
        from gvm.protocols.gmp import GMP
        from gvm.transforms import EtreeCheckCommandTransform
    except ImportError as exc:  # pragma: no cover - dependency is in requirements
        raise OpenVASUnavailable(
            "python-gvm is not installed on the worker host"
        ) from exc

    connection = TLSConnection(
        hostname=config.host,
        port=config.port,
        timeout=config.timeout,
    )
    return GMP(connection, transform=EtreeCheckCommandTransform())


class OpenVASScanner:
    """Runs one authorized OpenVAS scan and returns a bounded CheckOutcome."""

    def __init__(
        self,
        config: OpenVASConfig,
        *,
        gmp_factory: Callable[[OpenVASConfig], Any] | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._gmp_factory = gmp_factory or _default_gmp_factory
        self._sleep = sleeper
        self._clock = clock

    # ---- status reporting --------------------------------------------------

    def status_if_disabled(self) -> CheckOutcome | None:
        """Describe why OpenVAS will not run, or None if it is configured."""
        if not self.config.enabled:
            return CheckOutcome(
                "OpenVAS",
                "not_configured",
                summary="disabled (ENABLE_OPENVAS=false)",
            )
        missing = self.config.missing_fields()
        if missing:
            return CheckOutcome(
                "OpenVAS",
                "not_configured",
                summary="not configured: missing " + ", ".join(missing),
            )
        return None

    # ---- main entry --------------------------------------------------------

    def run(self, job_id: str) -> CheckOutcome:
        disabled = self.status_if_disabled()
        if disabled is not None:
            return disabled

        started = self._clock()
        task_id = self.config.task_id
        created_task = False

        try:
            with self._gmp_factory(self.config) as gmp:
                self._authenticate(gmp)

                if task_id is None:
                    task_id = self._create_task(gmp, job_id)
                    created_task = True

                try:
                    self._start_task(gmp, task_id)
                    report_id = self._wait_for_completion(gmp, task_id, started)
                    counts = self._fetch_report_counts(gmp, report_id)
                finally:
                    if created_task and task_id:
                        self._delete_task(gmp, task_id)
        except OpenVASUnavailable as exc:
            return CheckOutcome(
                "OpenVAS",
                "unavailable",
                summary=str(exc)[:500],
                duration_seconds=self._clock() - started,
            )
        except OpenVASError as exc:
            return CheckOutcome(
                "OpenVAS",
                "failed",
                summary=str(exc)[:500],
                duration_seconds=self._clock() - started,
            )
        except Exception as exc:  # gvm errors, socket errors, ssl errors, ...
            return self._outcome_from_exception(exc, started)

        duration = self._clock() - started
        vulnerabilities = counts["total"] - counts["log"]
        details = {
            "report_findings": counts["total"],
            "severity_counts": {
                "critical": counts["critical"],
                "high": counts["high"],
                "medium": counts["medium"],
                "low": counts["low"],
                "log": counts["log"],
            },
        }
        if vulnerabilities > 0:
            return CheckOutcome(
                "OpenVAS",
                "findings",
                findings_count=vulnerabilities,
                summary=(
                    f"{vulnerabilities} OpenVAS finding(s) "
                    f"(critical={counts['critical']}, high={counts['high']}, "
                    f"medium={counts['medium']}, low={counts['low']})"
                ),
                duration_seconds=duration,
                details=details,
            )
        return CheckOutcome(
            "OpenVAS",
            "completed",
            findings_count=0,
            summary="OpenVAS scan completed with no vulnerability findings",
            duration_seconds=duration,
            details=details,
        )

    # ---- protocol steps ----------------------------------------------------

    def _authenticate(self, gmp: Any) -> None:
        try:
            gmp.authenticate(self.config.username, self.config.password)
        except Exception as exc:
            if _is_connection_error(exc):
                raise OpenVASUnavailable(
                    "Greenbone manager is not reachable "
                    f"at {self.config.host}:{self.config.port}"
                ) from exc
            raise OpenVASUnavailable(
                "Greenbone GMP authentication failed "
                "(check OPENVAS_USERNAME/OPENVAS_PASSWORD and that GMP is enabled)"
            ) from exc

    def _create_task(self, gmp: Any, job_id: str) -> str:
        name = f"team3-va-{job_id[:36]}"
        try:
            response = gmp.create_task(
                name=name,
                config_id=self.config.scan_config_id,
                target_id=self.config.target_id,
                scanner_id=self.config.scanner_id,
                comment="Created by Team 3 VA Automation for an authorized scan",
            )
        except Exception as exc:
            raise self._wrap_command_error(exc, "create_task") from exc

        task_id = getattr(response, "get", lambda *_: None)("id")
        if not task_id:
            task_id = _text(response, "id") or _text(response, "task", "id")
        if not task_id:
            raise OpenVASError("Greenbone did not return a task id for create_task")
        logger.info("created OpenVAS task %s for job %s", task_id, job_id)
        return str(task_id)

    def _start_task(self, gmp: Any, task_id: str) -> None:
        try:
            gmp.start_task(task_id)
        except Exception as exc:
            raise self._wrap_command_error(exc, "start_task") from exc

    def _wait_for_completion(self, gmp: Any, task_id: str, started: float) -> str:
        deadline = started + self.config.max_wait_seconds
        last_status = "unknown"

        while True:
            try:
                response = gmp.get_task(task_id)
            except Exception as exc:
                raise self._wrap_command_error(exc, "get_task") from exc

            task_el = _first_task(response)
            if task_el is None:
                raise OpenVASError("Greenbone returned no task in get_task response")
            status = _text(task_el, "status") or "unknown"
            last_status = status

            if status == _TASK_DONE:
                report_id = _extract_report_id(task_el)
                if not report_id:
                    raise OpenVASError("OpenVAS task finished but no report id was found")
                return report_id
            if status == _TASK_INTERRUPTED:
                raise OpenVASError("OpenVAS task was interrupted before completion")

            if self._clock() >= deadline:
                # Best effort: stop the scan so it does not keep running.
                try:
                    gmp.stop_task(task_id)
                except Exception:  # pragma: no cover - best effort
                    logger.debug("could not stop timed-out OpenVAS task %s", task_id)
                raise OpenVASError(
                    f"OpenVAS task did not finish within {self.config.max_wait_seconds}s "
                    f"(last status: {last_status})"
                )

            self._sleep(self.config.poll_interval)

    def _fetch_report_counts(self, gmp: Any, report_id: str) -> dict[str, int]:
        try:
            response = gmp.get_report(report_id, details=True)
        except Exception as exc:
            raise self._wrap_command_error(exc, "get_report") from exc
        return _count_report_results(response)

    def _delete_task(self, gmp: Any, task_id: str) -> None:
        try:
            gmp.delete_task(task_id, ultimate=True)
            logger.info("removed temporary OpenVAS task %s", task_id)
        except Exception:
            logger.debug("could not remove temporary OpenVAS task %s", task_id)

    # ---- error mapping -----------------------------------------------------

    def _wrap_command_error(self, exc: Exception, operation: str) -> Exception:
        if _is_connection_error(exc):
            return OpenVASUnavailable(
                "Greenbone manager connection lost during "
                f"{operation} ({type(exc).__name__})"
            )
        message = str(exc) or type(exc).__name__
        return OpenVASError(f"GMP {operation} failed: {message[:300]}")

    def _outcome_from_exception(self, exc: Exception, started: float) -> CheckOutcome:
        duration = self._clock() - started
        if _is_connection_error(exc):
            return CheckOutcome(
                "OpenVAS",
                "unavailable",
                summary=(
                    "Greenbone manager is not reachable "
                    f"at {self.config.host}:{self.config.port}"
                ),
                duration_seconds=duration,
            )
        return CheckOutcome(
            "OpenVAS",
            "failed",
            summary=f"OpenVAS integration error: {type(exc).__name__}: {str(exc)[:200]}",
            duration_seconds=duration,
        )


def _is_connection_error(exc: Exception) -> bool:
    """Best-effort classification of socket/TLS/connection failures."""
    name = type(exc).__name__.lower()
    if any(token in name for token in ("connection", "timeout", "ssl", "socket")):
        return True
    module = type(exc).__module__ or ""
    if module.startswith("ssl") or module == "socket":
        return True
    # python-gvm wraps socket failures in GvmError("Remote closed the connection")
    text = str(exc).lower()
    return "connection" in text and ("closed" in text or "refused" in text or "reset" in text)
