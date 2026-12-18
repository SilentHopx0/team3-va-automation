"""Source-code security scanners: Semgrep, Gitleaks and Trivy.

Design requirements implemented here:
  * Each tool is checked for presence (``shutil.which``) before use.
  * Tools run as subprocesses without a shell, with argv lists, timeouts,
    and a restricted environment (no secrets passed to scanner processes).
  * No repository script, Makefile, build hook or plugin is executed.
  * Trivy runs in ``--skip-db-update``-compatible mode by default: it uses the
    local vulnerability DB and reports an accurate error if the DB is absent
    rather than silently succeeding.
  * Every result reports the real status: a tool that did not run is never
    reported as "completed".
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Maximum bytes of JSON report we will read from a scanner output file.
_MAX_REPORT_BYTES = 20 * 1024 * 1024

# Maximum number of findings summarised in the job result.
_MAX_FINDINGS_IN_SUMMARY = 200


@dataclass
class ScannerConfig:
    workspace: Path
    enable_semgrep: bool = True
    enable_gitleaks: bool = True
    enable_trivy: bool = True

    semgrep_binary: str = "semgrep"
    semgrep_config: str = "p/default"
    semgrep_timeout: int = 600

    gitleaks_binary: str = "gitleaks"
    gitleaks_timeout: int = 300

    trivy_binary: str = "trivy"
    trivy_scanners: str = "vuln,misconfig"
    trivy_timeout: int = 600

    report_max_bytes: int = _MAX_REPORT_BYTES


@dataclass
class CheckOutcome:
    name: str
    status: str  # completed | findings | not_installed | not_configured | timeout | failed | skipped
    findings_count: int | None = None
    summary: str = ""
    exit_code: int | None = None
    duration_seconds: float | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "summary": self.summary[:500],
        }
        if self.findings_count is not None:
            payload["findings_count"] = int(self.findings_count)
        if self.exit_code is not None:
            payload["exit_code"] = int(self.exit_code)
        if self.duration_seconds is not None:
            payload["duration_seconds"] = round(float(self.duration_seconds), 2)
        if self.details:
            payload["details"] = self.details
        return payload


def _clean_env() -> dict[str, str]:
    """Minimal environment for scanner subprocesses: no tokens or secrets."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        # Semgrep: never send code/metrics to semgrep.dev, never auto-install.
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        # Trivy: never pull images; use local config/cache.
        "TRIVY_NO_PROGRESS": "true",
        "NO_COLOR": "1",
    }
    # Some scanners need a writable cache directory.
    if os.environ.get("XDG_CACHE_HOME"):
        env["XDG_CACHE_HOME"] = os.environ["XDG_CACHE_HOME"]
    return env


def tool_path(binary: str) -> str | None:
    """Return the resolved path of a scanner binary, or None when missing."""
    if not binary or "/" in binary or "\\" in binary:
        # Allow absolute paths but never relative traversal.
        candidate = Path(binary)
        if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which(binary)


def _run(
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout: int,
) -> tuple[int | None, str, str, bool]:
    """Run a subprocess without a shell. Returns (rc, stdout, stderr, timed_out)."""
    try:
        completed = subprocess.run(
            list(argv),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_clean_env(),
            check=False,
            shell=False,
        )
        return completed.returncode, completed.stdout, completed.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return None, out, err, True
    except OSError as exc:
        return None, "", f"could not execute scanner: {type(exc).__name__}", False


def _read_json_report(path: Path, max_bytes: int) -> Any | None:
    try:
        stat = path.stat()
        if stat.st_size > max_bytes:
            logger.warning("scanner report %s exceeds size limit", path.name)
            return None
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _clip(text: str, limit: int = 300) -> str:
    text = (text or "").strip().replace("\n", " ")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# Semgrep
# ---------------------------------------------------------------------------

_SEMGREP_SEVERITY_ORDER = {"ERROR": 3, "WARNING": 2, "INFO": 1}


def run_semgrep(project: Path, cfg: ScannerConfig, artifacts: Path) -> CheckOutcome:
    started = time.monotonic()
    if not cfg.enable_semgrep:
        return CheckOutcome("Semgrep", "skipped", summary="disabled (ENABLE_SEMGREP=false)")

    binary = tool_path(cfg.semgrep_binary)
    if binary is None:
        return CheckOutcome(
            "Semgrep",
            "not_installed",
            summary=f"binary '{cfg.semgrep_binary}' is not installed on the worker host",
        )

    report_path = artifacts / "semgrep.json"
    argv = [
        binary,
        "scan",
        "--json",
        "--output",
        str(report_path),
        "--config",
        cfg.semgrep_config,
        "--metrics",
        "off",
        "--disable-version-check",
        "--no-git-ignore",
        "--exclude",
        ".git",
        "--exclude",
        "node_modules",
        "--exclude",
        "vendor",
        str(project),
    ]
    rc, stdout, stderr, timed_out = _run(argv, cwd=project, timeout=cfg.semgrep_timeout)
    duration = time.monotonic() - started

    if timed_out:
        return CheckOutcome(
            "Semgrep",
            "timeout",
            summary=f"timed out after {cfg.semgrep_timeout}s",
            duration_seconds=duration,
        )

    report = _read_json_report(report_path, cfg.report_max_bytes)
    if not isinstance(report, dict):
        return CheckOutcome(
            "Semgrep",
            "failed",
            exit_code=rc,
            summary=f"no JSON report produced: {_clip(stderr or stdout)}",
            duration_seconds=duration,
        )

    results = report.get("results")
    errors = report.get("errors") or []
    if not isinstance(results, list):
        return CheckOutcome(
            "Semgrep",
            "failed",
            exit_code=rc,
            summary="semgrep report is missing the results list",
            duration_seconds=duration,
        )

    if rc not in (0, 1) and not results:
        # semgrep exit codes: 0 = no findings, 1 = findings found, others = error
        return CheckOutcome(
            "Semgrep",
            "failed",
            exit_code=rc,
            summary=f"semgrep exited {rc}: {_clip(stderr)}",
            duration_seconds=duration,
        )

    severity_counts: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    rules: list[str] = []
    for item in results[:_MAX_FINDINGS_IN_SUMMARY]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        severity = str(extra.get("severity", "INFO")).upper()
        if severity in severity_counts:
            severity_counts[severity] += 1
        rule_id = str(item.get("check_id", ""))[:120]
        if rule_id and rule_id not in rules:
            rules.append(rule_id)

    finding_count = len(results)
    details: dict[str, Any] = {
        "findings": finding_count,
        "errors": len(errors),
        "severity_counts": severity_counts,
    }
    if finding_count:
        details["sample_rules"] = rules[:10]

    if errors and finding_count == 0:
        summary = f"semgrep reported {len(errors)} error(s); no findings parsed"
        return CheckOutcome(
            "Semgrep",
            "failed" if rc not in (0, 1) else "completed",
            findings_count=0,
            exit_code=rc,
            summary=summary,
            duration_seconds=duration,
            details=details,
        )

    if finding_count:
        return CheckOutcome(
            "Semgrep",
            "findings",
            findings_count=finding_count,
            exit_code=rc,
            summary=f"{finding_count} static-analysis finding(s)",
            duration_seconds=duration,
            details=details,
        )

    return CheckOutcome(
        "Semgrep",
        "completed",
        findings_count=0,
        exit_code=rc,
        summary="no static-analysis findings",
        duration_seconds=duration,
        details=details,
    )


# ---------------------------------------------------------------------------
# Gitleaks
# ---------------------------------------------------------------------------


def parse_gitleaks_findings(report: Any) -> list[dict[str, Any]] | None:
    """Accept both Gitleaks v8 (JSON list) and newer ({"findings": [...]}) formats."""
    if isinstance(report, list):
        return [item for item in report if isinstance(item, dict)]
    if isinstance(report, dict):
        findings = report.get("findings")
        if isinstance(findings, list):
            return [item for item in findings if isinstance(item, dict)]
    return None


def run_gitleaks(project: Path, cfg: ScannerConfig, artifacts: Path) -> CheckOutcome:
    started = time.monotonic()
    if not cfg.enable_gitleaks:
        return CheckOutcome("Gitleaks", "skipped", summary="disabled (ENABLE_GITLEAKS=false)")

    binary = tool_path(cfg.gitleaks_binary)
    if binary is None:
        return CheckOutcome(
            "Gitleaks",
            "not_installed",
            summary=f"binary '{cfg.gitleaks_binary}' is not installed on the worker host",
        )

    report_path = artifacts / "gitleaks.json"
    argv = [
        binary,
        "dir",
        str(project),
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--no-banner",
        "--redact",
        "--exit-code",
        "2",
    ]
    rc, stdout, stderr, timed_out = _run(argv, cwd=project, timeout=cfg.gitleaks_timeout)
    duration = time.monotonic() - started

    if timed_out:
        return CheckOutcome(
            "Gitleaks",
            "timeout",
            summary=f"timed out after {cfg.gitleaks_timeout}s",
            duration_seconds=duration,
        )

    report = _read_json_report(report_path, cfg.report_max_bytes)
    findings = parse_gitleaks_findings(report) if report is not None else None

    if findings is None:
        return CheckOutcome(
            "Gitleaks",
            "failed",
            exit_code=rc,
            summary=f"no JSON report produced: {_clip(stderr or stdout)}",
            duration_seconds=duration,
        )

    # gitleaks exits 0 (clean) or 1 (leaks) in older versions; `--exit-code 2`
    # makes leak detection distinct from real errors.
    if rc not in (0, 1, 2) and not findings:
        return CheckOutcome(
            "Gitleaks",
            "failed",
            exit_code=rc,
            summary=f"gitleaks exited {rc}: {_clip(stderr)}",
            duration_seconds=duration,
        )

    rule_ids: list[str] = []
    files: list[str] = []
    for item in findings[:_MAX_FINDINGS_IN_SUMMARY]:
        rule = str(item.get("RuleID") or item.get("rule_id") or "")[:80]
        path = str(item.get("File") or item.get("file") or "")[:200]
        if rule and rule not in rule_ids:
            rule_ids.append(rule)
        if path and path not in files:
            files.append(path)

    details: dict[str, Any] = {"findings": len(findings)}
    if rule_ids:
        details["rules"] = rule_ids[:10]
    if files:
        details["files"] = files[:10]

    if findings:
        return CheckOutcome(
            "Gitleaks",
            "findings",
            findings_count=len(findings),
            exit_code=rc,
            summary=f"{len(findings)} potential secret(s) detected",
            duration_seconds=duration,
            details=details,
        )

    return CheckOutcome(
        "Gitleaks",
        "completed",
        findings_count=0,
        exit_code=rc,
        summary="no secrets detected",
        duration_seconds=duration,
        details=details,
    )


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------

_TRIVY_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def run_trivy(project: Path, cfg: ScannerConfig, artifacts: Path) -> CheckOutcome:
    started = time.monotonic()
    if not cfg.enable_trivy:
        return CheckOutcome("Trivy", "skipped", summary="disabled (ENABLE_TRIVY=false)")

    binary = tool_path(cfg.trivy_binary)
    if binary is None:
        return CheckOutcome(
            "Trivy",
            "not_installed",
            summary=f"binary '{cfg.trivy_binary}' is not installed on the worker host",
        )

    report_path = artifacts / "trivy.json"
    argv = [
        binary,
        "fs",
        "--quiet",
        "--format",
        "json",
        "--output",
        str(report_path),
        "--scanners",
        cfg.trivy_scanners,
        "--skip-db-update",
        "--skip-check-update",
        "--offline-scan",
        "--severity",
        "CRITICAL,HIGH,MEDIUM,LOW",
        str(project),
    ]
    rc, stdout, stderr, timed_out = _run(argv, cwd=project, timeout=cfg.trivy_timeout)
    duration = time.monotonic() - started

    if timed_out:
        return CheckOutcome(
            "Trivy",
            "timeout",
            summary=f"timed out after {cfg.trivy_timeout}s",
            duration_seconds=duration,
        )

    report = _read_json_report(report_path, cfg.report_max_bytes)
    if not isinstance(report, dict):
        return CheckOutcome(
            "Trivy",
            "failed",
            exit_code=rc,
            summary=f"no JSON report produced: {_clip(stderr or stdout)}",
            duration_seconds=duration,
        )

    severity: dict[str, int] = {name: 0 for name in _TRIVY_SEVERITIES}
    total = 0

    # Vulnerabilities from OS packages / language dependencies.
    results = report.get("Results")
    if isinstance(results, list):
        for result in results:
            if not isinstance(result, dict):
                continue
            vulnerabilities = result.get("Vulnerabilities")
            if isinstance(vulnerabilities, list):
                for vuln in vulnerabilities:
                    if not isinstance(vuln, dict):
                        continue
                    total += 1
                    sev = str(vuln.get("Severity", "UNKNOWN")).upper()
                    severity[sev if sev in severity else "UNKNOWN"] += 1
            misconfigurations = result.get("Misconfigurations")
            if isinstance(misconfigurations, list):
                for misconf in misconfigurations:
                    if not isinstance(misconf, dict):
                        continue
                    total += 1
                    sev = str(misconf.get("Severity", "UNKNOWN")).upper()
                    severity[sev if sev in severity else "UNKNOWN"] += 1

    if rc != 0 and total == 0:
        return CheckOutcome(
            "Trivy",
            "failed",
            exit_code=rc,
            summary=f"trivy exited {rc}: {_clip(stderr)}",
            duration_seconds=duration,
        )

    details: dict[str, Any] = {
        "findings": total,
        "severity_counts": severity,
        "scanners": cfg.trivy_scanners,
    }

    if total:
        return CheckOutcome(
            "Trivy",
            "findings",
            findings_count=total,
            exit_code=rc,
            summary=(
                f"{total} dependency/config finding(s) "
                f"(critical={severity['CRITICAL']}, high={severity['HIGH']})"
            ),
            duration_seconds=duration,
            details=details,
        )

    return CheckOutcome(
        "Trivy",
        "completed",
        findings_count=0,
        exit_code=rc,
        summary="no dependency or configuration findings",
        duration_seconds=duration,
        details=details,
    )


def run_source_scanners(project: Path, cfg: ScannerConfig, artifacts: Path) -> list[CheckOutcome]:
    """Run every enabled source-code scanner on an already-checked-out tree."""
    artifacts.mkdir(parents=True, exist_ok=True)
    outcomes: list[CheckOutcome] = []
    for runner in (run_semgrep, run_gitleaks, run_trivy):
        try:
            outcomes.append(runner(project, cfg, artifacts))
        except Exception as exc:  # never let one scanner crash the job
            logger.exception("scanner %s crashed", runner.__name__)
            name = runner.__name__.replace("run_", "").capitalize()
            outcomes.append(
                CheckOutcome(
                    name,
                    "failed",
                    summary=f"scanner raised {type(exc).__name__}",
                )
            )
    return outcomes


def aggregate_result_status(outcomes: Sequence[CheckOutcome]) -> str:
    """Compute an overall result status that never overstates coverage.

    * ``error``: every enabled check failed to run.
    * ``clean``: at least one check ran and no findings were reported.
    * ``findings``: at least one check reported findings.
    * ``partial``: some checks could not run and no findings were reported.
    """
    if not outcomes:
        return "error"

    ran = [o for o in outcomes if o.status in {"completed", "findings"}]
    failed = [o for o in outcomes if o.status in {"failed", "timeout"}]
    with_findings = [o for o in outcomes if o.status == "findings"]
    skipped = [
        o for o in outcomes if o.status in {"skipped", "not_installed", "not_configured"}
    ]
    unavailable = [o for o in outcomes if o.status == "unavailable"]

    if with_findings:
        return "findings"
    if not ran:
        # Nothing actually executed successfully.
        return "error" if (failed or unavailable) and not skipped else "partial"
    if failed or unavailable or skipped:
        return "partial"
    return "clean"
