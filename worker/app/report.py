"""Plain-text scan report attached to the personal Telegram notification.

The report is built from the structured check results only:

* no source code from the scanned repository,
* no matched secret values (Gitleaks runs with ``--redact`` and only rule ids
  and file paths are included),
* no raw scanner JSON (which may contain code snippets),
* no tokens, credentials or webhook payload bodies.

It is sent as ``team3-va-report-<job>-<commit>.txt`` via ``sendDocument`` to the
same private chat configured for notifications.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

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

_RESULT_LABELS = {
    "clean": "Clean — all checks completed with no findings",
    "findings": "Findings Detected",
    "partial": "Partial Coverage — some checks did not run",
    "error": "Error — no checks completed successfully",
}

_UNSAFE_FILENAME = re.compile(r"[^A-Za-z0-9]+")


def _event_title(job: dict[str, Any]) -> str:
    event_type = str(job.get("event_type") or "")
    action = str(job.get("action") or "")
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


def _severity_line(details: dict[str, Any]) -> str | None:
    counts = details.get("severity_counts")
    if not isinstance(counts, dict) or not counts:
        return None
    parts = [f"{str(key).upper()}={value}" for key, value in counts.items()]
    return "severity: " + ", ".join(parts)


def _details_lines(details: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    severity = _severity_line(details)
    if severity:
        lines.append(severity)
    for key, label in (
        ("sample_rules", "rules"),
        ("rules", "rules"),
        ("files", "files"),
        ("scanners", "scanners"),
    ):
        value = details.get(key)
        if isinstance(value, list) and value:
            joined = ", ".join(str(item)[:120] for item in value[:20])
            lines.append(f"{label}: {joined}")
    return lines


def _check_block(check: dict[str, Any]) -> list[str]:
    name = str(check.get("name", "check"))
    status = str(check.get("status", "skipped"))
    label = _STATUS_LABELS.get(status, status.replace("_", " ").title())
    count = check.get("findings_count")
    header = f"[{label}] {name}"
    if isinstance(count, int) and status in {"completed", "findings"}:
        header += f" — {count} finding(s)"
    lines = [header]

    summary = str(check.get("summary") or "").strip()
    if summary:
        lines.append(f"  summary: {summary[:300]}")
    exit_code = check.get("exit_code")
    duration = check.get("duration_seconds")
    meta: list[str] = []
    if exit_code is not None:
        meta.append(f"exit code: {exit_code}")
    if duration is not None:
        meta.append(f"duration: {duration}s")
    if meta:
        lines.append("  " + ", ".join(meta))

    details = check.get("details")
    if isinstance(details, dict):
        lines.extend(f"  {line}" for line in _details_lines(details))
    return lines


def report_filename(job: dict[str, Any]) -> str:
    job_id = _UNSAFE_FILENAME.sub("", str(job.get("id") or "job"))[:8] or "job"
    commit = _UNSAFE_FILENAME.sub("", str(job.get("commit_sha") or ""))[:8]
    suffix = f"-{commit}" if commit else ""
    return f"team3-va-report-{job_id}{suffix}.txt"


def build_scan_report(
    job: dict[str, Any],
    checks: list[dict[str, Any]],
    result_status: str,
    summary: str = "",
) -> str:
    """Render the full text report for a completed job."""
    lines = [
        "Team 3 — Vulnerability Assessment Report",
        "========================================",
        "",
        f"Job ID:      {job.get('id', 'unknown')}",
        f"Repository:  {job.get('repository_full_name', 'unknown')}",
        f"Event:       {_event_title(job)}",
    ]
    if job.get("pr_number") is not None:
        lines.append(f"PR:          #{job['pr_number']}")
    if job.get("branch"):
        lines.append(f"Branch:      {job['branch']}")
    if job.get("commit_sha"):
        lines.append(f"Commit:      {job['commit_sha']}")
    if job.get("actor"):
        lines.append(f"Actor:       {job['actor']}")
    lines.append(f"Result:      {_RESULT_LABELS.get(result_status, result_status)}")
    if summary:
        lines.append(f"Summary:     {summary[:400]}")
    lines.append(f"Generated:   {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append("")

    lines.append("Checks")
    lines.append("------")
    if not checks:
        lines.append("(no checks reported)")
    for check in checks:
        lines.extend(_check_block(check))
        lines.append("")

    lines.append("Notes")
    lines.append("-----")
    lines.append("This report contains scanner summaries only. Repository source code,")
    lines.append("matched secret values and raw scanner output are intentionally excluded.")
    lines.append("")
    return "\n".join(lines)
