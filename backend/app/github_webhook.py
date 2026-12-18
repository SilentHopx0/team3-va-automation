"""GitHub webhook payload validation and event filtering.

Everything in the payload is treated as untrusted input: fields are validated,
length-limited and normalised before they reach the database. Only the small
set of fields required by the job record is kept (no email addresses, no
organisation data, no user profile objects).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .models import JobStatus

MAX_PAYLOAD_KEYS = 400

_SUPPORTED_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened", "closed"})
_SUPPORTED_EVENTS = frozenset({"pull_request", "push"})
_MAIN_REF = "refs/heads/main"

_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/#-]{1,255}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ACTOR_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


class PayloadError(ValueError):
    """Raised when a webhook payload is structurally invalid."""


@dataclass(frozen=True)
class EventDecision:
    accepted: bool
    detail: str
    event_type: str = ""
    action: str = ""
    repository_full_name: str = ""
    repository_url: str = ""
    pr_number: int | None = None
    branch: str = ""
    commit_sha: str = ""
    actor: str | None = None


def _get_mapping(payload: dict[str, Any], key: str, *, required: bool = True) -> dict[str, Any]:
    value = payload.get(key)
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise PayloadError(f"payload.{key} must be an object")
    return value


def _get_str(mapping: dict[str, Any], key: str, *, max_length: int) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PayloadError(f"payload.{key} must be a non-empty string")
    value = value.strip()
    if len(value) > max_length:
        raise PayloadError(f"payload.{key} is too long")
    return value


def _validate_repository(payload: dict[str, Any]) -> tuple[str, str]:
    repo = _get_mapping(payload, "repository")
    full_name = _get_str(repo, "full_name", max_length=201)
    if not _REPO_NAME_RE.fullmatch(full_name):
        raise PayloadError("payload.repository.full_name has an invalid format")

    html_url = repo.get("html_url")
    if isinstance(html_url, str) and _REPO_URL_RE.fullmatch(html_url.strip()):
        repo_url = html_url.strip()
    else:
        repo_url = f"https://github.com/{full_name}"

    # Never trust arbitrary clone URLs (git://, ssh://, attacker-controlled hosts).
    if not _REPO_URL_RE.fullmatch(repo_url):
        raise PayloadError("payload.repository.html_url has an invalid format")
    return full_name, repo_url


def _validate_actor(payload: dict[str, Any]) -> str | None:
    sender = payload.get("sender")
    if not isinstance(sender, dict):
        return None
    login = sender.get("login")
    if not isinstance(login, str):
        return None
    login = login.strip()
    if not login or not _ACTOR_RE.fullmatch(login):
        return None
    return login


def _validate_sha(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value.strip().lower()):
        raise PayloadError(f"payload.{field} must be a 40-character commit SHA")
    return value.strip().lower()


def _validate_branch_name(name: str) -> str:
    if not name or len(name) > 255 or not _BRANCH_RE.fullmatch(name):
        raise PayloadError("branch name has an invalid format")
    if ".." in name or name.startswith("/") or name.endswith("/") or "//" in name:
        raise PayloadError("branch name has an invalid format")
    return name


def _validate_pr_number(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 < value <= 10_000_000):
        raise PayloadError("payload.pull_request.number must be a positive integer")
    return value


def evaluate_github_event(event_type: str, payload: Any) -> EventDecision:
    """Validate and filter a GitHub webhook event.

    Returns an ``EventDecision``; ``accepted=False`` means the event is valid
    GitHub traffic that this service intentionally ignores.
    """
    event = (event_type or "").strip().lower()
    if not event or len(event) > 64:
        raise PayloadError("X-GitHub-Event is invalid")
    if event not in _SUPPORTED_EVENTS:
        return EventDecision(accepted=False, detail=f"event type '{event}' is not handled")

    if not isinstance(payload, dict):
        raise PayloadError("payload must be a JSON object")
    if len(payload) > MAX_PAYLOAD_KEYS:
        raise PayloadError("payload is too large")

    repository_full_name, repository_url = _validate_repository(payload)
    actor = _validate_actor(payload)

    decision = _evaluate_pull_request(payload) if event == "pull_request" else _evaluate_push(payload)

    if not decision.accepted:
        return EventDecision(
            accepted=False,
            detail=decision.detail,
            event_type=event,
            action=decision.action,
            repository_full_name=repository_full_name,
            repository_url=repository_url,
            pr_number=decision.pr_number,
            branch=decision.branch,
            commit_sha=decision.commit_sha,
            actor=actor,
        )

    return EventDecision(
        accepted=True,
        detail=decision.detail,
        event_type=event,
        action=decision.action,
        repository_full_name=repository_full_name,
        repository_url=repository_url,
        pr_number=decision.pr_number,
        branch=decision.branch,
        commit_sha=decision.commit_sha,
        actor=actor,
    )


def _evaluate_pull_request(payload: dict[str, Any]) -> EventDecision:
    action = _get_str(payload, "action", max_length=32).lower()
    if action not in _SUPPORTED_PR_ACTIONS:
        return EventDecision(accepted=False, detail=f"pull_request action '{action}' ignored")

    pr = _get_mapping(payload, "pull_request")
    pr_number = _validate_pr_number(pr.get("number"))
    base_obj = _get_mapping(pr, "base")
    head_obj = _get_mapping(pr, "head")

    base_ref = _validate_branch_name(_get_str(base_obj, "ref", max_length=255))
    head_ref = _validate_branch_name(_get_str(head_obj, "ref", max_length=255))
    head_sha = _validate_sha(head_obj.get("sha"), "pull_request.head.sha")

    merged = pr.get("merged")
    if merged is not None and not isinstance(merged, bool):
        raise PayloadError("payload.pull_request.merged must be a boolean")

    if action == "closed" and merged is not True:
        return EventDecision(
            accepted=False,
            detail="pull_request closed without merge ignored",
            action=action,
            pr_number=pr_number,
            branch=head_ref,
            commit_sha=head_sha,
        )

    # Merged PRs are assessed on the commit that landed in the base branch.
    if action == "closed" and merged is True:
        merge_commit_sha = pr.get("merge_commit_sha")
        commit_sha = head_sha
        if isinstance(merge_commit_sha, str) and _SHA_RE.fullmatch(merge_commit_sha.lower()):
            commit_sha = merge_commit_sha.lower()
        branch = base_ref
    else:
        commit_sha = head_sha
        branch = head_ref

    return EventDecision(
        accepted=True,
        detail=f"pull_request {action} accepted",
        action=action,
        pr_number=pr_number,
        branch=branch,
        commit_sha=commit_sha,
    )


def _evaluate_push(payload: dict[str, Any]) -> EventDecision:
    ref = _get_str(payload, "ref", max_length=300)
    if ref != _MAIN_REF:
        return EventDecision(
            accepted=False,
            detail="push to non-main branch ignored",
            action="push",
            branch=ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref[:255],
        )

    branch = "main"
    after = _validate_sha(payload.get("after"), "after")
    if set(after) == {"0"}:
        # Branch deletion (all-zero SHA) is not a code change to scan.
        return EventDecision(
            accepted=False,
            detail="branch deletion ignored",
            action="push",
            branch=branch,
            commit_sha=after,
        )

    commits = payload.get("commits")
    if commits is not None and not isinstance(commits, list):
        raise PayloadError("payload.commits must be a list")
    if isinstance(commits, list) and len(commits) > 1000:
        raise PayloadError("payload.commits is too large")

    return EventDecision(
        accepted=True,
        detail="push to main accepted",
        action="push",
        branch=branch,
        commit_sha=after,
    )


def event_label(event_type: str, action: str) -> str:
    """Human-readable event label used in notifications."""
    if event_type == "pull_request":
        mapping = {
            "opened": "Pull Request Opened",
            "synchronize": "Pull Request Synchronized",
            "reopened": "Pull Request Reopened",
            "closed": "Pull Request Merged",
        }
        return mapping.get(action, f"Pull Request {action}")
    if event_type == "push":
        return "Push to main"
    return f"{event_type} {action}".strip()


def build_job_values(decision: EventDecision, delivery_id: str, max_attempts: int) -> dict[str, Any]:
    """Translate an accepted decision into Job model column values."""
    if not decision.accepted:
        raise ValueError("cannot build a job from a rejected event")
    return {
        "github_delivery_id": delivery_id,
        "repository_full_name": decision.repository_full_name,
        "repository_url": decision.repository_url,
        "event_type": decision.event_type,
        "action": decision.action,
        "pr_number": decision.pr_number,
        "branch": decision.branch,
        "commit_sha": decision.commit_sha,
        "actor": decision.actor,
        "status": JobStatus.PENDING,
        "attempts": 0,
        "max_attempts": max_attempts,
    }
