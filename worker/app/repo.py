"""Safe repository fetching for the physical worker.

Security properties:
  * Only repositories in ALLOWED_REPOSITORIES (explicit allow-list) are cloned.
  * The clone URL is rebuilt from the validated ``owner/name`` pair; payload
    URLs are never passed to git.
  * git runs without a shell, with a timeout, with an isolated HOME/config,
    with terminal prompts disabled, and with non-HTTPS transports disabled.
  * No repository script, hook, build file or submodule is ever executed.
  * Optional GITHUB_TOKEN is passed through environment-based git config so it
    never appears in the process argument list or logs.
"""

from __future__ import annotations

import base64
import contextlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .logging_config import redact_text

logger = logging.getLogger(__name__)

_REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/#-]{1,255}$")


class RepositoryError(Exception):
    """Base class for repository fetch problems."""

    retryable = False


class RepositoryNotAllowed(RepositoryError):
    """Repository is not in the configured allow-list."""


class RepositoryUnavailable(RepositoryError):
    """Temporary git/network failure; retrying may succeed."""

    retryable = True


class RepositoryNotFound(RepositoryError):
    """The requested commit/branch/repository does not exist."""


@dataclass
class Checkout:
    path: Path
    commit_sha: str


class RepositoryFetcher:
    def __init__(
        self,
        *,
        workspace: Path,
        allowed_repositories: frozenset[str],
        github_token: str | None = None,
        timeout_seconds: int = 180,
        git_binary: str = "git",
    ) -> None:
        self.workspace = workspace
        self.allowed_repositories = allowed_repositories
        self._github_token = github_token
        self.timeout_seconds = timeout_seconds
        self.git_binary = git_binary

    # ---- validation --------------------------------------------------------

    def validate_target(self, repository_full_name: str) -> tuple[str, str]:
        """Return (full_name, https_clone_url) if the repo is approved."""
        full_name = (repository_full_name or "").strip()
        if not _REPO_FULL_NAME_RE.fullmatch(full_name):
            raise RepositoryNotAllowed("repository name has an invalid format")
        if not self.allowed_repositories:
            raise RepositoryNotAllowed(
                "no repositories are approved for scanning "
                "(ALLOWED_REPOSITORIES is empty)"
            )
        if full_name.lower() not in self.allowed_repositories:
            raise RepositoryNotAllowed(
                f"repository '{full_name}' is not in ALLOWED_REPOSITORIES"
            )
        clone_url = f"https://github.com/{full_name}.git"
        return full_name, clone_url

    # ---- environment -------------------------------------------------------

    def _git_env(self, home_dir: Path) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(home_dir),
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ASKPASS": "",
            "SSH_ASKPASS": "",
        }
        if self._github_token:
            basic = base64.b64encode(
                f"x-access-token:{self._github_token}".encode()
            ).decode("ascii")
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
        return env

    def _base_git_args(self) -> list[str]:
        return [
            self.git_binary,
            "-c", "protocol.file.allow=never",
            "-c", "protocol.ext.allow=never",
            "-c", "protocol.ssh.allow=never",
            "-c", "protocol.version=2",
            "-c", "submodule.recurse=false",
            "-c", "core.hooksPath=/dev/null",
            "-c", "core.symlinks=false",
            "-c", "core.fsmonitor=false",
            "-c", "credential.helper=",
            "-c", "advice.detachedHead=false",
        ]

    def _run_git(
        self,
        args: list[str],
        *,
        home_dir: Path,
        timeout: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = self._base_git_args() + args
        try:
            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout_seconds,
                env=self._git_env(home_dir),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RepositoryUnavailable("git operation timed out") from exc
        except OSError as exc:
            raise RepositoryUnavailable(f"cannot execute git: {type(exc).__name__}") from exc

    @staticmethod
    def _tail(text: str, limit: int = 400) -> str:
        text = (text or "").strip()
        if len(text) <= limit:
            return text
        return "..." + text[-limit:]

    # ---- fetch -------------------------------------------------------------

    def fetch(self, *, repository_full_name: str, commit_sha: str, branch: str) -> Checkout:
        """Clone the approved repository into a fresh workspace directory.

        The caller owns the returned directory and must delete it afterwards.
        """
        full_name, clone_url = self.validate_target(repository_full_name)

        if not isinstance(commit_sha, str) or not _SHA_RE.fullmatch(commit_sha.lower()):
            raise RepositoryError("commit SHA has an invalid format")
        commit_sha = commit_sha.lower()

        if not isinstance(branch, str) or not _BRANCH_RE.fullmatch(branch):
            raise RepositoryError("branch name has an invalid format")
        if ".." in branch or branch.startswith("/") or branch.endswith("/"):
            raise RepositoryError("branch name has an invalid format")

        if shutil.which(self.git_binary) is None:
            raise RepositoryError("git is not installed on the worker host")

        self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):  # pragma: no cover - platform dependent
            os.chmod(self.workspace, 0o700)

        work_dir = Path(
            tempfile.mkdtemp(prefix="va-eval-", dir=str(self.workspace))
        )
        home_dir = work_dir / ".home"
        repo_dir = work_dir / "repo"
        home_dir.mkdir(mode=0o700)
        repo_dir.mkdir(mode=0o700)

        # Normal (non-bare) repository, no working tree until checkout.
        result = self._run_git(["init", "--quiet", str(repo_dir)], home_dir=home_dir)
        if result.returncode != 0:
            raise RepositoryError(
                f"git init failed: {self._tail(result.stderr)}"
            )
        result = self._run_git(
            ["-C", str(repo_dir), "remote", "add", "origin", clone_url],
            home_dir=home_dir,
        )
        if result.returncode != 0:
            raise RepositoryError(f"git remote add failed: {self._tail(result.stderr)}")

        # Prefer fetching exactly the requested commit (works for PR merge
        # commits and branch heads alike), then fall back to the branch ref.
        fetch_sha = self._run_git(
            [
                "-C", str(repo_dir),
                "fetch", "--quiet", "--depth", "1", "--no-tags",
                "origin", commit_sha,
            ],
            home_dir=home_dir,
        )
        if fetch_sha.returncode != 0:
            logger.info(
                "fetch-by-sha failed for %s; trying branch ref (reason: %s)",
                full_name,
                self._tail(fetch_sha.stderr, 120),
            )
            fetch_branch = self._run_git(
                [
                    "-C", str(repo_dir),
                    "fetch", "--quiet", "--depth", "1", "--no-tags",
                    "origin", f"refs/heads/{branch}",
                ],
                home_dir=home_dir,
            )
            if fetch_branch.returncode != 0:
                stderr = self._tail(fetch_branch.stderr, 300)
                if "couldn't find remote ref" in stderr or "not found" in stderr.lower():
                    raise RepositoryNotFound(
                        "repository, branch or commit not found (check repository "
                        "access and branch name)"
                    )
                raise RepositoryUnavailable(f"git fetch failed: {stderr}")

        checkout = self._run_git(
            ["-C", str(repo_dir), "checkout", "--quiet", "--detach", commit_sha],
            home_dir=home_dir,
        )
        if checkout.returncode != 0:
            head = self._run_git(
                ["-C", str(repo_dir), "rev-parse", "FETCH_HEAD"],
                home_dir=home_dir,
            )
            detached = self._run_git(
                ["-C", str(repo_dir), "checkout", "--quiet", "--detach", "FETCH_HEAD"],
                home_dir=home_dir,
            )
            if head.returncode != 0 or detached.returncode != 0:
                raise RepositoryNotFound(
                    "requested commit is not available in the fetched branch history"
                )

        verify = self._run_git(
            ["-C", str(repo_dir), "rev-parse", "HEAD"], home_dir=home_dir
        )
        actual = (verify.stdout or "").strip().lower()
        if verify.returncode != 0 or actual != commit_sha:
            raise RepositoryNotFound(
                "checked-out commit does not match the requested commit SHA"
            )

        # Only the working tree is needed by the scanners.
        shutil.rmtree(repo_dir / ".git", ignore_errors=True)

        logger.info(
            "checked out %s@%s for scanning", full_name, commit_sha[:12]
        )
        return Checkout(path=repo_dir, commit_sha=commit_sha)

    def _git(
        self, repo_dir: Path, args: list[str], *, home_dir: Path, allow_fail: bool
    ) -> None:
        result = self._run_git(["-C", str(repo_dir), *args], home_dir=home_dir)
        if result.returncode != 0 and not allow_fail:
            raise RepositoryError(
                f"git {' '.join(args[:1])} failed: {self._tail(result.stderr)}"
            )


def redact_stderr(text: str, secrets: tuple[str, ...] = ()) -> str:
    return redact_text(text, secrets)
