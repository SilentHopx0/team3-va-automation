# Worker Setup (Team 3 physical machine)

The worker runs on the Team 3 machine, makes **outbound HTTPS connections only**,
and polls the Railway backend for queued jobs. No inbound ports are opened.

## Prerequisites

- Python 3.12+
- `git` (used with argument lists only, never a shell)
- Optional scanner binaries on `PATH`:
  - `semgrep` — SAST ([install](https://semgrep.dev/docs/getting-started/))
  - `gitleaks` — secret scanning
  - `trivy` — dependency and misconfiguration scanning

Missing scanners do not fail the job; their checks are reported as
`not_installed` and the job result becomes `partial` (never falsely `clean`).

## 1. Install

```bash
cd worker
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## 2. Configure `worker/.env`

Copy `worker/.env.example` to `worker/.env`, set `chmod 600 worker/.env`, and
fill in:

| Variable | Required | Description |
|----------|----------|-------------|
| `API_BASE_URL` | yes | Railway backend base URL, e.g. `https://<service>.up.railway.app` |
| `WORKER_TOKEN` | yes | Shared worker token from Team 3 (same value as backend `WORKER_TOKEN`) |
| `WORKER_ID` | no | Stable worker name (defaults to hostname-random suffix) |
| `WORKER_POLL_INTERVAL` | no | Seconds between polls (default 5) |
| `WORKER_MAX_RETRIES` | no | Max attempts for retryable failures (default 5) |
| `ALLOWED_REPOSITORIES` | yes | Comma-separated `owner/repo` allow-list; jobs for other repos fail permanently |
| `REPOSITORY_WORKSPACE` | no | Temp checkout directory (default `./workspace`) |
| `GITHUB_TOKEN` | private repos only | Read-only GitHub token used as `x-access-token` when cloning |
| `TELEGRAM_ENABLED` | no | Default `true` |
| `TELEGRAM_BOT_TOKEN` | Telegram | Token from @BotFather |
| `TELEGRAM_CHAT_ID` | Telegram | Positive numeric ID of the personal chat (groups rejected) |
| `TELEGRAM_SEND_REPORT` | no | Default `true`; sends the plain-text scan report as a document |
| `ENABLE_SEMGREP` / `ENABLE_GITLEAKS` / `ENABLE_TRIVY` | no | Default `true` |
| `SEMGREP_BINARY` / `GITLEAKS_BINARY` / `TRIVY_BINARY` | no | Override binary names/paths |
| `SEMGREP_CONFIG` | no | Default `p/default` |
| `ENABLE_OPENVAS` | no | Default `true`; set `false` until OpenVAS is configured |
| `OPENVAS_*` | OpenVAS | See [OPENVAS_INTEGRATION.md](OPENVAS_INTEGRATION.md) |

Private repositories: create a GitHub fine-grained PAT with **Contents: Read**
access to the target repository, store it only in `worker/.env` as
`GITHUB_TOKEN`, never commit it. The token is passed to `git` via an
environment-provided credential helper/URL argument in-process and is never
logged.

## 3. Validate configuration

```bash
python -m app.main --check
```

Prints the worker ID, API URL, workspace, allow-listed repositories, Telegram
chat, and scanner availability. Exits non-zero if required config is missing.

## 4. Test Telegram (optional)

```bash
python -m app.send_test_notification
```

Sends one test message to the configured personal chat and prints the bot
username.

## 5. Run

```bash
python -m app.main            # poll forever
python -m app.main --once     # claim at most one job and exit (useful for smoke tests)
```

For a long-running deployment, run under `systemd` or `tmux`/`screen` from the
`worker/` directory so `worker/.env` is loaded. Example systemd unit:

```ini
[Unit]
Description=Team 3 VA worker
After=network-online.target

[Service]
WorkingDirectory=/opt/team3-va-automation/worker
ExecStart=/opt/team3-va-automation/worker/.venv/bin/python -m app.main
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

## What happens for each job

1. `POST /worker/jobs/claim` — backend atomically claims one `pending` job under
   a lease (concurrent workers cannot claim the same job).
2. `Scan Started` Telegram message.
3. Repository cloned at the exact `commit_sha` into a temp workspace (allow-list
   checked first; `.git` directory removed before scanning).
4. Enabled scanners run in subprocesses with timeouts and a clean environment.
5. `POST /worker/jobs/{id}/complete` with per-check statuses and summary.
6. Telegram summary message, then the scan report `.txt` document.

Retryable failures (network/timeout) are retried with exponential backoff up to
`WORKER_MAX_RETRIES`; permanent failures (repository not allowed, bad commit)
are marked `failed` without retry.

## Scanner result vocabulary

| Status | Meaning |
|--------|---------|
| `completed` | Scanner ran and found nothing |
| `findings` | Scanner ran and reported findings |
| `not_installed` | Binary missing on this host |
| `not_configured` | Disabled or missing required configuration (e.g. OpenVAS) |
| `unavailable` | Scanner present but failed to run (auth/connection error) |
| `timeout` | Scanner exceeded its timeout and was terminated |
| `failed` | Scanner exited with an unexpected error |
| `skipped` | Not applicable for this job |

Job `result_status`: `clean` (all ran, no findings), `findings`, `partial`
(some checks did not run or were skipped), `error`.