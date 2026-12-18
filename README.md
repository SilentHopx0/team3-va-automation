# Team 3 — Vulnerability Assessment Automation System

Automated source-code vulnerability screening triggered by GitHub events.

```
GitHub (Team 4 repo) --webhook--> Railway FastAPI backend (HMAC verified)
                                        |
                                        v
                               PostgreSQL job queue
                                        ^
             outbound HTTPS polling only | (no inbound ports on Team 3 machine)
                                        |
                         Physical worker (Team 3 machine)
                            |-- Semgrep (SAST)
                            |-- Gitleaks (secrets)
                            |-- Trivy (dependencies / misconfig)
                            |-- OpenVAS / Greenbone GMP (optional, internal only)
                                        |
                                        v
                          Results -> backend + personal Telegram chat
```

The worker only makes outbound HTTPS calls. It never accepts inbound connections,
never executes scripts from scanned repositories, and never receives arbitrary
OpenVAS targets from webhook payloads.

## Repository layout

```
backend/                 FastAPI webhook receiver + job queue API
  app/                   routes, HMAC verification, models, queue service
  migrations/            Alembic migration (jobs, job_events, webhook_deliveries)
  Dockerfile, start.sh   Railway build: alembic upgrade head + uvicorn
worker/                  Physical worker (runs on Team 3 machine)
  app/                   poller, repo fetcher, scanners, Telegram notifier, report
tests/                   Unit + integration tests (no real services required)
docs/                    ARCHITECTURE, RAILWAY_DEPLOYMENT, GITHUB_WEBHOOK_SETUP,
                         WORKER_SETUP, TELEGRAM_SETUP, OPENVAS_INTEGRATION,
                         TROUBLESHOOTING
scripts/test_webhook.sh  Signed test-webhook helper (curl + openssl)
docker-compose.yml       Local PostgreSQL + backend for development
```

## Quick start (local development)

```bash
docker compose up --build          # PostgreSQL + backend on http://127.0.0.1:8000
curl http://127.0.0.1:8000/health  # {"status":"ok","database":"ok",...}
```

Worker (on the Team 3 machine):

```bash
cd worker
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env               # fill in values, never commit
python -m app.main --check         # validates configuration
python -m app.main                 # polls backend and processes jobs
```

See [docs/WORKER_SETUP.md](docs/WORKER_SETUP.md) for the full worker guide.

## GitHub webhook (Team 4)

- Payload URL: `https://<railway-domain>/webhook/github`
- Content type: `application/json`
- Secret: the shared `WEBHOOK_SECRET` (sent by Team 3 out of band)
- Events: `pull_request` and `push` (main branch merges)

The backend verifies `X-Hub-Signature-256` (HMAC-SHA256, constant-time compare)
before accepting any payload. Details and Team 4 step-by-step instructions:
[docs/GITHUB_WEBHOOK_SETUP.md](docs/GITHUB_WEBHOOK_SETUP.md).

Test helper:

```bash
WEBHOOK_SECRET=... BASE_URL=https://<railway-domain> scripts/test_webhook.sh push
WEBHOOK_SECRET=... BASE_URL=https://<railway-domain> scripts/test_webhook.sh pull_request
```

## Configuration

Backend environment variables (Railway): see [docs/RAILWAY_DEPLOYMENT.md](docs/RAILWAY_DEPLOYMENT.md).
Required: `WEBHOOK_SECRET`, `WORKER_TOKEN`, `DATABASE_URL`.
Optional Telegram queue notification: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`,
`TELEGRAM_NOTIFY_ON_QUEUE`.

Worker environment variables: see `worker/.env.example` and
[docs/WORKER_SETUP.md](docs/WORKER_SETUP.md).
Required: `API_BASE_URL`, `WORKER_TOKEN`, `ALLOWED_REPOSITORIES`.

## Telegram notifications

All notifications go to **one personal private chat** (`TELEGRAM_CHAT_ID` must
be a positive numeric ID; group/supergroup IDs are rejected at startup).

Messages:

1. `New Pull Request` / `New Push` — when a GitHub event is queued (backend, optional)
2. `Scan Started` — when the worker claims the job
3. `Scan Completed` / `Scan Failed` — summary with per-check status
4. Scan report **document** (`team3-va-report-<job>-<commit>.txt`) — attached as a
   plain-text file after each completed scan

Reports contain metadata, per-check status/finding counts/summaries and
severity counts only. They intentionally exclude source code, secret values,
tokens and raw scanner output. See [docs/TELEGRAM_SETUP.md](docs/TELEGRAM_SETUP.md).

## Vulnerability scanners

| Scanner  | Purpose                         | Notes                                     |
|----------|---------------------------------|-------------------------------------------|
| Semgrep  | Static analysis (SAST)          | `ENABLE_SEMGREP`, config `p/default`      |
| Gitleaks | Secret detection                | `ENABLE_GITLEAKS`                         |
| Trivy    | Dependency + misconfig scanning | `ENABLE_TRIVY`                            |
| OpenVAS  | Network vulnerability scanning  | Optional; internal GMP only; see docs     |

If a scanner binary is missing or disabled, the check is reported as
`not_installed` / `not_configured` and the job result becomes `partial` — the
system never reports a clean pass for a tool that did not run.

OpenVAS integration is implemented but **deferred** in the current deployment
(`ENABLE_OPENVAS=false`). See [docs/OPENVAS_INTEGRATION.md](docs/OPENVAS_INTEGRATION.md).

## Testing

```bash
.venv/bin/python -m pytest            # unit + API tests, no external services
TEST_DATABASE_URL=postgresql://... .venv/bin/python -m pytest tests/test_integration.py
.venv/bin/ruff check .
```

The test suite never requires real Telegram credentials, a Railway deployment
or an OpenVAS installation.

## Documentation

- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data flow, queue semantics
- [RAILWAY_DEPLOYMENT.md](docs/RAILWAY_DEPLOYMENT.md) — deploy backend + PostgreSQL
- [GITHUB_WEBHOOK_SETUP.md](docs/GITHUB_WEBHOOK_SETUP.md) — Team 4 webhook setup
- [WORKER_SETUP.md](docs/WORKER_SETUP.md) — physical worker setup
- [TELEGRAM_SETUP.md](docs/TELEGRAM_SETUP.md) — personal Telegram notifications + report files
- [OPENVAS_INTEGRATION.md](docs/OPENVAS_INTEGRATION.md) — optional OpenVAS/GMP integration
- [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common failures and fixes

## Security boundaries

- Webhook payloads are untrusted: HMAC verified first, repository URL canonicalized
  to `https://github.com/{full_name}`, event/action filtered against an allow-list.
- Worker authentication: `Authorization: Bearer <WORKER_TOKEN>` (or `X-Worker-Token`).
- Job claiming uses an atomic conditional `UPDATE` in PostgreSQL so two workers
  cannot claim the same job.
- The worker clones only repositories listed in `ALLOWED_REPOSITORIES`, with
  shell-free `git` argument lists, an isolated `HOME`, and the repository `.git`
  directory removed before scanning.
- Secrets (`WEBHOOK_SECRET`, `WORKER_TOKEN`, `TELEGRAM_BOT_TOKEN`, `GITHUB_TOKEN`)
  are never logged and never placed in Telegram messages.
- No `.env` or secret file is committed; `.gitignore` excludes `.env*` and
  `.secrets-*`.