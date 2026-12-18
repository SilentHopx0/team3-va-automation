# Architecture — Team 3 Vulnerability Assessment Automation System

This document explains how the pieces fit together, why each choice was made,
and where the security boundaries are.

## 1. High-level diagram

```
                          GitHub.com  (Team 4 repository)
                          ┌───────────────────────────────┐
                          │  pull_request: opened,        │
                          │    synchronize, reopened,     │
                          │    closed (only if merged)    │
                          │  push: refs/heads/main only   │
                          └───────────────┬───────────────┘
                                          │ HTTPS POST
                                          │ X-Hub-Signature-256 (HMAC-SHA256)
                                          │ X-GitHub-Event / X-GitHub-Delivery
                                          ▼
        ╔══════════════════════════════════════════════════════════════════╗
        ║                Railway (public HTTPS endpoint)                   ║
        ║  ┌────────────────────────────────────────────────────────────┐  ║
        ║  │ FastAPI backend  (backend/app)                             │  ║
        ║  │  GET  /                      service info                  │  ║
        ║  │  GET  /health                DB health check               │  ║
        ║  │  POST /webhook/github        verify → filter → dedupe      │  ║
        ║  │  POST /worker/jobs/claim     auth → atomic claim           │  ║
        ║  │  POST /worker/jobs/{id}/complete  auth → store result      │  ║
        ║  │  POST /worker/jobs/{id}/fail      auth → retry or fail     │  ║
        ║  │  GET  /worker/jobs/{id}      auth → job history            │  ║
        ║  └───────────────────────────┬────────────────────────────────┘  ║
        ║                              │ SQLAlchemy + psycopg (v3)         ║
        ║  ┌───────────────────────────▼────────────────────────────────┐  ║
        ║  │ Railway PostgreSQL                                          │  ║
        ║  │  jobs (persistent queue, status, lease, attempts, result)   │  ║
        ║  │  job_events (append-only history)                           │  ║
        ║  │  webhook_deliveries (delivery-id dedupe + audit)            │  ║
        ║  └─────────────────────────────────────────────────────────────┘  ║
        ╚══════════════════════════════▲═══════════════════════════════════╝
                                       │ OUTBOUND HTTPS only (no inbound)
                                       │ Authorization: Bearer WORKER_TOKEN
                                       │ poll → claim → complete/fail
        ╔══════════════════════════════╧═══════════════════════════════════╗
        ║        Team 3 physical machine (private network, no public IP)   ║
        ║  worker/app                                                      ║
        ║   ├─ polls POST /worker/jobs/claim every WORKER_POLL_INTERVAL s  ║
        ║   ├─ git clone --depth 1 (allow-listed repo, exact commit SHA)   ║
        ║   │    └─ .git removed, checkout deleted after the job           ║
        ║   ├─ source-code scanners (subprocess, argv only, timeouts)      ║
        ║   │    ├─ Semgrep  (SAST)                                        ║
        ║   │    ├─ Gitleaks (secret scanning)                             ║
        ║   │    └─ Trivy    (dependencies & config)                       ║
        ║   ├─ OpenVAS / Greenbone GMP over localhost or Tailscale         ║
        ║   │    └─ explicitly configured, pre-authorized target only      ║
        ║   ├─ POST result to Railway  ───────────────────────────────────┐ ║
        ║   └─ personal Telegram notification (outbound HTTPS)           │ ║
        ╚════════════════════════════════════════════════════════════════╪═╝
                                                                         │
                     Telegram Bot API  ◄── sendMessage (private chat)  ──┘
```

## 2. Components

| Component | Location | Responsibility |
|---|---|---|
| Backend API | `backend/app/main.py` | Public webhook endpoint, health check, protected worker endpoints |
| Configuration | `backend/app/config.py` | Validated settings (secrets, DB URL, retry tuning) |
| Webhook security | `backend/app/security.py` | HMAC-SHA256 signature verification, worker token auth |
| Event filtering | `backend/app/github_webhook.py` | Parses payloads, decides accepted/ignored, validates fields |
| Job queue | `backend/app/job_service.py` | Dedupe, atomic claiming with leases, retries & backoff, history |
| Database model | `backend/app/models.py` | `jobs`, `job_events`, `webhook_deliveries` tables |
| Migrations | `backend/migrations/` | Alembic schema (`0001_initial`) |
| Worker loop | `worker/app/main.py` | Poll → claim → process → submit → notify, graceful shutdown |
| Worker API client | `worker/app/api_client.py` | Authenticated HTTPS calls with timeouts and retries |
| Repository fetcher | `worker/app/repo.py` | Allow-listed git fetch of an exact commit SHA, sandboxed env |
| Source scanners | `worker/app/source_scanner.py` | Semgrep / Gitleaks / Trivy wrappers with strict status reporting |
| OpenVAS | `worker/app/openvas_scanner.py` | GMP client, separated and disabled unless fully configured |
| Processor | `worker/app/processor.py` | Orchestrates fetch → scans → aggregate result, cleans up temp files |
| Telegram | `worker/app/telegram.py` | Message formatting and personal-chat delivery |
| Backend queue notifier | `backend/app/notify.py` | Optional immediate "queued" Telegram notice from Railway |

## 3. End-to-end sequence

1. **Team 4 opens / synchronizes / reopens / merges a pull request, or pushes to
   `main`.** GitHub sends an HTTPS `POST` to `https://<railway-domain>/webhook/github`
   with headers `X-GitHub-Event`, `X-GitHub-Delivery`, and `X-Hub-Signature-256`.
2. **Backend validates headers and size** (rejects missing/invalid event or
   delivery headers with 400, oversized bodies with 413).
3. **Backend verifies the signature** with HMAC-SHA256 using `WEBHOOK_SECRET`
   and a constant-time comparison. Invalid or missing signatures get 401.
4. **Backend parses and validates the JSON payload.** Only the fields needed
   for the job are extracted (repository name/URL, event, action, PR number,
   branch, commit SHA, actor login). Malformed payloads get 400.
5. **Backend filters events**:
   - `pull_request`: `opened`, `synchronize`, `reopened` are accepted;
     `closed` is accepted **only** when `merged == true`; every other action is
     ignored.
   - `push`: accepted only when `ref == "refs/heads/main"`. Other branches,
     tags, and branch deletions are ignored.
   - Any other event type is ignored.
   Ignored deliveries are still recorded (status 202 `ignored`) so there is an
   audit trail, but they never create a job.
6. **Backend records the delivery and job atomically** in PostgreSQL. The
   `github_delivery_id` is unique in both `webhook_deliveries` and `jobs`, so
   GitHub retries or duplicate deliveries receive 200 `duplicate` and create
   nothing. Accepted events create a `pending` job and a `queued` history event.
7. **Backend responds quickly** (202 `accepted` with `job_id`) and never clones,
   executes, or scans anything itself.
8. **The physical worker polls** `POST /worker/jobs/claim` over outbound HTTPS
   with `Authorization: Bearer <WORKER_TOKEN>`.
9. **Atomic claim**: the backend runs a single conditional `UPDATE ... WHERE
   status = 'pending' AND next_attempt_at <= now() ...` (or an expired lease)
   and checks `rowcount == 1`. Under PostgreSQL's row locking only one worker
   can win a job; any other concurrent claim gets `job: null`. The winning
   worker receives the job and the lease deadline (`JOB_LEASE_SECONDS`).
10. **Worker processes the job**:
    - validates the repository against `ALLOWED_REPOSITORIES`;
    - runs `git` with an argv list (no shell), protocol restrictions, isolated
      `HOME`, and `--depth 1` fetch of the exact SHA; removes `.git` after
      checkout;
    - runs enabled source scanners as subprocesses with timeouts and a clean
      environment;
    - runs the OpenVAS check if (and only if) it is fully configured with an
      explicitly authorized target;
    - aggregates an overall `result_status` (`clean`, `findings`, `partial`,
      `error`) that never claims a clean pass for tools that did not run;
    - deletes the temporary checkout and scanner artifacts.
11. **Worker sends notifications** to the personal Telegram chat when the scan
    starts, when it completes, if it fails, and when vulnerabilities are found.
12. **Worker submits the result** via `POST /worker/jobs/{id}/complete`, or
    reports a failure via `POST /worker/jobs/{id}/fail`. Temporary failures are
    requeued with exponential backoff until `JOB_MAX_ATTEMPTS`.
13. **Worker goes back to polling.** Temporary backend or network errors are
    logged and retried; the worker never exits on transient errors.

## 4. Job queue design

The queue lives entirely in PostgreSQL (`jobs` table):

| Column | Purpose |
|---|---|
| `id` | UUID job ID |
| `github_delivery_id` | Unique — duplicate-delivery protection |
| `repository_full_name`, `repository_url` | Validated repo identifiers |
| `event_type`, `action`, `pr_number`, `branch`, `commit_sha`, `actor` | Event facts (no emails or other PII) |
| `status` | `pending`, `claimed`, `completed`, `failed` |
| `attempts`, `max_attempts` | Retry accounting |
| `worker_id` | Worker that holds (or held) the job |
| `claimed_at`, `lease_expires_at` | Lease so crashed workers' jobs are reclaimed |
| `next_attempt_at` | Backoff gate for retries |
| `result_status`, `result_summary` | Final aggregated result and per-check details |
| `failure_message` | Last failure reason |
| `created_at`, `updated_at`, `completed_at` | Timestamps (UTC) |

`job_events` is an append-only history of every transition (`queued`,
`claimed`, `claimed_reclaimed_lease`, `completed`, `requeued`, `failed`).

### Claiming algorithm

`claim_next_job` selects up to five candidate IDs (`pending` jobs whose
`next_attempt_at` is due, or `claimed` jobs whose lease expired, oldest first)
and then tries a conditional update for each:

```sql
UPDATE jobs
SET status = 'claimed', worker_id = :worker, claimed_at = now(),
    lease_expires_at = now() + :lease, next_attempt_at = NULL,
    attempts = attempts + 1
WHERE id = :id
  AND (
        (status = 'pending'  AND (next_attempt_at IS NULL OR next_attempt_at <= :now))
     OR (status = 'claimed'  AND lease_expires_at IS NOT NULL AND lease_expires_at <= :now)
  )
```

If `rowcount == 1` the database has atomically transferred ownership to this
worker; it commits and returns the job. Otherwise another worker won the race
and the loop tries the next candidate. This is safe under concurrent workers
on PostgreSQL (verified by an 8-thread integration test).

### Retries and backoff

- A worker reports a temporary failure with `retryable: true`.
- If `attempts < max_attempts`, the job returns to `pending` with
  `next_attempt_at = now + min(base * 2^(attempt-1), max)` (defaults: 60 s
  base, 900 s cap).
- When attempts are exhausted (or the failure is permanent), the job becomes
  `failed` with `result_status: "error"` and the failure message.
- A worker that crashes without reporting leaves the job `claimed`; once the
  lease expires another worker reclaims it and `attempts` increments.

## 5. Security boundaries

| Boundary | Control |
|---|---|
| Internet → backend | HTTPS only (Railway domain); signature verification with constant-time compare; header validation; body size limit; payload schema validation; event filtering |
| Backend → PostgreSQL | Parameterized SQL through SQLAlchemy ORM; no string-built queries |
| Worker → backend | Separate `WORKER_TOKEN` (never the webhook secret); constant-time compare; every `/worker/*` endpoint requires it; 401 otherwise |
| Backend → Telegram (optional) | Only if configured; logs only status codes |
| Worker → GitHub | Allow-listed repositories only; no shell; command injection not possible via argv lists; `GITHUB_TOKEN` passed via environment-based git extra-header, never argv or logs; `.git` removed |
| Worker → scanned code | Repository scripts are **never executed**; scanners only read files; scanner reports are parsed as JSON; subprocesses run with clean env, no repo-controlled PATH, hard timeouts, and output caps |
| Worker → OpenVAS | GMP reachable only on localhost or Tailscale; never exposed publicly; target ID must be pre-configured and authorized; webhook payloads never influence the target; connection failures are reported as `unavailable` without failing the rest |
| Logs | Custom redaction filter scrubs secret values and token patterns (`sha256=...`, Telegram bot tokens, GitHub tokens) |
| Secrets | Environment variables only; `SecretStr` in settings; `.env` git-ignored; `.env.example` has placeholders only |

### Why the worker uses outbound-only HTTPS

The physical machine that runs OpenVAS and the scanners must not be exposed to
the internet. By having the worker initiate all connections (to Railway and to
Telegram), no inbound firewall rules, port forwards, or public IPs are needed
on Team 3's side. OpenVAS/GMP stays bound to localhost or the Tailscale
interface.

### Why webhook deliveries are recorded even when ignored

Ignored events (e.g. a PR label change, a push to a feature branch) are stored
in `webhook_deliveries` with `outcome = 'ignored'` so that GitHub's "Recent
Deliveries" can be correlated with the backend and so that a replayed delivery
ID is still recognized as a duplicate. Ignored deliveries never create a job.

## 6. Reliability behaviour

- **Backend** starts only after checking the database connection
  (`DB_STARTUP_CHECK=true`); `/health` returns 503 `degraded` if the DB becomes
  unreachable.
- **Migrations** run automatically in `start.sh` (`alembic upgrade head`) before
  uvicorn starts.
- **Worker** survives network errors, backend 5xx responses, malformed payloads,
  and scanner crashes without exiting. `SIGINT`/`SIGTERM` trigger a graceful
  shutdown after the current job.
- **Worker API client** retries connection errors and 5xx responses with
  exponential backoff; 401/403/409/404 are not retried.
- **Scanner failures are isolated**: one scanner crashing or being absent is
  recorded as its own check status and never hides the other checks' results.

## 7. Related documents

- [RAILWAY_DEPLOYMENT.md](RAILWAY_DEPLOYMENT.md) — deploy the backend + PostgreSQL
- [GITHUB_WEBHOOK_SETUP.md](GITHUB_WEBHOOK_SETUP.md) — what Team 4 must do
- [WORKER_SETUP.md](WORKER_SETUP.md) — set up the physical machine
- [TELEGRAM_SETUP.md](TELEGRAM_SETUP.md) — personal Telegram notifications
- [OPENVAS_INTEGRATION.md](OPENVAS_INTEGRATION.md) — OpenVAS/GMP configuration
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — common failures and fixes