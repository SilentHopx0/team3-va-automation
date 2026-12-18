# Railway Deployment Guide (Backend + PostgreSQL)

This guide deploys the FastAPI backend and its PostgreSQL database to
[Railway](https://railway.com). You need a GitHub account with access to the
repository that contains this project, and a Railway account (GitHub sign-in is
easiest).

> **What you get at the end:** a public HTTPS URL such as
> `https://team3-va-backend-production.up.railway.app` that GitHub can call and
> the physical worker can poll.

The backend container is self-contained:

- `backend/Dockerfile` installs dependencies as a non-root user.
- `backend/start.sh` runs `alembic upgrade head` and then serves the API on
  Railway's `$PORT`.
- `backend/railway.json` selects the Dockerfile builder, the start command, and
  `/health` as the health check.

---

## 1. Put the project in a GitHub repository

The backend is deployed from the `backend/` folder of this repository. You can
use one repository for the whole project (recommended) with Railway's **Root
Directory** set to `backend`.

```bash
cd team3-va-automation
git init
git add .
git commit -m "Team 3 VA automation starter"
git branch -M main
git remote add origin https://github.com/<your-org-or-user>/team3-va-automation.git
git push -u origin main
```

Before pushing, confirm that **no `.env` file is included**:

```bash
git status --short          # .env files must not appear
git check-ignore backend/.env worker/.env   # should print both paths
```

(The repository's `.gitignore` ignores `.env`, `.venv/`, `workspace/`, caches
and test databases. If `git check-ignore` prints nothing, check `.gitignore`.)

> Team 4 does **not** need access to this repository. They only configure a
> webhook on their own repository. See `GITHUB_WEBHOOK_SETUP.md`.

---

## 2. Create the Railway project

1. Go to <https://railway.com> and sign in with GitHub.
2. Click **New Project** → **Deploy from GitHub repo**.
3. Authorize Railway to read your repository if asked.
4. Select the `team3-va-automation` repository.
5. When Railway asks about the service, open the service → **Settings**:
   - **Source → Root Directory:** `backend`
   - **Build → Builder:** Dockerfile (already set by `backend/railway.json`,
     keep `railway.json` as the config file).

Railway will start a first build. It will fail health checks until the
environment variables and database exist — that is expected. Continue with the
next steps.

Alternative without a connected repo: install the Railway CLI and run
`railway init` / `railway up` from the `backend/` directory. The same
`railway.json`, `Dockerfile`, and `start.sh` apply.

---

## 3. Add PostgreSQL

1. In the project canvas, click **New** → **Database** → **Add PostgreSQL**.
2. Railway creates a database service named `Postgres` (the name may have a
   random suffix). Click it and confirm it is running.
3. Open the **backend** service → **Variables** → **New Variable** →
   **Add Reference**:
   - Variable name: `DATABASE_URL`
   - Value: reference the PostgreSQL service's `DATABASE_URL`
     (this inserts `${{Postgres.DATABASE_URL}}`; if your database service has a
     different name the reference shows that name instead).

Railway injects `DATABASE_URL` such as
`postgresql://postgres:<password>@containers-us-west-1.railway.app:5432/railway`.
The backend normalizes `postgres://`, `postgresql://` and
`postgresql+psycopg2://` URLs to the psycopg (v3) driver automatically, so no
editing is needed.

> The database is reachable over Railway's private network only; you do not
> need to expose it publicly. The backend connects using the private/internal
> hostname Railway provides in the reference.

---

## 4. Set the backend environment variables

Open the **backend** service → **Variables** and add the following.

| Variable | Required | Value |
|---|---|---|
| `WEBHOOK_SECRET` | yes | Random secret shared with Team 4 (generate below) |
| `WORKER_TOKEN` | yes | Random secret shared only with the physical worker (generate below) |
| `DATABASE_URL` | yes | Reference to the PostgreSQL `DATABASE_URL` (step 3) |
| `APP_ENV` | recommended | `production` (disables `/docs` and `/openapi.json`) |
| `LOG_LEVEL` | optional | `INFO` |
| `JOB_LEASE_SECONDS` | optional | default `1800` |
| `JOB_MAX_ATTEMPTS` | optional | default `3` |
| `JOB_RETRY_BACKOFF_SECONDS` | optional | default `60` |
| `JOB_RETRY_BACKOFF_MAX_SECONDS` | optional | default `900` |
| `WEBHOOK_MAX_BODY_BYTES` | optional | default `2097152` (2 MiB) |
| `DB_STARTUP_CHECK` | optional | default `true` |

Generate the two secrets on your own computer and keep them in a password
manager. They must be **different** values, at least 16 characters:

```bash
openssl rand -hex 32    # use for WEBHOOK_SECRET (share with Team 4)
openssl rand -hex 32    # use for WORKER_TOKEN  (share only with the worker)
```

- `WEBHOOK_SECRET` is only used to verify GitHub's `X-Hub-Signature-256`
  header. Give it to Team 4 so they can fill in the webhook form (see
  `GITHUB_WEBHOOK_SETUP.md`).
- `WORKER_TOKEN` is only used by the worker's `Authorization: Bearer` header.
  It is never given to GitHub or Team 4.

Optional: if you also want an immediate “queued” Telegram DM when the backend
accepts an event, add `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` here too. The
physical worker handles all other notifications (see `TELEGRAM_SETUP.md`).
Leave them unset if you want only the worker to notify.

Railway automatically provides `PORT`; do not set it yourself.

Click **Deploy** (or **Redeploy** if the variables changed).

---

## 5. Generate the public HTTPS domain

1. Open the **backend** service → **Settings** → **Networking**.
2. Under **Public Networking** click **Generate Domain**.
3. If asked for a target port, choose the port Railway reports for the service
   (normally `8000`; the app reads Railway's `PORT` variable).
4. Copy the generated URL, e.g.
   `https://team3-va-backend-production.up.railway.app`.

Railway terminates TLS for you; GitHub requires HTTPS and will reject a plain
HTTP Payload URL.

---

## 6. Verify the deployment

Replace the hostname below with your domain.

```bash
curl -sS https://YOUR-RAILWAY-DOMAIN.up.railway.app/health
```

Expected response (`200 OK`):

```json
{"status":"ok","database":"ok","version":"1.0.0"}
```

If you see `503` with `"status":"degraded"`, the database connection failed —
check the `DATABASE_URL` reference and the deploy logs.

Also check the root endpoint:

```bash
curl -sS https://YOUR-RAILWAY-DOMAIN.up.railway.app/
```

It returns the service name, version, environment, and the endpoint map.

In the Railway dashboard, **Deployments → View Logs** should contain lines such
as `database connection verified` and `backend started`, and the deployment
should show **Active** with a successful `/health` check.

---

## 7. Test the webhook endpoint manually

This sends a correctly signed fake `push` event to prove the signature check,
event filter and database insert all work. Run it from your machine with the
`WEBHOOK_SECRET` value you set on Railway.

```bash
export WEBHOOK_SECRET='the-value-you-set-on-railway'
export BASE_URL='https://YOUR-RAILWAY-DOMAIN.up.railway.app'

BODY='{"ref":"refs/heads/main","after":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repository":{"full_name":"team4/capstone-app","html_url":"https://github.com/team4/capstone-app"},"sender":{"login":"developer"}}'
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $NF}')"

curl -sS -X POST "$BASE_URL/webhook/github" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: push" \
  -H "X-GitHub-Delivery: manual-test-$(date +%s)" \
  -H "X-Hub-Signature-256: $SIG" \
  --data-raw "$BODY"
```

Expected (`202 Accepted`):

```json
{"status":"accepted","detail":"push to main accepted","delivery_id":"manual-test-...","job_id":"..."}
```

Re-running with the **same** `X-GitHub-Delivery` value returns
`{"status":"duplicate",...}` with `200 OK`.

Other checks:

```bash
# No signature -> 401
curl -sS -i -X POST "$BASE_URL/webhook/github" -H "X-GitHub-Event: push" \
  -H "X-GitHub-Delivery: x" --data-raw "$BODY" | head -1

# Wrong secret -> 401
# Push to a non-main branch -> 202 {"status":"ignored",...}
```

A ready-to-edit helper script is provided at `scripts/test_webhook.sh`.

After the test you created a job with commit SHA `aaaa…` for
`team4/capstone-app`. The worker can only claim it if that repository is
allow-listed when you run it. If you do not want the test job processed,
either use the real Team 4 repository/commit, or delete the test job in the
Railway PostgreSQL console, or accept that it will be reported as a failed
clone (which is harmless). See `scripts/test_webhook.sh` for a version that
uses a real branch.

---

## 8. Inspect the database (optional)

Railway's PostgreSQL service has a **Data** tab showing the `jobs`,
`job_events` and `webhook_deliveries` tables. Alternatively use `psql` with the
public database URL (Connect tab → `DATABASE_PUBLIC_URL`):

```bash
psql "$DATABASE_PUBLIC_URL" -c "select id, status, repository_full_name, event_type, attempts from jobs order by created_at desc limit 10;"
psql "$DATABASE_PUBLIC_URL" -c "select job_id, event, detail, created_at from job_events order by id desc limit 20;"
```

Never enable a public TCP proxy for the database permanently; if you use the
public URL for debugging, disable it afterwards.

---

## 9. How migrations run

`backend/start.sh` executes `alembic upgrade head` on every deploy before
uvicorn starts. The initial revision (`0001_initial`) creates:

- `jobs` — persistent queue (unique `github_delivery_id`, indexes on
  `(status, next_attempt_at)` and `created_at`);
- `job_events` — append-only job history;
- `webhook_deliveries` — delivery-id dedupe and audit log.

To run migrations manually against any database:

```bash
cd backend
DATABASE_URL="postgresql://user:pass@host:5432/dbname" ../.venv/bin/alembic upgrade head
```

To add a future schema change:

```bash
cd backend
../.venv/bin/alembic revision -m "describe change"
# edit the generated file in migrations/versions/
../.venv/bin/alembic upgrade head
```

---

## 10. Local development without Railway

Using Docker Compose (PostgreSQL + backend, built from `backend/Dockerfile`):

```bash
cd team3-va-automation
cp backend/.env.example backend/.env    # edit secrets (any >=16-char values are fine for local dev)
docker compose up --build
```

Then `curl http://localhost:8000/health` should return `status: ok`.
The backend talks to the `db` service defined in `docker-compose.yml`
(`postgresql://va:va@db:5432/va`).

Without Docker, run the backend directly with a local PostgreSQL:

```bash
cd team3-va-automation
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

cd backend
cp .env.example .env    # set DATABASE_URL to your local PostgreSQL
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

---

## 11. Updating the deployment

Push changes to the connected branch (or run `railway up` from `backend/`).
Railway rebuilds the image and reruns `start.sh` (migrations first). The
service is restarted cleanly; in-flight jobs are protected by the worker lease
(`JOB_LEASE_SECONDS`) and will be reclaimed if a worker dies.

---

## 12. Secret rotation

Rotate `WEBHOOK_SECRET` or `WORKER_TOKEN` if they were ever exposed in a chat,
screenshot, commit, or log:

1. Generate a new value: `openssl rand -hex 32`.
2. Update the variable on Railway **and** the matching place:
   - `WEBHOOK_SECRET` → Team 4's repository webhook settings (they must edit
     the webhook's Secret field; during the change GitHub deliveries will
     return 401 and be retried/redelivered later).
   - `WORKER_TOKEN` → the worker's `worker/.env` on the Team 3 machine.
3. Redeploy the backend (Railway does this automatically when a variable
   changes). Restart the worker.

Never commit real secrets, paste them into GitHub issues, or send them through
Telegram. The backend logs redact secret values and common token patterns.

---

## Troubleshooting

See `docs/TROUBLESHOOTING.md`. The most common deployment issues:

- **Health check failing / deploy never becomes active** — `DATABASE_URL` is
  missing or does not reference the PostgreSQL service.
- **`400` on every GitHub delivery** — wrong event/delivery headers from a
  manual test; GitHub itself always sends them.
- **`401` on every GitHub delivery** — Secret in GitHub does not match
  `WEBHOOK_SECRET` on Railway.
- **`500 failed to persist webhook event`** — migrations did not run or the
  database is unreachable; check deploy logs for the Alembic output.