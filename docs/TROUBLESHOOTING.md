# Troubleshooting

## Backend

**502 / health check fails on Railway**
Check deployment logs. `GET /health` must return `{"status":"ok","database":"ok"}`.
Confirm `DATABASE_URL` references `${{Postgres.DATABASE_URL}}` and the Postgres
service is online. `start.sh` runs `alembic upgrade head` before uvicorn.

**Webhook returns 401**
- `missing X-Hub-Signature-256 header` — GitHub secret not set.
- `invalid webhook signature` — `WEBHOOK_SECRET` on Railway differs from the
  secret configured in the GitHub webhook. Update both to the same value.
Signatures require exact lowercase `sha256=<64 hex>`.

**Webhook returns 200 `duplicate`**
Same `X-GitHub-Delivery` was already received; this is safe idempotency.

**Webhook returns 202 but no job / event ignored**
Only `pull_request` (opened/synchronize/reopened) and `push` to `main`/`master`
are queued. Other events/actions are acknowledged but not scanned.

## Worker

**`repository 'x/y' is not in ALLOWED_REPOSITORIES`**
Add the repo to `ALLOWED_REPOSITORIES` (comma-separated `owner/repo`) in
`worker/.env` and restart the worker. This is a permanent (non-retried) failure.

**Checks show `not_installed` and status is `partial`**
Install the scanner binaries on the worker host (`semgrep`, `gitleaks`, `trivy`)
so they are found on `PATH`, or point `*_BINARY` at their full path. The system
never reports `clean` when a tool did not run.

**Worker cannot reach backend**
Verify `API_BASE_URL` has no trailing slash and starts with `https://`.
401 from worker endpoints means `WORKER_TOKEN` on the worker differs from
Railway's `WORKER_TOKEN`.

**Private repository clone fails**
Set `GITHUB_TOKEN` (fine-grained PAT with Contents: Read) in `worker/.env`.
Never commit the token.

## Telegram

**No messages arrive**
Run `python -m app.main --check` and confirm "Telegram: configured" and a
positive personal chat ID. Message the bot once so the chat exists. Run
`python -m app.send_test_notification`. 409 from Telegram means a webhook is
set on the bot, but sendMessage/sendDocument still work.

**Report document missing**
Ensure `TELEGRAM_SEND_REPORT=true` and `notify_scan_report` ran (a completed
scan logs no warning). Check worker logs for `sendDocument` failures.

**Group chat rejected**
`TELEGRAM_CHAT_ID` must be a positive numeric private chat ID; negative group
IDs are rejected at startup by design.

## Railway

**Build failed: "Railpack failed to prepare the build"**
The service Root Directory must be `backend` (it contains the Dockerfile and
`railway.json`). Set Settings -> Source -> Root Directory to `backend`.

**Variables not applied**
After editing variables click Deploy so the new values are redeployed.

## Quick checks

```bash
curl https://<railway-domain>/health
WEBHOOK_SECRET=... BASE_URL=https://<railway-domain> scripts/test_webhook.sh push
cd worker && python -m app.main --check
python -m app.main --once
```