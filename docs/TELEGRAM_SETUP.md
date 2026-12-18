# Telegram Setup (personal notifications)

All notifications go to **one private chat** belonging to Team 3. No group chats.

## 1. Bot token

Create (or reuse) a bot with @BotFather and copy the token into `worker/.env`
(`TELEGRAM_BOT_TOKEN`). Never put the token in Railway variables, code, docs or
commit history — the worker on the Team 3 machine is the primary notifier.

## 2. Personal chat ID

Message your bot once (e.g. `/start`), then read your numeric chat ID from the
bot's `getUpdates` output (or any Telegram ID helper app). It must be a
**positive** number. Group/supergroup IDs (negative) are rejected at startup by
config validation.

```dotenv
TELEGRAM_ENABLED=true
TELEGRAM_BOT_TOKEN=123456:ABC...
TELEGRAM_CHAT_ID=123456789
TELEGRAM_SEND_REPORT=true
```

## 3. Verify

```bash
cd worker
python -m app.main --check           # shows "private chat <id>"
python -m app.send_test_notification # sends one test message
```

## Notifications sent per job

| Message | When | Content |
|---------|------|---------|
| `New Pull Request` / `New Push` | Backend, immediately on acceptance (optional: set `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_NOTIFY_ON_QUEUE=true` on Railway) | repo, event, PR #, actor, branch, commit |
| `Scan Started` | Worker claims the job | repo, event, actor, commit, job id, attempt |
| `Scan Completed` | After all checks finish | per-check status lines + overall status |
| `Scan Failed` | Job permanently failed or retry scheduled | reason (no secrets) |
| Report document | After completion | `team3-va-report-<job8>-<commit8>.txt` via `sendDocument` |

Disable the report file with `TELEGRAM_SEND_REPORT=false`.

## Report file contents

Plain text only: job metadata, per-check status, finding counts, short scanner
summaries, severity counts (OpenVAS), and notes. It deliberately excludes source
code, secret values, raw scanner output, tokens and credentials.

## Privacy and safety

- Messages never contain `TELEGRAM_BOT_TOKEN`, `WORKER_TOKEN`, `WEBHOOK_SECRET`
  or GitHub tokens.
- Only one chat ID is configured; nothing is broadcast to groups.
- Telegram delivery failures are logged (HTTP status/exception type only) and
  never block job processing.
- Rotate the bot token with @BotFather if it is ever exposed, then update
  `worker/.env` and restart the worker.