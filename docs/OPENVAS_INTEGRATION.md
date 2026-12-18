# OpenVAS Integration (optional — deferred)

The worker includes a Python-GVM based OpenVAS check, but it is **disabled in
the current deployment** (`ENABLE_OPENVAS=false`). Enable it only after the
steps below are complete.

## Security rules (non-negotiable)

- **Never expose OpenVAS / GMP / Greenbone management to the public internet.**
  Bind to localhost or an internal network only and firewall port 9390/9392.
- **Never scan arbitrary targets from webhook payloads.** The target is the
  explicitly configured `OPENVAS_TARGET_ID` only.
- A GitHub repository URL is never treated as an OpenVAS target.
- Credentials stay in `worker/.env` (mode 600) and are never logged.

## 1. Install Greenbone Community Edition

Use the official Greenbone Community containers on an internal host (same
machine as the worker or a LAN VM). Keep the GMP port internal.

## 2. Create the objects in GSA (Greenbone Security Assistant)

Create and note the UUIDs of:

1. A **target** (`OPENVAS_TARGET_ID`) pointing at the authorized host/IP only.
2. A **scan config** (`OPENVAS_SCAN_CONFIG_ID`), e.g. "Full and fast".
3. A **scanner** (`OPENVAS_SCANNER_ID`) if using a non-default scanner.

## 3. Configure the worker

Add to `worker/.env`:

```dotenv
ENABLE_OPENVAS=true
OPENVAS_HOST=127.0.0.1            # internal host only
OPENVAS_PORT=9390                 # GMP port, not exposed publicly
OPENVAS_USERNAME=admin
OPENVAS_PASSWORD=change-me
OPENVAS_TARGET_ID=<target-uuid>
OPENVAS_SCAN_CONFIG_ID=<scan-config-uuid>
OPENVAS_SCANNER_ID=<scanner-uuid>   # optional
OPENVAS_MAX_WAIT_SECONDS=3600
OPENVAS_POLL_INTERVAL=10
```

Optional: `OPENVAS_TASK_ID` to reuse an existing task instead of creating one.

## 4. Test

```bash
cd worker
python -m app.main --check   # OpenVAS should now show configured
python -m app.main --once    # after a webhook job is queued
```

The check reports `not_configured` if any required value is missing,
`unavailable` on connection/auth failure, `timeout` if the scan exceeds
`OPENVAS_MAX_WAIT_SECONDS`, and `completed`/`findings` otherwise.

## How the check behaves

- Connects via TLS GMP (`GMP(TLSConnection(host, port, ...))`), never plain HTTP
  to a public interface.
- Creates a temporary task for the configured target and scan config, starts it,
  polls until done, then requests the report and deletes the temporary task.
- An existing task (configured via `OPENVAS_TASK_ID`) is never deleted.
- Findings are summarized as severity counts only; raw XML reports are not sent
  to Telegram.
- If the service is unreachable the overall result stays `partial` — never a
  false `clean`.