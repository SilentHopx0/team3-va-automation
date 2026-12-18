# GitHub Webhook Setup Guide for Team 4

This is the complete set of steps **Team 4** performs on their own GitHub
repository. Team 4 only needs:

- Admin access to their own GitHub repository (`team4/capstone-app` or
  whatever the accepted repository is).
- The **webhook URL** from Team 3:
  `https://YOUR-RAILWAY-DOMAIN.up.railway.app/webhook/github`
- The **webhook secret** from Team 3 (a random string, delivered over a secure
  channel such as your team chat DM — not in a public issue).

> Team 4 does **not** need Team 3's GitHub password, personal access token,
> SSH key, Railway account, or any credential. Adding a webhook to your own
> repository is a standard GitHub setting that only requires admin rights on
> that repository. Team 3 never logs in to Team 4's repository and never clones
> it during webhook setup.

---

## 1. Open the webhook settings

1. Go to `https://github.com/<team4-org-or-user>/<repo>`.
2. Click **Settings** (top tab; if you do not see it, ask a repository admin).
3. In the left sidebar, click **Webhooks**.
4. Click **Add webhook** (top right).

## 2. Fill in the form

| Field | Value |
|---|---|
| **Payload URL** | `https://YOUR-RAILWAY-DOMAIN.up.railway.app/webhook/github` |
| **Content type** | `application/json` |
| **Secret** | the `WEBHOOK_SECRET` string from Team 3 |
| **SSL verification** | **Enable SSL verification** (default) |

Under **Which events would you like to trigger this webhook?**:

1. Select **Let me select individual events.**
2. Tick **Pull requests**.
3. Tick **Pushes**.
4. Untick **Pings** only if you like; leaving it ticked is fine (the backend
   ignores `ping` events and only records them as ignored; it does not create
   a scan job). Keeping it ticked lets you confirm delivery immediately.
5. Make sure **Active** (the checkbox at the bottom) is ticked.
6. Click **Add webhook**.

Notes:

- **Content type must be `application/json`.** The backend verifies the
  signature over the raw JSON body; `application/x-www-form-urlencoded` would
  cause every delivery to be rejected.
- The **Payload URL must use HTTPS** with the full `/webhook/github` path and
  no trailing slash.
- The Secret must match exactly; a mismatch makes every delivery return `401`.

## 3. What triggers a scan

The backend accepts only these events (everything else is ignored, though it is
still recorded for auditing):

| GitHub event | Action / ref | Result |
|---|---|---|
| Pull request | `opened` | Scan job created |
| Pull request | `synchronize` (new pushes to the PR branch) | Scan job created |
| Pull request | `reopened` | Scan job created |
| Pull request | `closed` with **merged = true** | Scan job created (scans the merge commit) |
| Pull request | `closed` without merge | Ignored |
| Pull request | any other action (`labeled`, `edited`, `review_requested`, …) | Ignored |
| Push | `refs/heads/main` | Scan job created |
| Push | any other branch or tag | Ignored |
| Any other event (`issues`, `release`, `ping`, …) | — | Ignored |

Only the **main** branch pushes and pull-request events are scanned. Other
branches only matter once a PR targets them (the PR branch commit is scanned).

## 4. Confirm it works (Recent Deliveries)

1. In the same **Settings → Webhooks** page, click the webhook you just added.
2. Open the **Recent Deliveries** tab.
3. With **Pings** enabled, the first delivery is a `ping` event. Click it:
   - Request headers include `X-GitHub-Event: ping`,
     `X-GitHub-Delivery: <uuid>`, `X-Hub-Signature-256: sha256=...`;
   - The response should be **202** with body
     `{"status":"ignored","detail":"event type 'ping' ignored",...}`.
4. Open (or push to) a pull request in the repository. A new delivery for the
   `pull_request` event appears within seconds:
   - Response **202** with `{"status":"accepted","detail":"...","job_id":"..."}`.
5. If a delivery failed (red), click it → **Redeliver** to send it again. The
   backend deduplicates by the `X-GitHub-Delivery` header, so redelivering the
   same ID returns `200 duplicate` instead of creating a second job.
6. To see whether the job actually ran, ask Team 3 or check the personal
   Telegram notification from the Team 3 worker.

## 5. Response codes you might see

| Status | Meaning | What to do |
|---|---|---|
| `202 accepted` | Event accepted and queued | None |
| `202 ignored` | Signed delivery, but event/action/ref is not scanned | None |
| `200 duplicate` | This delivery ID was already received | None |
| `400` | Missing/invalid `X-GitHub-Event` or `X-GitHub-Delivery`, invalid JSON, or payload failed validation | Check that the webhook is configured exactly as above |
| `401` | Missing or wrong signature | Re-enter the Secret exactly as provided by Team 3 |
| `413` | Payload exceeds the backend limit | Contact Team 3 |
| `502`/`503` | Railway backend temporarily unavailable | Use **Redeliver** on the delivery |

## 6. Private repositories

- The webhook itself works identically for private repositories; GitHub still
  sends the payload to the Team 3 backend.
- For Team 3's worker to clone a **private** repository later, Team 3 will
  ask for a read-only deploy/fine-grained token scoped only to the repository
  (Contents: Read-only). Team 4 does not need to do anything now. Such a token
  is stored only in the worker machine's `.env` file and is never committed.
- Do not add Team 3 as a collaborator unless your instructor requires it; a
  fine-grained read-only token is narrower and safer.

## 7. Rotating the secret

If Team 3 tells you the webhook secret was rotated:

1. Settings → Webhooks → click the webhook → **Edit**.
2. Replace the **Secret** field with the new value.
3. **Update webhook**. Deliveries sent during the change are rejected with 401
   and can be redelivered later.

Do not paste the secret into pull-request comments, commits, screenshots, or
public channels.

## 8. Removing the webhook

Settings → Webhooks → click the webhook → **Delete webhook**. No further
events are sent after that; Team 3's queue simply stays empty.