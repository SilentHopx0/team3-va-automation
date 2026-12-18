#!/usr/bin/env bash
# Send a correctly signed test webhook to the Team 3 VA backend.
#
# Usage:
#   WEBHOOK_SECRET='...' BASE_URL='https://YOUR-RAILWAY-DOMAIN.up.railway.app' \
#     scripts/test_webhook.sh [push|pull_request]
#
# Optional:
#   DELIVERY_ID=my-test-1   reuse an id to verify duplicate protection
#   REPO=team4/capstone-app
#   COMMIT_SHA=<40-hex sha>
#   BRANCH=main
#   PR_NUMBER=12
set -euo pipefail

: "${WEBHOOK_SECRET:?set WEBHOOK_SECRET to the value configured on the backend}"
: "${BASE_URL:?set BASE_URL to https://YOUR-RAILWAY-DOMAIN.up.railway.app}"

EVENT="${1:-push}"
REPO="${REPO:-team4/capstone-app}"
COMMIT_SHA="${COMMIT_SHA:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
BRANCH="${BRANCH:-main}"
PR_NUMBER="${PR_NUMBER:-12}"
DELIVERY_ID="${DELIVERY_ID:-manual-test-$(date +%s)}"

if [ "$EVENT" = "pull_request" ]; then
  BODY=$(cat <<JSON
{"action":"opened","number":${PR_NUMBER},
 "pull_request":{"number":${PR_NUMBER},"merged":false,
   "head":{"ref":"feature/login","sha":"${COMMIT_SHA}"},
   "base":{"ref":"${BRANCH}"}},
 "repository":{"full_name":"${REPO}","html_url":"https://github.com/${REPO}"},
 "sender":{"login":"developer"}}
JSON
)
  GITHUB_EVENT="pull_request"
else
  BODY=$(cat <<JSON
{"ref":"refs/heads/${BRANCH}","after":"${COMMIT_SHA}",
 "repository":{"full_name":"${REPO}","html_url":"https://github.com/${REPO}"},
 "sender":{"login":"developer"}}
JSON
)
  GITHUB_EVENT="push"
fi

SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $NF}')"

echo "POST ${BASE_URL}/webhook/github  event=${GITHUB_EVENT}  delivery=${DELIVERY_ID}"
curl -sS -i -X POST "${BASE_URL}/webhook/github" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ${GITHUB_EVENT}" \
  -H "X-GitHub-Delivery: ${DELIVERY_ID}" \
  -H "X-Hub-Signature-256: ${SIG}" \
  --data-raw "${BODY}"
echo