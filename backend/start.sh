#!/bin/sh
# Railway / container start command:
#   apply database migrations, then serve the API on $PORT.
set -eu

if [ -z "${DATABASE_URL:-}" ]; then
  echo "DATABASE_URL is not set" >&2
  exit 1
fi

echo "[start] applying database migrations"
alembic upgrade head

echo "[start] launching uvicorn on port ${PORT:-8000}"
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --proxy-headers --forwarded-allow-ips="*"