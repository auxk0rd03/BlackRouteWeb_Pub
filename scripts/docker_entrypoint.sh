#!/bin/sh
# scripts/docker_entrypoint.sh — Container entrypoint supporting native TLS when cert & key are mounted
set -eu

HOST="${BLACKROUTE_BIND_HOST:-0.0.0.0}"
PORT="${BLACKROUTE_PORT:-8000}"

if [ -n "${BLACKROUTE_TLS_CERTFILE:-}" ] && [ -n "${BLACKROUTE_TLS_KEYFILE:-}" ]; then
    exec uvicorn blackroute_web:app \
        --host "$HOST" \
        --port "$PORT" \
        --ssl-certfile "$BLACKROUTE_TLS_CERTFILE" \
        --ssl-keyfile "$BLACKROUTE_TLS_KEYFILE"
fi

exec uvicorn blackroute_web:app --host "$HOST" --port "$PORT"
