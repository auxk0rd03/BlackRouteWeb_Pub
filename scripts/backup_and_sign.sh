#!/bin/sh
# scripts/backup_and_sign.sh — Symlink-safe SQLite hot-backup + ECDSA-P256 manifest signing
set -eu
umask 077

DB_PATH="${1:-data/blackroute_archive.db}"
BACKUP_DIR="${2:-data/backups}"

if [ -L "$DB_PATH" ]; then
    echo "Security Violation (CWE-377): Database path is a symlink." >&2
    exit 1
fi

if [ -L "$BACKUP_DIR" ]; then
    echo "Security Violation (CWE-377): Backup directory is a symlink." >&2
    exit 1
fi

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"

if [ -x "${REPO_ROOT}/.venv/bin/python" ]; then
    PY_BIN="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
else
    echo "Python 3 interpreter not found." >&2
    exit 1
fi

exec "$PY_BIN" "${SCRIPT_DIR}/backup_and_sign.py" "$DB_PATH" "$BACKUP_DIR"
