#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -d ".venv" ]; then
  # shellcheck disable=SC1091
  source ".venv/bin/activate"
fi

export CYBERSHOP_HOST="${CYBERSHOP_HOST:-0.0.0.0}"
export CYBERSHOP_PORT="${CYBERSHOP_PORT:-5000}"

python3 database/reset_db.py
echo "[CyberShop] Starting Gunicorn on ${CYBERSHOP_HOST}:${CYBERSHOP_PORT}..."
exec gunicorn --workers 4 --threads 4 --bind "${CYBERSHOP_HOST}:${CYBERSHOP_PORT}" backend.app:app
