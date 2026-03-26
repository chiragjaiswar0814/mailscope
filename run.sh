#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -d "${PROJECT_DIR}/.venv" ]; then
  python3 -m venv "${PROJECT_DIR}/.venv"
fi

source "${PROJECT_DIR}/.venv/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r "${PROJECT_DIR}/requirements.txt"

exec uvicorn app.main:app --host 127.0.0.1 --port 8000
