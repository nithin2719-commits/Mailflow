#!/usr/bin/env bash
# MailFlow backend — one command.
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
pip install -q -r requirements.txt
echo
echo "  Dashboard  ->  http://127.0.0.1:8000"
echo "  API docs   ->  http://127.0.0.1:8000/docs"
echo "  Scan API   ->  POST http://127.0.0.1:8000/api/v1/scan"
echo
exec uvicorn app.main:app --reload --port 8000
