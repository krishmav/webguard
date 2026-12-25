#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
bash scripts/setup.sh
echo "Open http://127.0.0.1:5000   (Ctrl+C to stop)"
exec .venv/bin/python run.py
