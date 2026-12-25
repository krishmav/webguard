#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
bash scripts/setup.sh
exec .venv/bin/python run_lab.py --i-understand
