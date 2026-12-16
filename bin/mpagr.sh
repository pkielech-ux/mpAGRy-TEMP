#!/bin/bash
# Uruchamia main.py w środowisku .venv.
cd "$(dirname "$0")/.." || exit 1
source .venv/bin/activate
export PYTHONUNBUFFERED=1
exec python3 main.py "$@"
