#!/usr/bin/env bash
# run.sh — Launches secscan.py using the isolated .venv virtual environment
set -euo pipefail

# Resolve script directory cleanly even when invoked via a symlink (Linux & macOS)
SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
  DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
VENV_PY="$SCRIPT_DIR/.venv/bin/python"

# Auto-run install.sh on first launch if .venv has not been set up yet
if [ ! -x "$VENV_PY" ]; then
  echo "[*] Virtual environment (.venv) not found — running ./install.sh first..."
  "$SCRIPT_DIR/install.sh"
fi

exec "$VENV_PY" "$SCRIPT_DIR/secscan.py" "$@"
