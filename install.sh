#!/usr/bin/env bash
# install.sh — Sets up the local Python virtual environment (.venv) for secscan
set -euo pipefail

# Resolve directory containing install.sh (works across Linux & macOS symlinks)
SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
  DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"

echo "======================================================================"
echo "  Installing Homelab Security & CVE Scanner (secscan)"
echo "======================================================================"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] Error: 'python3' (3.9+) is required but was not found in PATH." >&2
  echo "    Install Python 3 first (e.g., 'sudo apt install python3 python3-venv' or 'brew install python')." >&2
  exit 1
fi

if ! command -v ssh >/dev/null 2>&1; then
  echo "[!] Warning: OpenSSH client ('ssh') was not found. Local scans will work, but remote SSH scans require 'openssh-client'."
fi

echo "[1/3] Creating virtual environment at $VENV_DIR ..."
if ! python3 -m venv "$VENV_DIR" 2>/dev/null; then
  echo "[!] 'python3 -m venv' failed (on Debian/Ubuntu, the 'python3-venv' package may be missing)." >&2
  if command -v apt-get >/dev/null 2>&1; then
    echo "    Try running: sudo apt-get update && sudo apt-get install -y python3-venv" >&2
  fi
  exit 1
fi

echo "[2/3] Installing Python dependencies into .venv ..."
"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
"$VENV_DIR/bin/python" -m pip install --quiet -r "$SCRIPT_DIR/requirements.txt"

echo "[3/3] Setting executable permissions ..."
chmod +x "$SCRIPT_DIR/run.sh" "$SCRIPT_DIR/secscan.py" "$SCRIPT_DIR/install.sh"

echo "----------------------------------------------------------------------"
echo "  Setup complete!"
echo "  Start a scan anytime with:"
echo "    ./run.sh"
echo "======================================================================"
