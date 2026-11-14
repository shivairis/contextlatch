#!/bin/zsh
set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

if [[ ! -x "$PROJECT_DIR/venv/bin/python" ]]; then
  python3 -m venv "$PROJECT_DIR/venv"
fi

APP_PYTHON="$PROJECT_DIR/venv/bin/python"
if ! "$APP_PYTHON" -c 'import flask' >/dev/null 2>&1; then
  "$APP_PYTHON" -m pip install --upgrade pip
  "$APP_PYTHON" -m pip install --editable .
fi

echo "Starting SessionLock locally at http://127.0.0.1:5000"
echo "Keep this Terminal window open while using the app. Press Control+C to stop it."
exec "$APP_PYTHON" "$PROJECT_DIR/app.py"
