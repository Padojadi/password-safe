#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PASSWORD_SAFE_DATA="${PASSWORD_SAFE_DATA:-$HOME/.password-safe}"
export PORT="${PORT:-8787}"
export HOST="127.0.0.1"
mkdir -p "$PASSWORD_SAFE_DATA"
if ! curl -sf "http://127.0.0.1:${PORT}/api/health" >/dev/null; then
  (cd "$ROOT/backend" && PASSWORD_SAFE_DATA="$PASSWORD_SAFE_DATA" HOST="$HOST" PORT="$PORT" node src/index.js) &
  for _ in $(seq 1 40); do
    curl -sf "http://127.0.0.1:${PORT}/api/health" >/dev/null && break
    sleep 0.2
  done
fi
if command -v "$ROOT/desktop/node_modules/.bin/electron" >/dev/null; then
  exec "$ROOT/desktop/node_modules/.bin/electron" "$ROOT/desktop"
fi
if command -v google-chrome >/dev/null; then
  exec google-chrome --app="http://127.0.0.1:${PORT}" --class=password-safe --name=password-safe
fi
xdg-open "http://127.0.0.1:${PORT}"
