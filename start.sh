#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-8443}"
HOST="${HOST:-0.0.0.0}"
VENV_DIR="$APP_DIR/backend/.venv-linux"
CERT_FILE="$APP_DIR/certs/cert.pem"
KEY_FILE="$APP_DIR/certs/key.pem"

if [ ! -d "$VENV_DIR" ]; then
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/pip" install -q -r "$APP_DIR/backend/requirements.txt"
fi

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
  mkdir -p "$APP_DIR/certs"
  PUBLIC_IP="$(curl -s --max-time 3 https://api.ipify.org || echo "127.0.0.1")"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" \
    -out "$CERT_FILE" \
    -days 365 \
    -subj "/CN=${PUBLIC_IP}" \
    -addext "subjectAltName=IP:${PUBLIC_IP},IP:127.0.0.1,DNS:localhost"
  chmod 600 "$KEY_FILE"
fi

CPUS="$(nproc 2>/dev/null || echo 2)"
DEFAULT_WORKERS=$(( CPUS > 1 ? (CPUS < 6 ? CPUS : 6) : 2 ))
API_WORKERS="${NMON_API_WORKERS:-$DEFAULT_WORKERS}"

export NMON_ROLE="${NMON_ROLE:-api}"

cd "$APP_DIR/backend"
exec "$VENV_DIR/bin/python" -m uvicorn main:app \
  --host "$HOST" \
  --port "$PORT" \
  --workers "$API_WORKERS" \
  --ssl-keyfile "$KEY_FILE" \
  --ssl-certfile "$CERT_FILE"
