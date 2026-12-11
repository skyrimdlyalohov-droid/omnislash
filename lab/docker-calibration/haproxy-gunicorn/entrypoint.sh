#!/bin/sh
set -eu

# The relay is the lab's legacy front parser. It uses Content-Length and keeps
# one shared upstream socket; Gunicorn receives a TE-framed request and leaves
# the surplus byte in its buffer, which is the classic CL.TE disagreement.
python3 /app/relay.py --listen 0.0.0.0:19090 --upstream 127.0.0.1:19091 &
relay_pid=$!

cleanup() {
    kill "$relay_pid" 2>/dev/null || true
    wait "$relay_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

exec gunicorn \
    --bind 0.0.0.0:19091 \
    --workers 1 \
    --threads 4 \
    --keep-alive 30 \
    --timeout 30 \
    --access-logfile - \
    app:app
