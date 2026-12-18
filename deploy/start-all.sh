#!/usr/bin/env bash
set -euo pipefail

PUBLIC_PORT="${PORT:-10000}"
export PYTHONUNBUFFERED=1
echo "[rovanta] Booting all-in-one backend on port ${PUBLIC_PORT}..."

# 1. Start embedded Redis automatically if external REDIS_URL is not configured
if [ -z "${REDIS_URL:-}" ]; then
  echo "[rovanta] REDIS_URL not set -> starting embedded local Redis on 127.0.0.1:6379..."
  redis-server --bind 127.0.0.1 --port 6379 --save "" --appendonly no --daemonize yes
  export REDIS_URL="redis://127.0.0.1:6379/0"
fi

# 2. Wire internal service URLs & shared chat signing secret
export REALTIME_CHAT_URL="http://127.0.0.1:4000"
export BACKEND_URL="http://127.0.0.1:8000"
export SECRET_KEY="${SECRET_KEY:-${CHAT_SECRET_KEY:-rovanta-chat-secret-change-me}}"
export CHAT_SECRET_KEY="${CHAT_SECRET_KEY:-${SECRET_KEY}}"

# 3. Render Nginx config for Render's dynamic $PORT
sed "s/__PORT__/${PUBLIC_PORT}/g" /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf

# 4. Start FastAPI backend on 127.0.0.1:8000 (with live unbuffered access logs)
echo "[rovanta] Starting FastAPI backend on 127.0.0.1:8000..."
(
  cd /app/backend
  exec /opt/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --access-log --log-level info
) &
FASTAPI_PID=$!

# 5. Start Elixir Phoenix real-time chat & WebRTC signaling on 127.0.0.1:4000 (loopback only!)
echo "[rovanta] Starting Elixir Phoenix realtime-chat on 127.0.0.1:4000..."
(
  cd /app/realtime-chat
  PORT=4000 PHOENIX_BIND_LOOPBACK=true exec mix phx.server
) &
PHOENIX_PID=$!

# 6. Wait for FastAPI to pass /health (up to 30s) so Nginx never serves a startup 502
echo "[rovanta] Waiting for FastAPI to become ready..."
for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:8000/health >/dev/null 2>&1; then
    echo "[rovanta] FastAPI is ready after ${i}s!"
    break
  fi
  sleep 1
done
echo "[rovanta] Starting Nginx router on 0.0.0.0:${PUBLIC_PORT}..."
trap 'kill -TERM "$FASTAPI_PID" "$PHOENIX_PID" 2>/dev/null || true' TERM INT

exec nginx -g "daemon off;"
