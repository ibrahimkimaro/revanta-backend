# ==============================================================================
# ROVANTA All-in-One Production Backend Dockerfile (Render Compatible)
# Runs: Nginx (on $PORT) -> FastAPI (:8000) + Elixir Phoenix Realtime Chat (:4000)
#       + Embedded Redis fallback (if external REDIS_URL is not provided)
# ==============================================================================

FROM elixir:1.17-alpine AS elixir-builder

RUN apk add --no-cache build-base git
WORKDIR /build/realtime-chat

RUN mix local.hex --force && mix local.rebar --force
COPY realtime-chat/mix.exs ./
RUN HEX_HTTP_CONCURRENCY=1 HEX_HTTP_TIMEOUT=300 mix deps.get
COPY realtime-chat/config config
COPY realtime-chat/lib lib
RUN mix compile

# ------------------------------------------------------------------------------
# Final Unified Runtime Image (Elixir 1.17 + Python 3 + Nginx + Redis)
# ------------------------------------------------------------------------------
FROM elixir:1.17-alpine

RUN apk add --no-cache \
    bash \
    curl \
    nginx \
    redis \
    python3 \
    py3-pip \
    python3-dev \
    build-base \
    libffi-dev \
    postgresql-dev \
    openssl

# Create isolated Python virtual environment for FastAPI
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MIX_ENV=dev

WORKDIR /app

# 1. Install FastAPI backend dependencies & copy source
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt
COPY backend/app /app/backend/app

# 2. Copy pre-compiled Elixir Phoenix real-time chat & WebRTC signaling service
COPY --from=elixir-builder /root/.mix /root/.mix
COPY --from=elixir-builder /root/.hex /root/.hex
COPY --from=elixir-builder /build/realtime-chat /app/realtime-chat

# 3. Copy unified Nginx router & multi-service startup script
COPY deploy/nginx-render.conf.template /etc/nginx/nginx.conf.template
COPY deploy/start-all.sh /app/start-all.sh
RUN sed -i 's/\r$//' /app/start-all.sh /etc/nginx/nginx.conf.template && \
    chmod +x /app/start-all.sh && \
    mkdir -p /app/uploads/vehicles /app/uploads/avatars /app/private_evidence /app/private_driver_docs /app/private_verifications /run/nginx

EXPOSE 10000

CMD ["/app/start-all.sh"]
