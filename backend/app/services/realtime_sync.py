"""
Real-time synchronization hub for Admin Panel & User KYC verification.

Uses Redis Pub/Sub for cross-worker fan-out with an automatic in-process
asyncio.Queue fallback so real-time Server-Sent Events (SSE) stay reliable
even when Redis is restarting or in single-process dev mode.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections import defaultdict
from collections.abc import AsyncGenerator
from datetime import datetime, timezone
from typing import Any

import redis.asyncio as aioredis

from app.config import settings
from app.database import redis_client

ADMIN_CHANNEL = "rovanta:rt:admin"
USER_CHANNEL_PREFIX = "rovanta:rt:user:"
VERIFICATION_CHANNEL_PREFIX = "rovanta:rt:verification:"

# In-process fallback subscribers (used when Redis Pub/Sub is unavailable or for instant local delivery)
_local_admin_queues: set[asyncio.Queue[str]] = set()
_local_user_queues: dict[str, set[asyncio.Queue[str]]] = defaultdict(set)
_local_verification_queues: dict[str, set[asyncio.Queue[str]]] = defaultdict(set)


def _verification_channel(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return f"{VERIFICATION_CHANNEL_PREFIX}{digest}"


def _encode_envelope(event: str, data: dict[str, Any]) -> str:
    return json.dumps(
        {
            "event": event,
            "data": data,
            "ts": datetime.now(timezone.utc).isoformat(),
        },
        default=str,
    )


def _format_sse(event: str, data: dict[str, Any], ts: str | None = None) -> str:
    payload = json.dumps(
        {
            "event": event,
            "data": data,
            "ts": ts or datetime.now(timezone.utc).isoformat(),
        },
        default=str,
    )
    return f"event: {event}\ndata: {payload}\n\n"


def _fanout_local(queues: set[asyncio.Queue[str]], raw_json: str) -> None:
    stale: list[asyncio.Queue[str]] = []
    for q in list(queues):
        try:
            q.put_nowait(raw_json)
        except asyncio.QueueFull:
            stale.append(q)
    for q in stale:
        queues.discard(q)


async def publish_admin_event(event: str, data: dict[str, Any]) -> None:
    """Broadcast a real-time event to all connected Admin consoles."""
    raw = _encode_envelope(event, data)
    published_via_redis = False
    try:
        await redis_client.publish(ADMIN_CHANNEL, raw)
        published_via_redis = True
    except Exception:
        published_via_redis = False

    if not published_via_redis:
        _fanout_local(_local_admin_queues, raw)


async def publish_user_event(user_id: str, event: str, data: dict[str, Any]) -> None:
    """Broadcast a real-time event to all open sessions of a specific user."""
    uid = str(user_id)
    raw = _encode_envelope(event, data)
    published_via_redis = False
    try:
        await redis_client.publish(f"{USER_CHANNEL_PREFIX}{uid}", raw)
        published_via_redis = True
    except Exception:
        published_via_redis = False

    if not published_via_redis:
        _fanout_local(_local_user_queues[uid], raw)


async def publish_verification_event(email: str, event: str, data: dict[str, Any]) -> None:
    """Broadcast a real-time verification update to an unauthenticated pending signup tab."""
    channel = _verification_channel(email)
    raw = _encode_envelope(event, data)
    published_via_redis = False
    try:
        await redis_client.publish(channel, raw)
        published_via_redis = True
    except Exception:
        published_via_redis = False

    if not published_via_redis:
        _fanout_local(_local_verification_queues[channel], raw)


async def subscribe_verification_stream(
    email: str,
    initial_payload: dict[str, Any],
) -> AsyncGenerator[str, None]:
    channel = _verification_channel(email)
    yield _format_sse("verification_state", initial_payload)
    async for frame in _stream_channel(
        channel,
        _local_verification_queues[channel],
        {"scope": "verification", "email": email.strip().lower()},
    ):
        yield frame


async def _stream_channel(
    channel_name: str,
    local_registry: set[asyncio.Queue[str]],
    initial_payload: dict[str, Any],
) -> AsyncGenerator[str, None]:
    """
    Yields SSE frames from Redis Pub/Sub (preferred) or local asyncio.Queue fallback.
    Sends a heartbeat comment every 15 seconds to keep proxies and browsers alive.
    """
    yield _format_sse("connected", initial_payload)

    redis_conn: aioredis.Redis | None = None
    pubsub = None
    using_redis = False

    try:
        redis_conn = aioredis.from_url(settings.redis_url, decode_responses=True)
        pubsub = redis_conn.pubsub()
        await pubsub.subscribe(channel_name)
        using_redis = True
    except Exception:
        using_redis = False
        if pubsub is not None:
            try:
                await pubsub.close()
            except Exception:
                pass
        if redis_conn is not None:
            try:
                await redis_conn.aclose()
            except Exception:
                pass
        pubsub = None
        redis_conn = None

    local_q: asyncio.Queue[str] | None = None
    if not using_redis:
        local_q = asyncio.Queue(maxsize=100)
        local_registry.add(local_q)

    last_ping = asyncio.get_running_loop().time()

    try:
        while True:
            raw_msg: str | None = None
            if using_redis and pubsub is not None:
                try:
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                    if msg and msg.get("type") == "message":
                        raw_msg = str(msg["data"])
                    else:
                        now_loop = asyncio.get_running_loop().time()
                        if now_loop - last_ping >= 15.0:
                            last_ping = now_loop
                            yield ": keepalive\n\n"
                        continue
                except asyncio.CancelledError:
                    raise
                except Exception:
                    # Redis dropped — fall back gracefully to local queue
                    using_redis = False
                    local_q = asyncio.Queue(maxsize=100)
                    local_registry.add(local_q)
                    yield ": fallback-local\n\n"
                    continue
            elif local_q is not None:
                try:
                    raw_msg = await asyncio.wait_for(local_q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    last_ping = asyncio.get_running_loop().time()
                    yield ": keepalive\n\n"
                    continue
                except asyncio.CancelledError:
                    raise

            if raw_msg:
                last_ping = asyncio.get_running_loop().time()
                try:
                    parsed = json.loads(raw_msg)
                    ev = str(parsed.get("event") or "sync")
                    data = parsed.get("data") if isinstance(parsed.get("data"), dict) else {}
                    ts = parsed.get("ts")
                    yield _format_sse(ev, data, ts=ts)
                except Exception:
                    yield f"event: sync\ndata: {raw_msg}\n\n"
    finally:
        if local_q is not None:
            local_registry.discard(local_q)
        if pubsub is not None:
            try:
                await pubsub.unsubscribe(channel_name)
                await pubsub.close()
            except Exception:
                pass
        if redis_conn is not None:
            try:
                await redis_conn.aclose()
            except Exception:
                pass


async def subscribe_admin_stream(admin_id: str) -> AsyncGenerator[str, None]:
    async for frame in _stream_channel(
        ADMIN_CHANNEL,
        _local_admin_queues,
        {"scope": "admin", "admin_id": str(admin_id)},
    ):
        yield frame


async def subscribe_user_stream(user_id: str) -> AsyncGenerator[str, None]:
    uid = str(user_id)
    async for frame in _stream_channel(
        f"{USER_CHANNEL_PREFIX}{uid}",
        _local_user_queues[uid],
        {"scope": "user", "user_id": uid},
    ):
        yield frame
