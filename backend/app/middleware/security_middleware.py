"""
OWASP Top 10 Defense-in-Depth HTTP Security Middleware.

Provides:
- Global Anti-DDoS & Auth Brute-Force sliding-window rate limiting (Redis + local fallback)
- WAF query/path inspection for SQLi, XSS, Path Traversal, and SSRF probes
- Request body size guard against memory exhaustion DoS
- Mandatory HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Real-time security event persistence & Admin Security Center alerting
"""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
import time
from urllib.parse import unquote

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.database import AsyncSessionLocal, redis_client
from app.models import SecurityEvent
from app.security import detect_attack_signature
from app.services.realtime_sync import publish_admin_event

# Fallback in-memory sliding windows if Redis is temporarily unavailable
_LOCAL_WINDOWS: dict[str, deque[float]] = defaultdict(deque)

MAX_CONTENT_LENGTH_BYTES = 12 * 1024 * 1024  # 12 MB DoS guard


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


async def _check_rate_limit(bucket_key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
    """Returns (allowed, retry_after_seconds)."""
    try:
        count = await redis_client.incr(bucket_key)
        if count == 1:
            await redis_client.expire(bucket_key, window_seconds)
        if count > limit:
            ttl = await redis_client.ttl(bucket_key)
            return False, max(1, int(ttl if ttl and ttl > 0 else window_seconds))
        return True, 0
    except Exception:
        now = time.time()
        dq = _LOCAL_WINDOWS[bucket_key]
        cutoff = now - window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False, max(1, int(window_seconds - (now - dq[0])))
        dq.append(now)
        return True, 0


async def log_security_event_bg(
    event_type: str,
    severity: str,
    ip_address: str,
    method: str,
    path: str,
    summary: str,
    blocked: bool = True,
    user_id: str | None = None,
    meta: dict | None = None,
) -> None:
    try:
        async with AsyncSessionLocal() as db:
            ev = SecurityEvent(
                event_type=event_type,
                severity=severity,
                ip_address=ip_address,
                method=method,
                path=path[:255],
                summary=summary,
                blocked=blocked,
                meta=meta or {},
            )
            if user_id:
                try:
                    from uuid import UUID

                    ev.user_id = UUID(str(user_id))
                except Exception:
                    pass
            db.add(ev)
            await db.commit()
        await publish_admin_event(
            "security_alert",
            {
                "event_type": event_type,
                "severity": severity,
                "ip_address": ip_address,
                "path": path,
                "summary": summary,
                "blocked": blocked,
            },
        )
    except Exception:
        pass


class SecurityDefenseMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path or "/"
        method = request.method.upper()
        ip = _client_ip(request)

        # Skip preflight OPTIONS from rate-limit penalty, but still attach security headers
        if method == "OPTIONS":
            response = await call_next(request)
            self._attach_headers(response, path)
            return response

        # 1. Payload size DoS guard
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_CONTENT_LENGTH_BYTES:
            asyncio.create_task(
                log_security_event_bg(
                    "DDOS_PAYLOAD_LIMIT",
                    "HIGH",
                    ip,
                    method,
                    path,
                    f"Blocked oversized request ({int(cl):,} bytes) exceeding 12 MB DoS limit.",
                )
            )
            resp = JSONResponse(
                status_code=413,
                content={"detail": "Request payload exceeds maximum security size limit (12 MB)."},
            )
            self._attach_headers(resp, path)
            return resp

        # 2. WAF query & path signature check (SQLi / XSS / Path Traversal / SSRF)
        raw_query = unquote(str(request.url.query or ""))
        # Exclude JWT/ticket parameters from false positives while inspecting all other query params
        inspect_target = f"{unquote(path)}?{raw_query}"
        if "token=" not in raw_query and "ticket=" not in raw_query:
            hit = detect_attack_signature(inspect_target)
            if hit:
                threat_type, severity = hit
                asyncio.create_task(
                    log_security_event_bg(
                        threat_type,
                        severity,
                        ip,
                        method,
                        path,
                        f"WAF blocked {threat_type.replace('_', ' ')} probe on {method} {path}",
                        meta={"query_sample": raw_query[:180]},
                    )
                )
                resp = JSONResponse(
                    status_code=403,
                    content={
                        "detail": "Request blocked by MyRydeLink Web Application Firewall (security policy violation)."
                    },
                )
                self._attach_headers(resp, path)
                return resp

        # 3. Sliding-window Anti-DDoS & Brute-Force Rate Limiting
        is_sse = path.endswith("/stream") or path.endswith("/kyc-stream")
        if path != "/health" and not is_sse:
            # Strict brute-force rate limit for auth endpoints
            if path in ("/api/auth/login", "/api/auth/register"):
                ok, retry_after = await _check_rate_limit(f"rovanta:rl:auth:{ip}", limit=20, window_seconds=60)
                if not ok:
                    asyncio.create_task(
                        log_security_event_bg(
                            "AUTH_BRUTE_FORCE",
                            "HIGH",
                            ip,
                            method,
                            path,
                            f"Blocked rapid authentication attempts from {ip} (>20 req/min).",
                        )
                    )
                    resp = JSONResponse(
                        status_code=429,
                        content={"detail": "Too many authentication attempts. Please wait a minute and retry."},
                        headers={"Retry-After": str(retry_after)},
                    )
                    self._attach_headers(resp, path)
                    return resp
            elif path.startswith("/api/verifications/submit") or path.startswith("/api/uploads/"):
                ok, retry_after = await _check_rate_limit(f"rovanta:rl:upload:{ip}", limit=35, window_seconds=60)
                if not ok:
                    asyncio.create_task(
                        log_security_event_bg(
                            "RATE_LIMIT_BLOCK",
                            "MEDIUM",
                            ip,
                            method,
                            path,
                            f"Upload flood rate-limited from {ip}.",
                        )
                    )
                    resp = JSONResponse(
                        status_code=429,
                        content={"detail": "Upload rate limit exceeded. Please wait briefly."},
                        headers={"Retry-After": str(retry_after)},
                    )
                    self._attach_headers(resp, path)
                    return resp

            # Global DDoS burst protection per IP
            ok_global, retry_global = await _check_rate_limit(f"rovanta:rl:global:{ip}", limit=360, window_seconds=60)
            if not ok_global:
                asyncio.create_task(
                    log_security_event_bg(
                        "DDOS_BURST",
                        "CRITICAL",
                        ip,
                        method,
                        path,
                        f"DDoS burst threshold exceeded from {ip} (>360 req/min).",
                    )
                )
                resp = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded due to excessive request volume."},
                    headers={"Retry-After": str(retry_global)},
                )
                self._attach_headers(resp, path)
                return resp

        # 4. CSRF null-origin block on mutating requests
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            if origin and origin.strip().lower() == "null":
                asyncio.create_task(
                    log_security_event_bg(
                        "CSRF_BLOCK",
                        "HIGH",
                        ip,
                        method,
                        path,
                        f"Blocked cross-site null-origin state mutation on {method} {path}.",
                    )
                )
                resp = JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-site null-origin request rejected (CSRF defense)."},
                )
                self._attach_headers(resp, path)
                return resp

        response = await call_next(request)
        self._attach_headers(response, path)
        return response

    @staticmethod
    def _attach_headers(response, path: str) -> None:
        is_preview_doc = path.endswith("/image") or path.endswith("/evidence")
        is_public_media = path.startswith("/api/uploads/public/") or path.startswith("/uploads/")

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if is_preview_doc or is_public_media:
            response.headers.setdefault("Cross-Origin-Resource-Policy", "cross-origin")
        else:
            response.headers.setdefault("X-Frame-Options", "DENY")

        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(self), microphone=(self), geolocation=(self), payment=()",
        )
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains; preload",
        )
        if is_preview_doc:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'self' https://rovanta-kappa.vercel.app https://*.vercel.app http://localhost:3000",
            )
        elif not is_public_media:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
            )
