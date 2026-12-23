import base64
import hashlib
import hmac
import json
import secrets
import time
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db, redis_client
from app.models import User
from app.security import hash_password_strong, verify_password_strong

bearer_scheme = HTTPBearer(auto_error=False)
SESSION_KEY_PREFIX = "rovanta:session:"
REVOKED_SESSION_PREFIX = "rovanta:revoked:"
MOBILE_SESSION_TTL_SECONDS = 90 * 24 * 60 * 60  # 90-day sliding access token
MOBILE_REFRESH_TTL_SECONDS = 3650 * 24 * 60 * 60  # 10 years (stays signed in forever until explicit Sign Out)


def session_ttl_seconds() -> int:
    return max(60, int(settings.session_timeout_seconds))


def session_ttl_for_client(is_mobile: bool = False) -> int:
    """Web uses configured idle timeout (15 min); native mobile stays signed in (30 days sliding)."""
    if is_mobile:
        return MOBILE_SESSION_TTL_SECONDS
    return session_ttl_seconds()


def hash_password(password: str) -> str:
    """Memory-hard scrypt password hashing (OWASP compliant)."""
    return hash_password_strong(password)


def verify_password(password: str, stored_hash: str | None) -> bool:
    ok, _needs_rehash = verify_password_strong(password, stored_hash)
    return ok


def verify_password_with_upgrade(password: str, stored_hash: str | None) -> tuple[bool, bool]:
    return verify_password_strong(password, stored_hash)


async def create_session_token(
    user: User,
    ttl_seconds: int | None = None,
    existing_sid: str | None = None,
    is_mobile: bool = False,
) -> tuple[str, str, int]:
    """
    Create a session-bound JWT for the active session key (`sid`).
    Web sessions enforce strict Redis TTL (15 min idle).
    Mobile sessions (`client: "mobile"`) persist across server/Redis restarts for 90 days
    until the user explicitly signs out.
    """
    ttl = ttl_seconds or session_ttl_for_client(is_mobile)
    sid = existing_sid or secrets.token_hex(16)
    exp = int(time.time()) + ttl
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "username": user.username,
        "sid": sid,
        "client": "mobile" if is_mobile else "web",
        "exp": exp,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    try:
        await redis_client.set(f"{SESSION_KEY_PREFIX}{sid}", str(user.id), ex=ttl)
    except Exception:
        pass
    return token, sid, exp


def create_mobile_refresh_token(user: User, sid: str) -> str:
    """Long-lived (10-year) mobile refresh token; valid forever until explicit Sign Out."""
    payload = {
        "sub": str(user.id),
        "sid": sid,
        "type": "refresh",
        "client": "mobile",
        "exp": int(time.time()) + MOBILE_REFRESH_TTL_SECONDS,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


async def validate_mobile_refresh_token(refresh_token: str, db: AsyncSession) -> User:
    try:
        payload = jwt.decode(refresh_token, settings.jwt_secret, algorithms=["HS256"])
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Invalid refresh token type.")
        user_id = UUID(payload["sub"])
        sid = payload.get("sid")
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token.")

    if sid:
        try:
            if await redis_client.get(f"{REVOKED_SESSION_PREFIX}{sid}"):
                raise HTTPException(status_code=401, detail="Session signed out.")
        except HTTPException:
            raise
        except Exception:
            pass

    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not user or not user.account_verified:
        raise HTTPException(status_code=401, detail="Account unavailable.")
    setattr(user, "_session_sid", sid)
    return user


async def revoke_session_sid(sid: str | None) -> None:
    if not sid:
        return
    try:
        await redis_client.delete(f"{SESSION_KEY_PREFIX}{sid}")
        # Also mark explicitly revoked so mobile JWTs stop working immediately after Sign Out
        await redis_client.set(f"{REVOKED_SESSION_PREFIX}{sid}", "1", ex=MOBILE_SESSION_TTL_SECONDS)
    except Exception:
        pass


def create_access_token(user: User, ttl_seconds: int | None = None) -> str:
    ttl = ttl_seconds or session_ttl_seconds()
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "username": user.username,
        "exp": int(time.time()) + ttl,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def generate_chat_token(user: User, ttl_seconds: int | None = None) -> str:
    """
    Matches RealtimeChatWeb.UserSocket.verify/1 in Phoenix realtime-chat:
    base64url(json claims) + "." + base64url(HMAC-SHA256(secret, "chat." + claims_part))
    """
    ttl = ttl_seconds or (session_ttl_seconds() + 60)
    claims = {
        "sub": str(user.id),
        "name": user.business_name or user.full_name,
        "username": user.username,
        "admin": bool(user.is_admin),
        "exp": int(time.time()) + ttl,
    }
    part = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode()
    sig = hmac.new(
        settings.chat_secret_key.encode("utf-8"),
        f"chat.{part}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{part}.{sig_b64}"


async def _validate_payload(token_str: str) -> tuple[UUID, str | None]:
    try:
        payload = jwt.decode(token_str, settings.jwt_secret, algorithms=["HS256"])
        user_id = UUID(payload["sub"])
        sid = payload.get("sid")
        client_type = payload.get("client", "web")
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session timed out. Please sign in again.",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
        )

    if sid:
        try:
            # Explicit Sign Out revokes both Web and Mobile tokens immediately
            if await redis_client.get(f"{REVOKED_SESSION_PREFIX}{sid}"):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Signed out. Please sign in again.",
                )
            # Only Web sessions require live Redis presence; Mobile sessions survive Render/Redis restarts!
            if client_type != "mobile":
                active_uid = await redis_client.get(f"{SESSION_KEY_PREFIX}{sid}")
                if not active_uid or active_uid != str(user_id):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Session timed out or signed out. Please sign in again.",
                    )
        except HTTPException:
            raise
        except Exception:
            # Allow JWT exp validation when Redis is temporarily unavailable
            pass

    return user_id, sid


async def get_user_from_token_str(token_str: str, db: AsyncSession) -> User:
    user_id, sid = await _validate_payload(token_str)
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if not user.account_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account verification required. Verify your email before accessing this resource.",
        )
    setattr(user, "_session_sid", sid)
    return user


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return await get_user_from_token_str(credentials.credentials, db)


async def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User | None:
    if not credentials:
        return None
    try:
        user_id, _sid = await _validate_payload(credentials.credentials)
    except HTTPException:
        return None
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    return user if user and user.account_verified else None
