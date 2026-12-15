from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import redis_client
from app.models import AuditLog, User
from app.services.delivery_audit import mask_destination
from app.services.email_service import email_delivery_ready, send_email_async
from app.services.email_verification_service import (
    build_email_verification_link,
    delivery_failure_detail,
    delivery_failure_message,
    invalidate_active_email_tokens,
    issue_email_verification_token,
)
from app.services.sms_service import send_sms_async, sms_delivery_ready

OTP_TTL_SECONDS = 15 * 60
SUPPORT_REOPEN_WINDOW_SECONDS = 2 * 60
SUPPORT_REOPEN_INPUT_DELAY_SECONDS = 60
OTP_SEND_COOLDOWN_SECONDS = 60
OTP_MAX_ATTEMPTS = 5
VERIFICATION_WINDOW_EXPIRED_DETAIL = (
    "Your verification window expired. Contact customer support."
)

_VERIFY_OTP_SCRIPT = """
local stored_hash = redis.call('HGET', KEYS[1], 'code_hash')
if not stored_hash then return 0 end
local attempts = tonumber(redis.call('HGET', KEYS[1], 'attempts') or '0')
if attempts >= tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1])
  return -1
end
if stored_hash ~= ARGV[1] then
  attempts = redis.call('HINCRBY', KEYS[1], 'attempts', 1)
  if attempts >= tonumber(ARGV[2]) then
    redis.call('DEL', KEYS[1])
    return -1
  end
  return -2
end
redis.call('DEL', KEYS[1])
return 1
"""


@dataclass
class DeliveryOutcome:
    accepted: bool = True
    error_code: str | None = None
    delivery_error: str | None = None


def _otp_hash(user_id: UUID, code: str) -> str:
    return hmac.new(
        settings.jwt_secret.encode("utf-8"),
        f"account-verification:{user_id}:{code}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _last_delivery_key(user_id: UUID) -> str:
    return f"rovanta:account-verification:delivery:{user_id}"


def verification_destination(user: User) -> str:
    return user.email if user.account_verification_channel == "email" else user.phone or ""


def verification_live_token(email: str) -> str:
    return hmac.new(
        settings.jwt_secret.encode("utf-8"),
        f"verification-live:{email.strip().lower()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _reopen_marker_key(user_id: UUID) -> str:
    return f"rovanta:account-verification:reopened:{user_id}"


def _otp_code_key(user_id: UUID) -> str:
    return f"rovanta:account-verification:otp-code:{user_id}"


async def _store_account_otp_code(
    user_id: UUID,
    code: str,
    channel: str,
    destination: str,
    expires_at: datetime,
) -> None:
    now = datetime.now(timezone.utc)
    ttl = max(1, int((expires_at - now).total_seconds()))
    payload = json.dumps(
        {
            "code": code,
            "channel": channel,
            "recipient_masked": mask_destination(channel, destination),
            "expires_at": expires_at.isoformat(),
        }
    )
    try:
        await redis_client.set(_otp_code_key(user_id), payload, ex=ttl)
    except Exception:
        pass


async def clear_account_otp_code(user_id: UUID) -> None:
    try:
        await redis_client.delete(_otp_code_key(user_id))
    except Exception:
        pass


async def get_active_account_otp_display(user_id: UUID) -> dict | None:
    try:
        raw = await redis_client.get(_otp_code_key(user_id))
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
        expires_at = datetime.fromisoformat(data["expires_at"])
    except (KeyError, TypeError, ValueError):
        return None
    if expires_at <= datetime.now(timezone.utc):
        return None
    code = str(data.get("code") or "")
    if not code:
        return None
    return {
        "code": code,
        "channel": str(data.get("channel") or ""),
        "recipient_masked": str(data.get("recipient_masked") or ""),
        "expires_at": expires_at.isoformat(),
    }


async def get_active_account_otp_code(user: User) -> str | None:
    if user.account_verified:
        return None
    display = await get_active_account_otp_display(user.id)
    return display["code"] if display else None


def verification_channel_ready(channel: str) -> bool:
    return email_delivery_ready() if channel == "email" else sms_delivery_ready()


async def account_has_active_otp(user_id: UUID) -> bool:
    key = f"rovanta:account-verification:otp:{user_id}"
    try:
        return bool(await redis_client.exists(key))
    except Exception:
        return True


async def clear_account_verification_state(user_id: UUID) -> None:
    try:
        await redis_client.delete(
            f"rovanta:account-verification:otp:{user_id}",
            f"rovanta:account-verification:otp-code:{user_id}",
            f"rovanta:account-verification:cooldown:{user_id}",
            _reopen_marker_key(user_id),
            _last_delivery_key(user_id),
        )
    except Exception:
        pass


async def verification_reopen_state(user_id: UUID) -> dict | None:
    try:
        raw = await redis_client.get(_reopen_marker_key(user_id))
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return {
        "reopened": True,
        "reopened_at": data.get("reopened_at"),
        "input_available_at": data.get("input_available_at"),
    }


async def reopen_account_verification_window(user: User, db: AsyncSession) -> datetime:
    if user.account_verified:
        raise HTTPException(status_code=409, detail="This account is already verified.")
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=SUPPORT_REOPEN_WINDOW_SECONDS)
    user.account_verification_expires_at = expires_at
    await clear_account_verification_state(user.id)
    await invalidate_active_email_tokens(db, user.id, now=now)
    try:
        await redis_client.set(
            _reopen_marker_key(user.id),
            json.dumps(
                {
                    "reopened_at": now.isoformat(),
                    "input_available_at": (
                        now + timedelta(seconds=SUPPORT_REOPEN_INPUT_DELAY_SECONDS)
                    ).isoformat(),
                }
            ),
            ex=SUPPORT_REOPEN_WINDOW_SECONDS,
        )
    except Exception:
        pass
    return expires_at


def verification_challenge(
    user: User,
    *,
    delivery: DeliveryOutcome | None = None,
    delivery_accepted: bool | None = None,
    code_active: bool | None = None,
    reopen_state: dict | None = None,
) -> dict:
    expires_at = user.account_verification_expires_at or datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    expired = expires_at <= now
    channel = user.account_verification_channel
    destination = verification_destination(user)
    masked = mask_destination(channel, destination)

    has_code = True if code_active is None else code_active
    if delivery is not None:
        accepted = delivery.accepted
        error_code = delivery.error_code
        delivery_error = delivery.delivery_error
    elif delivery_accepted is not None:
        accepted = delivery_accepted
        error_code = None
        delivery_error = None
    else:
        accepted = has_code
        error_code = None
        delivery_error = None

    method = "email_link" if channel == "email" else "sms_otp"
    if expired:
        message = "Your account verification window expired. Contact customer support."
    elif not has_code:
        message = (
            "Your verification window is open. Request a new verification code below, "
            "then enter the 6-digit code to activate your account."
        )
    elif channel == "email":
        message = (
            f"We sent a verification link to {masked}. Click the link to verify, or enter the 6-digit code below."
            if accepted
            else "Your verification email could not be delivered yet. Review the delivery error and resend."
        )
    else:
        message = (
            f"Enter the 6-digit code sent to your {channel}."
            if accepted
            else "Your verification SMS could not be delivered yet. Review the delivery error and resend."
        )

    return {
        "verification_required": True,
        "verification_method": method,
        "email": user.email,
        "channel": channel,
        "destination_masked": masked,
        "expires_at": expires_at.isoformat(),
        "expired": expired,
        "code_active": has_code,
        "delivery_accepted": accepted,
        "delivery_error_code": error_code,
        "delivery_error": delivery_error,
        "message": message,
        "live_token": verification_live_token(user.email),
        "reopened": bool(reopen_state),
        "reopened_at": reopen_state.get("reopened_at") if reopen_state else None,
        "input_available_at": reopen_state.get("input_available_at") if reopen_state else None,
    }


async def _record_delivery_outcome(
    user_id: UUID,
    channel: str,
    *,
    accepted: bool,
    error: str | None,
    ttl_seconds: int,
) -> DeliveryOutcome:
    if accepted:
        outcome = DeliveryOutcome(accepted=True)
        payload = {"accepted": True}
    else:
        code, message = delivery_failure_detail(channel, error)
        outcome = DeliveryOutcome(accepted=False, error_code=code, delivery_error=message)
        payload = {"accepted": False, "error_code": code}
    try:
        await redis_client.set(_last_delivery_key(user_id), json.dumps(payload), ex=max(60, ttl_seconds))
    except Exception:
        pass
    return outcome


async def last_delivery_outcome(user: User) -> DeliveryOutcome | None:
    try:
        raw = await redis_client.get(_last_delivery_key(user.id))
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if data.get("accepted"):
        return DeliveryOutcome(accepted=True)
    code = str(data.get("error_code") or "smtp_delivery_failed")
    message = delivery_failure_message(user.account_verification_channel, code)
    return DeliveryOutcome(accepted=False, error_code=code, delivery_error=message)


async def issue_account_otp(
    user: User,
    *,
    support_resend: bool = False,
    reset_window: bool = False,
    channel_override: str | None = None,
    db: AsyncSession | None = None,
) -> DeliveryOutcome:
    if user.account_verified:
        raise HTTPException(status_code=409, detail="This account is already verified.")

    if channel_override is not None:
        if channel_override not in {"email", "phone"}:
            raise HTTPException(status_code=400, detail="Verification channel must be email or phone.")
        user.account_verification_channel = channel_override
    channel = user.account_verification_channel
    destination = verification_destination(user)
    if not destination:
        raise HTTPException(
            status_code=400,
            detail=f"No {channel} destination is available for this account. Add one and try again.",
        )

    now = datetime.now(timezone.utc)
    existing_expiry = user.account_verification_expires_at
    if existing_expiry and existing_expiry.tzinfo is None:
        existing_expiry = existing_expiry.replace(tzinfo=timezone.utc)
    if support_resend and not reset_window and (not existing_expiry or existing_expiry <= now):
        raise HTTPException(status_code=410, detail=VERIFICATION_WINDOW_EXPIRED_DETAIL)
    # The 15-minute verification window always starts at sign-up; resending never extends it.
    # Only an explicit customer-support reset (reset_window=True) opens a fresh 2-minute window.
    if support_resend and reset_window:
        expires_at = now + timedelta(seconds=SUPPORT_REOPEN_WINDOW_SECONDS)
        try:
            await redis_client.delete(_reopen_marker_key(user.id))
        except Exception:
            pass
    else:
        expires_at = (
            existing_expiry if existing_expiry and existing_expiry > now else now + timedelta(seconds=OTP_TTL_SECONDS)
        )
    ttl_seconds = max(1, int((expires_at - now).total_seconds()))
    window_minutes = max(1, int(round(ttl_seconds / 60)))
    window_label = f"{window_minutes} minute{'s' if window_minutes != 1 else ''}"

    cooldown_key = f"rovanta:account-verification:cooldown:{user.id}"
    if support_resend and not reset_window and not await redis_client.set(
        cooldown_key, "1", ex=OTP_SEND_COOLDOWN_SECONDS, nx=True
    ):
        raise HTTPException(
            status_code=429,
            detail="A verification code was sent recently. Please wait before sending another.",
        )

    code = f"{secrets.randbelow(1_000_000):06d}"
    key = f"rovanta:account-verification:otp:{user.id}"
    await redis_client.hset(
        key,
        mapping={"code_hash": _otp_hash(user.id, code), "attempts": "0"},
    )
    await redis_client.expire(key, ttl_seconds)
    user.account_verification_expires_at = expires_at
    await _store_account_otp_code(user.id, code, channel, destination, expires_at)

    if channel == "email":
        if db is None:
            raise RuntimeError("A database session is required to issue an email verification token.")
        raw_token = await issue_email_verification_token(db, user.id, expires_at)
        verification_link = build_email_verification_link(raw_token)
        accepted, error = await send_email_async(
            to_email=user.email,
            subject="Verify your ROVANTA email address",
            headline="Verify your email address",
            badge="Account Verification",
            body_lines=[
                f"Hi {user.full_name}, welcome to ROVANTA. Please verify your email address to activate your account.",
                f"Click the secure button below to verify your email. This link expires in {window_label} and can only be used once.",
                "If the button does not work, copy and paste the verification link shown below into your browser. Never share this link or your code with anyone.",
            ],
            details=[
                ("Verification Link", verification_link),
                ("Valid For", f"{window_label} (single-use)"),
                ("Account Email", user.email),
            ],
            cta_label="Verify My Email",
            cta_url=verification_link,
            highlight_code=code,
            highlight_label="6-Digit Verification Code (optional)",
            footer_note=(
                f"ROVANTA Mobility Tanzania · This verification link is single-use and expires in {window_label}. "
                "If you did not create this account, you can ignore this email."
            ),
            delivery_kind="email_verification",
            otp_ref=f"account:{user.id}",
        )
        return await _record_delivery_outcome(
            user.id, channel, accepted=accepted, error=error, ttl_seconds=ttl_seconds
        )

    accepted, error = await send_sms_async(
        destination,
        f"ROVANTA account verification code: {code}. Expires in {window_label}. Never share this code.",
        otp_ref=f"account:{user.id}",
    )
    return await _record_delivery_outcome(
        user.id, channel, accepted=accepted, error=error, ttl_seconds=ttl_seconds
    )


async def verify_stored_otp(key: str, expected_hash: str) -> int:
    return int(
        await redis_client.eval(
            _VERIFY_OTP_SCRIPT,
            1,
            key,
            expected_hash,
            OTP_MAX_ATTEMPTS,
        )
    )


async def account_otp_status(user: User) -> dict:
    key = f"rovanta:account-verification:otp:{user.id}"
    raw = await redis_client.hgetall(key)
    attempts = 0
    if raw:
        attempts_val = raw.get("attempts") or raw.get(b"attempts") or b"0"
        try:
            attempts = int(attempts_val)
        except (TypeError, ValueError):
            attempts = 0
    ttl = await redis_client.ttl(key)
    return {
        "active": bool(raw),
        "attempts": attempts,
        "max_attempts": OTP_MAX_ATTEMPTS,
        "ttl_seconds": int(ttl) if ttl and ttl > 0 else 0,
    }


async def verify_account_otp(
    user: User,
    code: str,
    db: AsyncSession,
) -> None:
    now = datetime.now(timezone.utc)
    expires_at = user.account_verification_expires_at
    if (
        not expires_at
        or (expires_at.replace(tzinfo=timezone.utc) if expires_at.tzinfo is None else expires_at) <= now
    ):
        raise HTTPException(status_code=410, detail=VERIFICATION_WINDOW_EXPIRED_DETAIL)

    key = f"rovanta:account-verification:otp:{user.id}"
    result = await verify_stored_otp(key, _otp_hash(user.id, code))
    if result == -1:
        user.account_verification_expires_at = now
        await clear_account_otp_code(user.id)
        await db.commit()
        raise HTTPException(
            status_code=410,
            detail="Too many incorrect codes. Contact customer support.",
        )
    if result != 1:
        raise HTTPException(status_code=400, detail="The verification code is incorrect or expired.")

    user.account_verified = True
    user.account_verification_expires_at = None
    await invalidate_active_email_tokens(db, user.id, now=now)
    await clear_account_otp_code(user.id)
    db.add(
        AuditLog(
            actor_id=user.id,
            actor_name=user.full_name,
            action="ACCOUNT_VERIFIED",
            entity_type="user",
            entity_id=str(user.id),
            summary=f"Account verified through {user.account_verification_channel}",
            meta={"channel": user.account_verification_channel, "method": "code"},
        )
    )
    await db.commit()
    try:
        await redis_client.delete(f"rovanta:account-verification:cooldown:{user.id}")
    except Exception:
        pass
