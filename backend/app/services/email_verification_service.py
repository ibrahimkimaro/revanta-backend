from datetime import datetime, timezone
import hashlib
import secrets
from urllib.parse import quote
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import redis_client
from app.models import AuditLog, EmailVerificationToken, User
from app.services.email_service import email_failure_code

EMAIL_VERIFICATION_TOKEN_BYTES = 48
EMAIL_VERIFICATION_TOKEN_MAX_LENGTH = 512


def hash_email_verification_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def build_email_verification_link(raw_token: str) -> str:
    base = settings.frontend_base_url
    return f"{base}/auth/verify-email?token={quote(raw_token, safe='')}"


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


async def invalidate_active_email_tokens(
    db: AsyncSession,
    user_id: UUID,
    *,
    now: datetime | None = None,
) -> None:
    timestamp = now or datetime.now(timezone.utc)
    await db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user_id,
            EmailVerificationToken.used_at.is_(None),
        )
        .values(used_at=timestamp)
    )


async def issue_email_verification_token(
    db: AsyncSession,
    user_id: UUID,
    expires_at: datetime,
) -> str:
    """Create a single active, hashed, time-limited verification token and return the raw token once."""
    now = datetime.now(timezone.utc)
    await invalidate_active_email_tokens(db, user_id, now=now)
    raw_token = secrets.token_urlsafe(EMAIL_VERIFICATION_TOKEN_BYTES)
    expiry = _as_utc(expires_at) or now
    db.add(
        EmailVerificationToken(
            user_id=user_id,
            token_hash=hash_email_verification_token(raw_token),
            expires_at=expiry,
        )
    )
    await db.flush()
    return raw_token


async def consume_and_verify_email_token(db: AsyncSession, raw_token: str) -> User:
    """Atomically consume a single-use link token and mark the matching account verified."""
    token_value = (raw_token or "").strip()
    if not token_value or len(token_value) > EMAIL_VERIFICATION_TOKEN_MAX_LENGTH:
        raise HTTPException(status_code=400, detail="This verification link is invalid.")

    digest = hash_email_verification_token(token_value)
    now = datetime.now(timezone.utc)
    result = await db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.token_hash == digest,
            EmailVerificationToken.used_at.is_(None),
            EmailVerificationToken.expires_at > now,
        )
        .values(used_at=now)
        .returning(EmailVerificationToken.user_id)
    )
    consumed = result.first()

    if consumed is None:
        record = (
            await db.execute(
                select(EmailVerificationToken).where(EmailVerificationToken.token_hash == digest)
            )
        ).scalar_one_or_none()
        if record is not None:
            if record.used_at is not None:
                raise HTTPException(
                    status_code=409,
                    detail="This verification link has already been used. Sign in or request a new link.",
                )
            record_expiry = _as_utc(record.expires_at)
            if record_expiry is not None and record_expiry <= now:
                raise HTTPException(
                    status_code=410,
                    detail="This verification link has expired. Request a new verification email from the sign-in page.",
                )
        raise HTTPException(status_code=400, detail="This verification link is invalid.")

    user_id = consumed[0]
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=400, detail="This verification link is invalid.")

    if user.account_verified:
        await db.execute(
            update(EmailVerificationToken)
            .where(
                EmailVerificationToken.user_id == user.id,
                EmailVerificationToken.used_at.is_(None),
            )
            .values(used_at=now)
        )
        await db.commit()
        raise HTTPException(
            status_code=409,
            detail="This account is already verified. Please sign in.",
        )

    user.account_verified = True
    user.account_verification_expires_at = None
    db.add(
        AuditLog(
            actor_id=user.id,
            actor_name=user.full_name,
            action="ACCOUNT_VERIFIED",
            entity_type="user",
            entity_id=str(user.id),
            summary=f"Account verified through {user.account_verification_channel}",
            meta={"channel": user.account_verification_channel, "method": "link"},
        )
    )
    await db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    await db.commit()
    await db.refresh(user)

    try:
        await redis_client.delete(
            f"rovanta:account-verification:otp:{user.id}",
            f"rovanta:account-verification:cooldown:{user.id}",
            f"rovanta:account-verification:otp-code:{user.id}",
        )
    except Exception:
        pass
    return user


_EMAIL_FAILURE_MESSAGES = {
    "resend_not_configured": (
        "Email delivery is not configured yet. Set RESEND_API_KEY, RESEND_FROM_EMAIL and FRONTEND_URL "
        "in the backend environment, then resend this email."
    ),
    "resend_auth_failed": (
        "The email provider rejected the server credentials. Check the Resend API key configuration, then resend."
    ),
    "resend_domain_not_verified": (
        "Resend rejected the sender address because its domain is not verified. Add and verify the sending "
        "domain at resend.com/domains, set RESEND_FROM_EMAIL to an address on that verified domain, then resend."
    ),
    "resend_test_sender_restricted": (
        "Resend's test sender only delivers to the Resend account owner's email. Verify your own domain in "
        "Resend, set RESEND_FROM_EMAIL to an address on that domain, then resend."
    ),
    "resend_rate_limited": (
        "Email delivery is temporarily rate limited. Please wait a moment and resend."
    ),
    "resend_rejected": (
        "Resend rejected the email request. Check that RESEND_FROM_EMAIL uses a verified domain and that the "
        "recipient address is valid, then resend."
    ),
    "resend_delivery_failed": (
        "The email could not be delivered right now. Check your email address and try resending."
    ),
    "invalid_email_address": "Enter a valid email address, then resend the verification email.",
    "synthetic_recipient_skipped": (
        "This email domain cannot receive verification messages. Use a real email address and resend."
    ),
    # Legacy codes kept for older stored delivery outcomes.
    "smtp_disabled": (
        "Email delivery is not configured yet. Set RESEND_API_KEY, RESEND_FROM_EMAIL and FRONTEND_URL, then resend."
    ),
    "smtp_not_configured": (
        "Email delivery is not configured yet. Set RESEND_API_KEY, RESEND_FROM_EMAIL and FRONTEND_URL, then resend."
    ),
    "smtp_delivery_failed": (
        "The email could not be delivered right now. Check your email address and try resending."
    ),
}

_SMS_FAILURE_MESSAGES = {
    "sms_provider_not_configured": (
        "SMS delivery is not configured yet. Set the Africa's Talking SMS environment variables, then resend."
    ),
    "invalid_phone_number": "Enter a valid phone number in international or Tanzania format, then resend.",
    "sms_provider_request_failed": "The SMS could not be delivered right now. Please try resending in a moment.",
    "sms_provider_rejected_message": "The SMS provider rejected the message. Check the phone number and try resending.",
    "sms_provider_invalid_response": "The SMS provider returned an unexpected response. Please try resending.",
}


def delivery_failure_message(channel: str, code: str) -> str:
    if channel == "email":
        return _EMAIL_FAILURE_MESSAGES.get(code, _EMAIL_FAILURE_MESSAGES["resend_delivery_failed"])
    return _SMS_FAILURE_MESSAGES.get(code, "The SMS could not be delivered right now. Please try resending in a moment.")


def delivery_failure_detail(channel: str, error: str | None) -> tuple[str, str]:
    """Translate provider errors into a safe failure code and actionable message (never credentials)."""
    if channel == "email":
        code = email_failure_code(error) or "resend_delivery_failed"
    else:
        code = error or "sms_delivery_failed"
    return code, delivery_failure_message(channel, code)
