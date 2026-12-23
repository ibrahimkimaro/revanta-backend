from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
import secrets
from urllib.parse import quote
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import (
    create_mobile_refresh_token,
    create_session_token,
    generate_chat_token,
    get_current_user,
    get_user_from_token_str,
    hash_password,
    revoke_session_sid,
    session_ttl_for_client,
    session_ttl_seconds,
    validate_mobile_refresh_token,
    verify_password,
    verify_password_with_upgrade,
)
from app.config import settings
from app.database import get_db, redis_client
from app.models import AuditLog, Booking, DriverProfile, Notification, OwnerPaymentProfile, Profile, User, Vehicle, VerificationDocument
from app.security import (
    has_rbac_permission,
    issue_ephemeral_ticket,
    mask_sensitive,
    sanitize_text,
    validate_ephemeral_ticket,
    validate_password_complexity,
    validate_safe_url,
)
from app.services.email_service import (
    email_delivery_ready,
    fire_and_forget_email,
    schedule_email,
    send_driver_registration_email,
    send_password_changed_email,
    send_password_reset_email,
    send_security_notification_email,
    send_welcome_email,
)
from app.services.realtime_sync import (
    publish_admin_event,
    publish_user_event,
    subscribe_user_stream,
    subscribe_verification_stream,
)
from app.schemas import (
    AuthResponse,
    AccountVerificationChallenge,
    ChangePasswordRequest,
    DeleteAccountRequest,
    LoginRequest,
    PreferencesUpdateRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    RoleActivateRequest,
    RoleSwitchRequest,
    UserPublic,
    VerifyAccountRequest,
    VerifyEmailRequest,
)
from app.services.account_verification_service import (
    account_has_active_otp,
    issue_account_otp,
    last_delivery_outcome,
    verification_challenge,
    verification_live_token,
    verification_reopen_state,
    verify_account_otp,
)
from app.services.email_verification_service import consume_and_verify_email_token
from app.services.sms_service import sms_delivery_ready

router = APIRouter(prefix="/api/auth", tags=["auth"])
REMEMBER_COOKIE_NAME = "rovanta_remember"
REMEMBER_COOKIE_PATH = "/api/auth"


def _is_mobile_client(request: Request) -> bool:
    platform = (request.headers.get("x-client-platform") or "").strip().lower()
    return platform in {"mobile", "ios", "android", "expo"}


def _remember_token_key(raw_token: str) -> str:
    return f"rovanta:remember:{hashlib.sha256(raw_token.encode('utf-8')).hexdigest()}"


async def _clear_remember_cookie(request: Request, response: Response) -> None:
    raw_token = request.cookies.get(REMEMBER_COOKIE_NAME)
    if raw_token:
        await redis_client.delete(_remember_token_key(raw_token))
    response.delete_cookie(
        REMEMBER_COOKIE_NAME,
        path=REMEMBER_COOKIE_PATH,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


async def _set_remember_cookie(
    request: Request,
    response: Response,
    user: User,
) -> None:
    await _clear_remember_cookie(request, response)
    raw_token = secrets.token_urlsafe(48)
    ttl = max(60, settings.remember_cookie_ttl_seconds)
    await redis_client.set(_remember_token_key(raw_token), str(user.id), ex=ttl)
    response.set_cookie(
        REMEMBER_COOKIE_NAME,
        raw_token,
        max_age=ttl,
        path=REMEMBER_COOKIE_PATH,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


async def _touch_remember_cookie(
    request: Request,
    response: Response,
    user: User,
) -> bool:
    raw_token = request.cookies.get(REMEMBER_COOKIE_NAME)
    if not raw_token:
        return False
    key = _remember_token_key(raw_token)
    if await redis_client.get(key) != str(user.id):
        await _clear_remember_cookie(request, response)
        return False
    ttl = max(60, settings.remember_cookie_ttl_seconds)
    await redis_client.expire(key, ttl)
    response.set_cookie(
        REMEMBER_COOKIE_NAME,
        raw_token,
        max_age=ttl,
        path=REMEMBER_COOKIE_PATH,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )
    return True


async def _optional_current_user(
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> User | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        return None
    try:
        return await get_user_from_token_str(token, db)
    except HTTPException:
        return None


async def _user_from_remember_cookie(request: Request, db: AsyncSession) -> User | None:
    raw_token = request.cookies.get(REMEMBER_COOKIE_NAME)
    if not raw_token:
        return None
    user_id = await redis_client.get(_remember_token_key(raw_token))
    if not user_id:
        return None
    try:
        parsed_id = UUID(user_id)
    except ValueError:
        return None
    return (await db.execute(select(User).where(User.id == parsed_id))).scalar_one_or_none()


def _effective_roles(user: User) -> list[str]:
    roles: list[str] = []
    for r in (user.enabled_roles or []):
        if r and r not in roles:
            roles.append(r)
    if user.account_type and user.account_type not in roles:
        roles.append(user.account_type)
    return roles


def _serialize_user_public(user: User) -> UserPublic:
    out = UserPublic.model_validate(user)
    out.enabled_roles = _effective_roles(user)
    return out


def _make_username(full_name: str, email: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", (full_name or email.split("@")[0]).lower()).strip("_")[:24]
    if not base:
        base = "member"
    return f"{base}_{secrets.token_hex(2)}"


async def _issue_verified_session(
    user: User,
    request: Request,
    response: Response,
    remember_me: bool,
) -> AuthResponse:
    is_mob = _is_mobile_client(request)
    ttl = session_ttl_for_client(is_mob)
    access_token, sid, exp = await create_session_token(user, ttl_seconds=ttl, is_mobile=is_mob)
    if remember_me:
        await _set_remember_cookie(request, response, user)
    else:
        await _clear_remember_cookie(request, response)

    schedule_email(send_welcome_email(to_email=user.email, full_name=user.full_name))
    return AuthResponse(
        access_token=access_token,
        refresh_token=create_mobile_refresh_token(user, sid) if is_mob else None,
        chat_token=generate_chat_token(user, ttl_seconds=ttl + 60),
        session_timeout_seconds=ttl,
        expires_at=exp,
        user=_serialize_user_public(user),
    )


@router.get("/verification-options")
async def account_verification_options():
    return {
        "email_available": email_delivery_ready(),
        "phone_available": sms_delivery_ready(),
    }


@router.post(
    "/register",
    response_model=AccountVerificationChallenge,
    status_code=status.HTTP_202_ACCEPTED,
)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    if payload.verification_channel == "phone" and not payload.phone:
        raise HTTPException(status_code=422, detail="A phone number is required for phone verification.")

    client_ip = request.client.host if request.client else "unknown"
    ip_key = f"rovanta:register:rate:{hashlib.sha256(client_ip.encode()).hexdigest()}"
    if not await redis_client.set(ip_key, "1", ex=60, nx=True):
        raise HTTPException(status_code=429, detail="Please wait a minute before creating another account.")

    existing = (await db.execute(select(User).where(User.email == payload.email.lower()))).scalar_one_or_none()
    if existing:
        if not existing.account_verified:
            raise HTTPException(
                status_code=409,
                detail="This account is awaiting verification. If the 15-minute window expired, contact customer support.",
            )
        raise HTTPException(status_code=400, detail="An account with this email already exists")

    now = datetime.now(timezone.utc)
    has_initial_kyc = bool(payload.tin_number and payload.tin_number.strip())
    if payload.account_type == "individual":
        # Renters are clear to browse & search verified vehicles immediately
        initial_status = "VERIFIED"
        owner_ver_status = "UNVERIFIED"
        owner_deadline = None
        driver_deadline = None
    elif payload.account_type == "business":
        # New owners start UNVERIFIED (or PENDING_REVIEW if TIN supplied) with 24-hour onboarding window
        initial_status = "PENDING_REVIEW" if has_initial_kyc else "UNVERIFIED"
        owner_ver_status = initial_status
        owner_deadline = now + timedelta(hours=24)
        driver_deadline = None
    else:
        # New Pro Drivers start UNVERIFIED with 24-hour onboarding window for licence & KYC
        initial_status = "UNVERIFIED"
        owner_ver_status = "UNVERIFIED"
        owner_deadline = None
        driver_deadline = now + timedelta(hours=24)

    user = User(
        email=payload.email.lower(),
        account_verified=False,
        account_verification_channel=payload.verification_channel,
        username=_make_username(payload.full_name, payload.email),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        phone=payload.phone,
        account_type=payload.account_type,
        enabled_roles=[payload.account_type],
        verification_status=initial_status,
        owner_verification_status=owner_ver_status,
        owner_onboarding_deadline=owner_deadline,
        driver_onboarding_deadline=driver_deadline,
        business_name=payload.business_name.strip() if payload.business_name else None,
        tin_number=payload.tin_number.strip() if payload.tin_number else None,
        kyc_submitted_at=now if has_initial_kyc else None,
        city=payload.city,
        preferred_language=payload.preferred_language,
    )
    db.add(user)
    await db.flush()
    db.add(Profile(user_id=user.id, bio=f"MyRydeLink {payload.account_type} member"))
    delivery = await issue_account_otp(user, db=db)
    await db.commit()
    await db.refresh(user)

    await publish_admin_event(
        "user_registered",
        {
            "user_id": str(user.id),
            "full_name": user.full_name,
            "email": user.email,
            "account_type": user.account_type,
            "verification_status": user.verification_status,
            "city": user.city,
        },
    )

    return verification_challenge(
        user, delivery=delivery, code_active=await account_has_active_otp(user.id)
    )


@router.post("/login", response_model=AuthResponse | AccountVerificationChallenge)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    user = (await db.execute(select(User).where(User.email == payload.email.lower()))).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    ok, needs_rehash = verify_password_with_upgrade(payload.password, user.password_hash)
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.account_verified:
        delivery = await last_delivery_outcome(user)
        return verification_challenge(
            user,
            delivery=delivery,
            code_active=await account_has_active_otp(user.id),
            reopen_state=await verification_reopen_state(user.id),
        )
    if needs_rehash:
        # Transparently upgrade legacy PBKDF2-SHA256 hash to memory-hard scrypt
        user.password_hash = hash_password(payload.password)
        await db.commit()

    is_mob = _is_mobile_client(request)
    ttl = session_ttl_for_client(is_mob)
    access_token, sid, exp = await create_session_token(user, ttl_seconds=ttl, is_mobile=is_mob)
    if payload.remember_me:
        await _set_remember_cookie(request, response, user)
    else:
        await _clear_remember_cookie(request, response)
    return AuthResponse(
        access_token=access_token,
        refresh_token=create_mobile_refresh_token(user, sid) if is_mob else None,
        chat_token=generate_chat_token(user, ttl_seconds=ttl + 60),
        session_timeout_seconds=ttl,
        expires_at=exp,
        user=_serialize_user_public(user),
    )


@router.post("/verify-account", response_model=AuthResponse)
async def verify_account(
    payload: VerifyAccountRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    user = (
        await db.execute(select(User).where(User.email == str(payload.email).lower()))
    ).scalar_one_or_none()
    if not user or user.account_verified:
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")

    await verify_account_otp(user, payload.code, db)
    return await _issue_verified_session(user, request, response, payload.remember_me)


@router.post("/verify-email", response_model=AuthResponse)
async def verify_email_link(
    payload: VerifyEmailRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    user = await consume_and_verify_email_token(db, payload.token)
    return await _issue_verified_session(user, request, response, payload.remember_me)


class ResendVerificationRequest(BaseModel):
    email: EmailStr


@router.post("/resend-verification", response_model=AccountVerificationChallenge)
async def resend_account_verification(
    payload: ResendVerificationRequest,
    db: AsyncSession = Depends(get_db),
):
    user = (
        await db.execute(select(User).where(User.email == str(payload.email).lower()))
    ).scalar_one_or_none()
    if not user or user.account_verified:
        raise HTTPException(status_code=400, detail="This account does not require verification.")
    expires_at = user.account_verification_expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if not expires_at or expires_at <= datetime.now(timezone.utc):
        raise HTTPException(
            status_code=410,
            detail="Your verification window expired. Contact customer support.",
        )
    delivery = await issue_account_otp(user, support_resend=True, db=db)
    await db.commit()
    return verification_challenge(
        user,
        delivery=delivery,
        code_active=await account_has_active_otp(user.id),
        reopen_state=await verification_reopen_state(user.id),
    )


@router.get("/verification-stream")
async def verification_realtime_stream(
    email: EmailStr,
    token: str | None = Query(default=None, min_length=16),
    db: AsyncSession = Depends(get_db),
):
    """Live stream for unauthenticated signup verification screens (unsuspend/code events)."""
    normalized = str(email).strip().lower()
    if token and not hmac.compare_digest(token, verification_live_token(normalized)):
        raise HTTPException(status_code=403, detail="Invalid verification stream token.")
    user = (await db.execute(select(User).where(User.email == normalized))).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Verification session not found.")
    if user.account_verified:
        raise HTTPException(status_code=409, detail="This account is already verified.")
    snapshot = verification_challenge(
        user,
        delivery=await last_delivery_outcome(user),
        code_active=await account_has_active_otp(user.id),
        reopen_state=await verification_reopen_state(user.id),
    )
    return StreamingResponse(
        subscribe_verification_stream(normalized, snapshot),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class RealtimeTicketRequest(BaseModel):
    scope: str = Field(pattern="^(admin_stream|user_stream|support_stream|doc_image)$")
    resource_id: str | None = None


@router.post("/realtime-ticket")
async def create_realtime_ticket(
    payload: RealtimeTicketRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Issue a short-lived, scoped ephemeral ticket so browsers connect to SSE streams and
    protected KYC document images WITHOUT placing long-lived JWTs in URL query strings.
    """
    if payload.scope == "admin_stream" and not (
        current_user.is_admin or has_rbac_permission(current_user, "admin:overview")
    ):
        raise HTTPException(status_code=403, detail="Admin privileges required for admin stream ticket")
    if payload.scope == "support_stream" and not (
        current_user.is_admin or has_rbac_permission(current_user, "support:portal")
    ):
        raise HTTPException(status_code=403, detail="Support agent privileges required")

    ttl = 180 if payload.scope == "doc_image" else 90
    return await issue_ephemeral_ticket(
        user_id=str(current_user.id),
        scope=payload.scope,
        resource_id=payload.resource_id,
        ttl_seconds=ttl,
        single_use=False,
    )


@router.post("/refresh", response_model=AuthResponse)
async def refresh_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(_optional_current_user),
):
    """Refresh active sessions, restoring remembered sessions from a rotating HTTP-only cookie."""
    remembered_user = False
    if current_user is None:
        current_user = await _user_from_remember_cookie(request, db)
        remembered_user = current_user is not None
    elif request.cookies.get(REMEMBER_COOKIE_NAME):
        stored_user_id = await redis_client.get(
            _remember_token_key(request.cookies[REMEMBER_COOKIE_NAME])
        )
        remembered_user = stored_user_id == str(current_user.id)
    if current_user is None:
        raw_refresh = request.headers.get("x-refresh-token")
        if not raw_refresh:
            try:
                body_json = await request.json()
                if isinstance(body_json, dict):
                    raw_refresh = body_json.get("refresh_token")
            except Exception:
                raw_refresh = None
        if raw_refresh:
            current_user = await validate_mobile_refresh_token(str(raw_refresh), db)
    if current_user is None or not current_user.account_verified:
        await _clear_remember_cookie(request, response)
        raise HTTPException(status_code=401, detail="A valid remembered session is not available.")

    existing_sid = getattr(current_user, "_session_sid", None)
    is_mob = _is_mobile_client(request)
    ttl = session_ttl_for_client(is_mob)
    access_token, sid, exp = await create_session_token(
        current_user,
        ttl_seconds=ttl,
        existing_sid=existing_sid,
        is_mobile=is_mob,
    )
    if remembered_user:
        await _touch_remember_cookie(request, response, current_user)
    return AuthResponse(
        access_token=access_token,
        refresh_token=create_mobile_refresh_token(current_user, sid) if is_mob else None,
        chat_token=generate_chat_token(current_user, ttl_seconds=ttl + 60),
        session_timeout_seconds=ttl,
        expires_at=exp,
        user=_serialize_user_public(current_user),
    )


@router.post("/logout")
async def logout_session(
    request: Request,
    response: Response,
    current_user: User | None = Depends(_optional_current_user),
):
    """Immediately revoke server-side Redis session so cached tokens stop working."""
    if current_user:
        await revoke_session_sid(getattr(current_user, "_session_sid", None))
    await _clear_remember_cookie(request, response)
    return {"status": "signed_out"}


@router.get("/me", response_model=UserPublic)
async def me(current_user: User = Depends(get_current_user)):
    return _serialize_user_public(current_user)


@router.patch("/profile", response_model=UserPublic)
async def update_profile(
    payload: ProfileUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    old_email = current_user.email
    email_changed = False
    prev_nida = (current_user.nida_or_passport or "").strip()
    prev_licence = (current_user.driving_licence_no or "").strip()
    prev_tin = (current_user.tin_number or "").strip()

    if payload.email is not None:
        new_email = payload.email.strip().lower()
        if new_email and new_email != current_user.email.lower():
            clash = (
                await db.execute(select(User).where(User.email == new_email, User.id != current_user.id))
            ).scalar_one_or_none()
            if clash:
                raise HTTPException(status_code=409, detail="That email address is already registered to another account")
            current_user.email = new_email
            email_changed = True

    if payload.avatar_url is not None and payload.avatar_url.strip():
        safe_ok, safe_err = validate_safe_url(payload.avatar_url, allow_relative=True)
        if not safe_ok:
            raise HTTPException(status_code=400, detail=safe_err or "Invalid avatar URL")

    for field in (
        "full_name",
        "phone",
        "city",
        "avatar_url",
        "emergency_contact_name",
        "emergency_contact_phone",
        "date_of_birth",
        "residential_address",
        "business_name",
        "tin_number",
        "nida_or_passport",
        "driving_licence_no",
        "preferred_language",
    ):
        val = getattr(payload, field)
        if val is not None:
            if isinstance(val, str):
                cleaned_val = val.strip() if field == "avatar_url" else (sanitize_text(val) or "")
                setattr(current_user, field, cleaned_val)
            else:
                setattr(current_user, field, val)

    new_nida = (current_user.nida_or_passport or "").strip()
    new_licence = (current_user.driving_licence_no or "").strip()
    new_tin = (current_user.tin_number or "").strip()

    submitted_fields: list[str] = []
    if new_nida and new_nida != prev_nida:
        submitted_fields.append("NIDA / Passport")
    if new_licence and new_licence != prev_licence:
        submitted_fields.append("Driving Licence")
    if new_tin and new_tin != prev_tin:
        submitted_fields.append("TRA TIN")

    # Also treat re-submission if user already had NIDA/licence while UNVERIFIED/REJECTED/EXPIRED
    has_any_kyc_doc = bool(new_nida or new_licence or new_tin)
    needs_admin_verification = (
        not current_user.is_admin
        and (
            bool(submitted_fields)
            or (
                has_any_kyc_doc
                and current_user.verification_status in ("UNVERIFIED", "REJECTED", "EXPIRED")
            )
        )
    )

    now = datetime.now(timezone.utc)
    if needs_admin_verification:
        current_user.verification_status = "PENDING_REVIEW"
        if "business" in _effective_roles(current_user) and current_user.owner_verification_status != "VERIFIED":
            current_user.owner_verification_status = "PENDING_REVIEW"
        current_user.kyc_submitted_at = now
        current_user.kyc_review_note = None

        # Keep verification_documents in sync for NIDA & Driving Licence submenus
        for dtype, doc_num in (("nida", new_nida), ("driving_licence", new_licence)):
            if not doc_num:
                continue
            existing_doc = (
                await db.execute(
                    select(VerificationDocument).where(
                        VerificationDocument.user_id == current_user.id,
                        VerificationDocument.doc_type == dtype,
                        VerificationDocument.vehicle_id.is_(None),
                    )
                )
            ).scalar_one_or_none()
            if existing_doc:
                if existing_doc.document_number != doc_num or existing_doc.status != "VERIFIED":
                    existing_doc.document_number = doc_num
                    existing_doc.status = "PENDING_REVIEW"
                    existing_doc.admin_note = None
                    existing_doc.submitted_at = now
                    existing_doc.updated_at = now
            else:
                db.add(
                    VerificationDocument(
                        user_id=current_user.id,
                        doc_type=dtype,
                        document_number=doc_num,
                        status="PENDING_REVIEW",
                        submitted_at=now,
                        updated_at=now,
                    )
                )
        if not submitted_fields:
            if new_nida:
                submitted_fields.append("NIDA / Passport")
            if new_licence:
                submitted_fields.append("Driving Licence")
            if new_tin:
                submitted_fields.append("TRA TIN")

        doc_summary = ", ".join(submitted_fields)
        db.add(
            AuditLog(
                actor_id=current_user.id,
                actor_name=current_user.full_name,
                action="USER_KYC_SUBMITTED",
                entity_type="user",
                entity_id=str(current_user.id),
                summary=f"{current_user.full_name} ({current_user.email}) submitted {doc_summary} for Admin KYC verification",
                meta={
                    "submitted_fields": submitted_fields,
                    "nida_or_passport": new_nida or None,
                    "driving_licence_no": new_licence or None,
                    "tin_number": new_tin or None,
                },
            )
        )

        # Notify all platform administrators in-app
        admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
        for adm in admins:
            db.add(
                Notification(
                    user_id=adm.id,
                    kind="kyc_submitted",
                    title=f"KYC Verification Required · {current_user.full_name}",
                    body=f"{current_user.full_name} submitted {doc_summary} for real-time admin verification.",
                    link="/admin?tab=users",
                )
            )

    # Keep Profile avatar_url in sync for chat & discovery
    if payload.avatar_url is not None:
        prof = (await db.execute(select(Profile).where(Profile.user_id == current_user.id))).scalar_one_or_none()
        if prof:
            prof.avatar_url = payload.avatar_url.strip() or None
            prof.updated_at = now

    await db.commit()
    await db.refresh(current_user)

    user_public = UserPublic.model_validate(current_user)

    if needs_admin_verification:
        await publish_admin_event(
            "kyc_submitted",
            {
                "user_id": str(current_user.id),
                "full_name": current_user.full_name,
                "email": current_user.email,
                "account_type": current_user.account_type,
                "verification_status": current_user.verification_status,
                "nida_or_passport": mask_sensitive(current_user.nida_or_passport),
                "driving_licence_no": mask_sensitive(current_user.driving_licence_no),
                "tin_number": mask_sensitive(current_user.tin_number),
                "city": current_user.city,
                "submitted_fields": submitted_fields,
                "kyc_submitted_at": current_user.kyc_submitted_at.isoformat() if current_user.kyc_submitted_at else None,
            },
        )
        await publish_user_event(
            str(current_user.id),
            "kyc_status_changed",
            {
                "verification_status": current_user.verification_status,
                "kyc_review_note": current_user.kyc_review_note,
                "kyc_submitted_at": current_user.kyc_submitted_at.isoformat() if current_user.kyc_submitted_at else None,
                "user": user_public.model_dump(mode="json"),
            },
        )
    else:
        await publish_admin_event(
            "user_updated",
            {
                "user_id": str(current_user.id),
                "full_name": current_user.full_name,
                "verification_status": current_user.verification_status,
            },
        )

    if email_changed:
        for target in (old_email, current_user.email):
            schedule_email(
                send_security_notification_email(
                    to_email=target,
                    full_name=current_user.full_name,
                    subject="Security Notice · Your MyRydeLink Email Address Was Updated",
                    headline="Account Email Address Updated",
                    body_lines=[
                        f"Hi {current_user.full_name}, the email address on your MyRydeLink account was changed.",
                        "If you did not authorize this change, please contact MyRydeLink support immediately.",
                    ],
                    details=[
                        ("Previous Email", old_email),
                        ("New Email", current_user.email),
                    ],
                    cta_label="Review Account Security",
                )
            )
    return user_public


@router.get("/kyc-stream")
async def user_kyc_realtime_stream(
    ticket: str | None = Query(default=None),
    token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Real-time SSE stream pushing live Admin KYC & Support decisions (prefers ephemeral ticket)."""
    user: User | None = None
    if ticket:
        t_data = await validate_ephemeral_ticket(ticket, expected_scope="user_stream")
        if not t_data:
            raise HTTPException(status_code=401, detail="Invalid or expired realtime stream ticket.")
        user = (
            await db.execute(select(User).where(User.id == UUID(t_data["user_id"])))
        ).scalar_one_or_none()
    elif token:
        user = await get_user_from_token_str(token, db)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")

    return StreamingResponse(
        subscribe_user_stream(str(user.id)),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    email: EmailStr | None = None
    code: str | None = Field(default=None, min_length=4, max_length=12)
    token: str | None = Field(default=None, min_length=16, max_length=128)
    new_password: str = Field(min_length=6, max_length=128)


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


@router.post("/forgot-password")
async def forgot_password(
    payload: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Issues a 15-minute single-use 6-digit email code + 1-click reset link.
    Always returns a generic 200 response to prevent account enumeration (OWASP A07).
    """
    norm_email = payload.email.strip().lower()
    user = (await db.execute(select(User).where(User.email == norm_email))).scalar_one_or_none()
    if user:
        code = f"{secrets.randbelow(1_000_000):06d}"
        raw_token = secrets.token_urlsafe(32)
        code_hash = _sha256_hex(code)
        token_hash = _sha256_hex(raw_token)
        ttl_sec = 15 * 60  # 15 minutes

        record = {
            "user_id": str(user.id),
            "email": norm_email,
            "code_hash": code_hash,
            "token_hash": token_hash,
            "attempts": 0,
        }
        await redis_client.set(f"pwdreset:{norm_email}", json.dumps(record), ex=ttl_sec)
        await redis_client.set(f"pwdreset_tok:{token_hash}", norm_email, ex=ttl_sec)

        reset_url = (
            f"{settings.frontend_base_url}/auth"
            f"?mode=reset&token={quote(raw_token)}&email={quote(norm_email)}"
        )
        schedule_email(
            send_password_reset_email(
                to_email=user.email,
                full_name=user.full_name,
                code=code,
                reset_url=reset_url,
            )
        )

    return {
        "status": "ok",
        "message": "If an account exists for that email, we sent a 6-digit reset code and secure link.",
    }


@router.post("/reset-password")
async def reset_password(
    payload: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
):
    """Validates either the 1-click reset token OR 6-digit email code (max 5 attempts) and sets a new scrypt password."""
    strong_ok, strong_err = validate_password_complexity(payload.new_password)
    if not strong_ok:
        raise HTTPException(status_code=400, detail=strong_err or "Password does not meet security policy")

    norm_email = payload.email.strip().lower() if payload.email else None
    raw_token = payload.token.strip() if payload.token else None
    raw_code = payload.code.strip() if payload.code else None

    if not raw_token and not (norm_email and raw_code):
        raise HTTPException(status_code=400, detail="Provide your email and 6-digit reset code, or use the reset link.")

    if raw_token and not norm_email:
        norm_email = await redis_client.get(f"pwdreset_tok:{_sha256_hex(raw_token)}")
    if not norm_email:
        raise HTTPException(status_code=400, detail="Reset code or link is invalid or expired.")

    raw_rec = await redis_client.get(f"pwdreset:{norm_email}")
    if not raw_rec:
        raise HTTPException(status_code=400, detail="Reset code or link has expired. Please request a new one.")

    rec = json.loads(raw_rec)
    attempts = int(rec.get("attempts", 0))
    if attempts >= 5:
        await redis_client.delete(f"pwdreset:{norm_email}", f"pwdreset_tok:{rec.get('token_hash', '')}")
        raise HTTPException(status_code=429, detail="Too many failed attempts. Please request a fresh reset code.")

    verified = False
    if raw_token:
        verified = hmac.compare_digest(_sha256_hex(raw_token), str(rec.get("token_hash", "")))
    elif raw_code:
        verified = hmac.compare_digest(_sha256_hex(raw_code), str(rec.get("code_hash", "")))

    if not verified:
        rec["attempts"] = attempts + 1
        ttl_left = await redis_client.ttl(f"pwdreset:{norm_email}")
        await redis_client.set(f"pwdreset:{norm_email}", json.dumps(rec), ex=max(60, ttl_left if ttl_left > 0 else 300))
        raise HTTPException(status_code=400, detail="Invalid reset code. Please check your email and try again.")

    user = (await db.execute(select(User).where(User.email == norm_email))).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found")

    user.password_hash = hash_password(payload.new_password)
    db.add(
        AuditLog(
            actor_id=user.id,
            actor_name=user.full_name,
            action="PASSWORD_RESET_COMPLETED",
            entity_type="user",
            entity_id=str(user.id),
            summary=f"{user.full_name} reset account password via email verification",
        )
    )
    await db.commit()

    # Single-use: immediately purge reset tokens from Redis
    await redis_client.delete(f"pwdreset:{norm_email}", f"pwdreset_tok:{rec.get('token_hash', '')}")

    schedule_email(
        send_password_changed_email(to_email=user.email, full_name=user.full_name, action="reset")
    )
    return {"status": "ok", "message": "Password reset successfully! You can now sign in with your new password."}


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    strong_ok, strong_err = validate_password_complexity(payload.new_password)
    if not strong_ok:
        raise HTTPException(status_code=400, detail=strong_err or "Password does not meet complexity policy")
    current_user.password_hash = hash_password(payload.new_password)
    await db.commit()
    schedule_email(
        send_password_changed_email(
            to_email=current_user.email,
            full_name=current_user.full_name,
            action="changed",
        )
    )
    return {"status": "ok", "message": "Password updated successfully"}


@router.patch("/preferences", response_model=UserPublic)
async def update_preferences(
    payload: PreferencesUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    merged = dict(current_user.preferences or {})
    merged.update(payload.preferences)
    current_user.preferences = merged
    await db.commit()
    await db.refresh(current_user)
    return UserPublic.model_validate(current_user)


@router.get("/export")
async def export_user_data(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vehicles = (
        await db.execute(select(Vehicle).where(Vehicle.owner_id == current_user.id))
    ).scalars().all()
    bookings = (
        await db.execute(
            select(Booking).where(
                or_(Booking.renter_id == current_user.id, Booking.owner_id == current_user.id)
            )
        )
    ).scalars().all()

    return {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "account": UserPublic.model_validate(current_user).model_dump(mode="json"),
        "vehicles": [
            {
                "id": str(v.id),
                "title": v.title,
                "plate_number": v.plate_number,
                "city": v.city,
                "daily_rate_tzs": v.daily_rate_tzs,
                "odometer_km": v.odometer_km,
            }
            for v in vehicles
        ],
        "bookings": [
            {
                "booking_ref": b.booking_ref,
                "status": b.status,
                "start_date": b.start_date.isoformat(),
                "end_date": b.end_date.isoformat(),
                "total_amount_tzs": b.total_amount_tzs,
                "deposit_tzs": b.deposit_tzs,
                "deposit_status": b.deposit_status,
                "receipt_number": b.receipt_number,
                "payment_method": b.payment_method,
            }
            for b in bookings
        ],
    }


@router.delete("/account")
async def delete_account(
    payload: DeleteAccountRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.confirm != "DELETE":
        raise HTTPException(status_code=400, detail="Please type DELETE to confirm")
    if not verify_password(payload.password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect password")
    from sqlalchemy import delete as sa_delete, text as sa_text
    uid = str(current_user.id)
    # Nullify audit actor references that should remain immutable for compliance
    await db.execute(sa_text("UPDATE audit_logs SET actor_id = NULL WHERE actor_id = CAST(:uid AS uuid)"), {"uid": uid})
    await db.execute(sa_delete(User).where(User.id == current_user.id))
    await db.commit()
    return {"status": "deleted"}


@router.post("/roles/switch", response_model=UserPublic)
async def switch_active_role(
    payload: RoleSwitchRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Switch active workspace among roles already enabled on this account."""
    roles = _effective_roles(current_user)
    if payload.role not in roles:
        role_names = {
            "individual": "Renter",
            "business": "Vehicle Owner",
            "driver": "Professional Driver",
        }
        raise HTTPException(
            status_code=403,
            detail=f"ROLE_NOT_ACTIVATED: You do not have a {role_names[payload.role]} account yet. Activate it first.",
        )

    current_user.account_type = payload.role
    current_user.enabled_roles = roles
    await db.commit()
    await db.refresh(current_user)
    return _serialize_user_public(current_user)


@router.post("/roles/activate", response_model=UserPublic)
async def activate_account_role(
    payload: RoleActivateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Activate an additional workspace role (Renter, Vehicle Owner, or Professional Driver) on the user's account.
    Security policy:
    - Renter ('individual'): Immediately clear to search and book vehicles.
    - Vehicle Owner ('business'): Starts UNVERIFIED by default with a 24-hour onboarding window to add vehicle details & verify.
    - Professional Driver ('driver'): Starts UNVERIFIED (DRAFT) by default with a 24-hour window to submit licence & KYC.
    """
    now = datetime.now(timezone.utc)
    roles = _effective_roles(current_user)
    already_enabled = payload.role in roles
    if not already_enabled:
        roles.append(payload.role)
    current_user.enabled_roles = roles
    current_user.account_type = payload.role

    role_labels = {
        "individual": "Renter",
        "business": "Vehicle Owner",
        "driver": "Professional Driver",
    }

    if payload.role == "business":
        if not current_user.business_name:
            current_user.business_name = (
                payload.business_name.strip()
                if payload.business_name and payload.business_name.strip()
                else f"{current_user.full_name} Fleet"
            )
        if payload.tin_number and payload.tin_number.strip():
            current_user.tin_number = payload.tin_number.strip()
        if not already_enabled or current_user.owner_verification_status == "UNVERIFIED":
            if current_user.owner_verification_status != "VERIFIED":
                current_user.owner_verification_status = (
                    "PENDING_REVIEW" if (payload.tin_number and payload.tin_number.strip()) else "UNVERIFIED"
                )
            if not current_user.owner_onboarding_deadline:
                current_user.owner_onboarding_deadline = now + timedelta(hours=24)

        # Ensure owner payment profile exists so they can configure payouts right away
        has_pay = (
            await db.execute(select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == current_user.id))
        ).scalar_one_or_none()
        if not has_pay:
            db.add(
                OwnerPaymentProfile(
                    owner_id=current_user.id,
                    account_holder_name=current_user.business_name or current_user.full_name,
                    mobile_money_provider="M-Pesa",
                    mobile_money_number=current_user.phone or "+255700000000",
                    default_payment_method="MOBILE_MONEY",
                    verification_status="PENDING_REVIEW",
                )
            )

        if not already_enabled:
            db.add(
                Notification(
                    user_id=current_user.id,
                    kind="role_activated",
                    title="Vehicle Owner Workspace Activated · 24h Verification Window",
                    body=(
                        "Your Vehicle Owner account starts as UNVERIFIED for marketplace safety. "
                        "You have 24 hours (1 day) to add your vehicle details and submit verification documents."
                    ),
                    link="/owner?tab=vehicles",
                    is_read=False,
                )
            )
            fire_and_forget_email(
                to_email=current_user.email,
                subject="MyRydeLink · Vehicle Owner Account Activated (24-Hour Verification Window)",
                headline="Your Vehicle Owner Account is Ready for Onboarding",
                badge="24h Verification Window",
                body_lines=[
                    f"Hi {current_user.full_name}, you just activated a Vehicle Owner workspace on MyRydeLink.",
                    "For platform security, your Owner account starts as UNVERIFIED by default. You have 1 day (24 hours) to add your vehicle details, compliance documents, and submit for verification.",
                ],
                details=[
                    ("Business Name", current_user.business_name or current_user.full_name),
                    ("Verification Status", current_user.owner_verification_status),
                    ("24-Hour Deadline", current_user.owner_onboarding_deadline.strftime("%Y-%m-%d %H:%M UTC") if current_user.owner_onboarding_deadline else "24 hours"),
                ],
                cta_label="Add Your Vehicle & Verify",
                cta_url=f"{settings.frontend_base_url}/owner",
            )

    elif payload.role == "driver":
        if not already_enabled or not current_user.driver_onboarding_deadline:
            current_user.driver_onboarding_deadline = now + timedelta(hours=24)

        has_prof = (
            await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id))
        ).scalar_one_or_none()
        if not has_prof:
            db.add(
                DriverProfile(
                    user_id=current_user.id,
                    application_status="DRAFT",
                    display_name=current_user.full_name,
                    profile_photo_url=current_user.avatar_url,
                    date_of_birth=current_user.date_of_birth,
                    residential_address=current_user.residential_address,
                    emergency_contact_name=current_user.emergency_contact_name,
                    emergency_contact_phone=current_user.emergency_contact_phone,
                    identity_doc_number=current_user.nida_or_passport,
                    licence_number=current_user.driving_licence_no,
                    licence_categories=["B"],
                    vehicle_categories=["Sedan", "SUV"],
                    languages=["English", "Swahili"],
                    base_city=current_user.city or "Dar es Salaam",
                    service_areas=[current_user.city or "Dar es Salaam"],
                    payout_account_name=current_user.full_name,
                    payout_number=current_user.phone,
                    is_available=False,
                )
            )

        if not already_enabled:
            db.add(
                Notification(
                    user_id=current_user.id,
                    kind="role_activated",
                    title="Pro Driver Account Activated · 24h Verification Window",
                    body=(
                        "Your Professional Driver account starts as UNVERIFIED by default. "
                        "You have 24 hours (1 day) to submit your driving licence and identity verification documents."
                    ),
                    link="/driver?tab=verification",
                    is_read=False,
                )
            )
            schedule_email(
                send_driver_registration_email(
                    to_email=current_user.email,
                    full_name=current_user.full_name,
                    deadline_label=(
                        current_user.driver_onboarding_deadline.strftime("%Y-%m-%d %H:%M UTC")
                        if current_user.driver_onboarding_deadline
                        else "24 hours"
                    ),
                    cta_url=f"{settings.frontend_base_url}/driver?tab=verification",
                )
            )

    elif payload.role == "individual":
        if not already_enabled:
            db.add(
                Notification(
                    user_id=current_user.id,
                    kind="role_activated",
                    title="Renter Workspace Activated",
                    body="You are clear to search and book verified vehicles (cars, trucks, motorcycles, boats, aircraft & more) on MyRydeLink.",
                    link="/renter",
                    is_read=False,
                )
            )

    if not already_enabled:
        db.add(
            AuditLog(
                actor_id=current_user.id,
                actor_name=current_user.full_name,
                action="ACCOUNT_ROLE_ACTIVATED",
                entity_type="user",
                entity_id=str(current_user.id),
                summary=f"{current_user.full_name} activated {role_labels[payload.role]} role",
                meta={"role": payload.role, "enabled_roles": roles},
            )
        )

    await db.commit()
    await db.refresh(current_user)
    return _serialize_user_public(current_user)


@router.get("/chat-token")
async def get_chat_token(current_user: User = Depends(get_current_user)):
    return {
        "token": generate_chat_token(current_user),
        "user_id": str(current_user.id),
        "username": current_user.username,
        "name": current_user.business_name or current_user.full_name,
    }


# ==============================================================================
# WEBAUTHN PASSKEY (FACE ID / FINGERPRINT) REGISTRATION & 1-TAP SIGN-IN
# ==============================================================================


class PasskeyRegisterVerifyRequest(BaseModel):
    credential_id: str = Field(min_length=8, max_length=512)
    client_data_json: str = Field(min_length=10, max_length=4000)
    device_label: str | None = Field(default=None, max_length=120)


class PasskeyLoginOptionsRequest(BaseModel):
    email: str | None = Field(default=None, max_length=254)
    credential_id: str | None = Field(default=None, max_length=512)


class PasskeyLoginVerifyRequest(BaseModel):
    credential_id: str = Field(min_length=8, max_length=512)
    challenge: str = Field(min_length=16, max_length=256)
    client_data_json: str = Field(min_length=10, max_length=4000)
    authenticator_data: str = Field(min_length=10, max_length=2000)
    remember_me: bool = True


def _b64url_decode_padded(val: str) -> bytes:
    import base64

    s = val.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


@router.post("/passkey/register-options")
async def passkey_register_options(
    request: Request,
    current_user: User = Depends(get_current_user),
):
    challenge = secrets.token_urlsafe(32)
    await redis_client.set(f"rovanta:pk_reg:{current_user.id}", challenge, ex=180)
    origin_host = (request.headers.get("origin") or "").replace("https://", "").replace("http://", "").split(":")[0].split("/")[0]
    rp_id = origin_host or "localhost"
    return {
        "challenge": challenge,
        "rp_id": rp_id,
        "rp_name": "MyRydeLink",
        "user": {
            "id": str(current_user.id),
            "name": current_user.email,
            "displayName": current_user.full_name,
        },
    }


@router.post("/passkey/register-verify")
async def passkey_register_verify(
    payload: PasskeyRegisterVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    expected_challenge = await redis_client.get(f"rovanta:pk_reg:{current_user.id}")
    if not expected_challenge:
        raise HTTPException(status_code=400, detail="Passkey registration challenge expired. Please try again.")

    try:
        client_data = json.loads(_b64url_decode_padded(payload.client_data_json).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid WebAuthn client data.")

    if client_data.get("type") != "webauthn.create" or client_data.get("challenge") != expected_challenge:
        raise HTTPException(status_code=400, detail="Passkey registration challenge mismatch.")

    await redis_client.delete(f"rovanta:pk_reg:{current_user.id}")

    prefs = dict(current_user.preferences or {})
    passkeys = list(prefs.get("passkeys") or [])
    if not any(p.get("credential_id") == payload.credential_id for p in passkeys):
        passkeys.append(
            {
                "credential_id": payload.credential_id,
                "device_label": (payload.device_label or "Biometric Passkey")[:120],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
    prefs["passkeys"] = passkeys[-10:]
    current_user.preferences = prefs
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="PASSKEY_REGISTERED",
            entity_type="user",
            entity_id=str(current_user.id),
            summary=f"{current_user.full_name} enabled Face ID / Fingerprint Passkey on this device",
        )
    )
    await db.commit()
    return {"ok": True, "credential_id": payload.credential_id, "count": len(prefs["passkeys"])}


@router.post("/passkey/login-options")
async def passkey_login_options(
    payload: PasskeyLoginOptionsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    allow_creds: list[str] = []
    target_user: User | None = None

    if payload.email and payload.email.strip():
        target_user = (
            await db.execute(select(User).where(User.email == payload.email.strip().lower()))
        ).scalar_one_or_none()
        if target_user:
            for pk in (target_user.preferences or {}).get("passkeys") or []:
                if pk.get("credential_id"):
                    allow_creds.append(str(pk["credential_id"]))
    elif payload.credential_id and payload.credential_id.strip():
        allow_creds = [payload.credential_id.strip()]

    if not allow_creds:
        raise HTTPException(status_code=404, detail="No Face ID / Fingerprint Passkey is registered for this account yet.")

    challenge = secrets.token_urlsafe(32)
    await redis_client.set(
        f"rovanta:pk_login:{challenge}",
        json.dumps({"allow": allow_creds, "user_id": str(target_user.id) if target_user else None}),
        ex=180,
    )
    origin_host = (request.headers.get("origin") or "").replace("https://", "").replace("http://", "").split(":")[0].split("/")[0]
    return {
        "challenge": challenge,
        "rp_id": origin_host or "localhost",
        "allow_credentials": allow_creds,
    }


@router.post("/passkey/login-verify", response_model=AuthResponse)
async def passkey_login_verify(
    payload: PasskeyLoginVerifyRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    raw_chal = await redis_client.get(f"rovanta:pk_login:{payload.challenge}")
    if not raw_chal:
        raise HTTPException(status_code=400, detail="Passkey sign-in challenge expired. Please try again.")
    await redis_client.delete(f"rovanta:pk_login:{payload.challenge}")

    try:
        client_data = json.loads(_b64url_decode_padded(payload.client_data_json).decode("utf-8"))
        auth_data = _b64url_decode_padded(payload.authenticator_data)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid WebAuthn assertion payload.")

    if client_data.get("type") != "webauthn.get" or client_data.get("challenge") != payload.challenge:
        raise HTTPException(status_code=400, detail="Passkey sign-in challenge mismatch.")

    # Verify User Present (UP) bit in WebAuthn authenticatorData flags (byte 32)
    if len(auth_data) < 33 or not (auth_data[32] & 0x01):
        raise HTTPException(status_code=400, detail="Biometric user verification was not confirmed.")

    chal_meta = json.loads(raw_chal)
    if payload.credential_id not in (chal_meta.get("allow") or []):
        raise HTTPException(status_code=403, detail="Unrecognized Passkey credential.")

    # Resolve user owning this registered credential_id
    user: User | None = None
    if chal_meta.get("user_id"):
        user = (await db.execute(select(User).where(User.id == UUID(chal_meta["user_id"])))).scalar_one_or_none()
    if not user:
        all_users = (await db.execute(select(User))).scalars().all()
        for u in all_users:
            if any(p.get("credential_id") == payload.credential_id for p in ((u.preferences or {}).get("passkeys") or [])):
                user = u
                break

    if not user:
        raise HTTPException(status_code=404, detail="No account matches this Passkey.")
    if user.verification_status == "SUSPENDED":
        raise HTTPException(status_code=403, detail="This account is suspended. Contact MyRydeLink support.")

    is_mob = _is_mobile_client(request)
    ttl = session_ttl_for_client(is_mob)
    access_token, _sid, exp = await create_session_token(user, ttl_seconds=ttl, is_mobile=is_mob)
    if payload.remember_me:
        await _set_remember_cookie(request, response, user)
    else:
        await _clear_remember_cookie(request, response)

    return AuthResponse(
        access_token=access_token,
        chat_token=generate_chat_token(user, ttl_seconds=ttl + 60),
        session_timeout_seconds=ttl,
        expires_at=exp,
        user=_serialize_user_public(user),
    )
