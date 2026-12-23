from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import case, delete, desc, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user, get_user_from_token_str
from app.config import settings
from app.database import get_db, redis_client
from app.models import (
    AuditLog,
    Booking,
    DriverBooking,
    DeliveryLog,
    Notification,
    OwnerPaymentProfile,
    PlatformSetting,
    User,
    Vehicle,
)
from app.schemas import UserPublic
from app.security import (
    ROLE_PERMISSIONS,
    effective_staff_role,
    has_rbac_permission,
    sanitize_text,
    validate_ephemeral_ticket,
)
from app.services.email_service import fire_and_forget_email
from app.services.email_service import (
    email_delivery_from,
    email_delivery_ready,
    email_failure_code,
    send_email_async,
)
from app.services.account_verification_service import (
    account_has_active_otp,
    account_otp_status,
    clear_account_otp_code,
    get_active_account_otp_code,
    get_active_account_otp_display,
    issue_account_otp,
    last_delivery_outcome,
    reopen_account_verification_window,
    verification_challenge,
    verification_destination,
    verification_reopen_state,
    verify_stored_otp,
)
from app.services.sms_service import normalize_tanzanian_phone, send_sms_async, sms_delivery_ready
from app.services.vehicle_categories import (
    DEFAULT_VEHICLE_CATEGORIES,
    normalize_vehicle_categories,
)
from app.services.delivery_audit import mask_destination
from app.services.realtime_sync import (
    publish_admin_event,
    publish_user_event,
    publish_verification_event,
    subscribe_admin_stream,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])

DEFAULT_SETTINGS = {
    "individual_commission_pct": 10.0,
    "fleet_pro_commission_pct": 6.0,
    "enterprise_commission_pct": 3.0,
    "efine_reconciliation_days": 14,
    "min_deposit_tzs": 250000,
    "auto_lock_expired_compliance": True,
    "maintenance_mode": False,
    "vehicle_categories": [dict(c) for c in DEFAULT_VEHICLE_CATEGORIES],
}


async def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Platform Administrator privileges required")
    return current_user


async def record_audit(
    db: AsyncSession,
    actor: User,
    action: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    meta: dict | None = None,
) -> None:
    db.add(
        AuditLog(
            actor_id=actor.id,
            actor_name=actor.full_name,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id),
            summary=summary,
            meta=meta or {},
        )
    )


async def get_platform_settings(db: AsyncSession) -> dict:
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "governance"))
    ).scalar_one_or_none()
    if not row:
        return dict(DEFAULT_SETTINGS)
    merged = dict(DEFAULT_SETTINGS)
    merged.update(row.value or {})
    return merged


class AdminUserUpdate(BaseModel):
    verification_status: str | None = Field(
        default=None,
        pattern="^(UNVERIFIED|PENDING_REVIEW|VERIFIED|REJECTED|SUSPENDED|EXPIRED)$",
    )
    is_admin: bool | None = None
    staff_role: str | None = Field(
        default=None,
        pattern="^(super_admin|compliance_officer|support_agent|finance_auditor|user)$",
    )
    custom_permissions: list[str] | None = None
    assigned_support_agent_id: UUID | None = None
    clear_assigned_support_agent: bool = False
    reason: str | None = None
    full_name: str | None = None
    phone: str | None = None
    city: str | None = None
    business_name: str | None = None
    tin_number: str | None = None
    nida_or_passport: str | None = None
    driving_licence_no: str | None = None
    residential_address: str | None = None
    account_type: str | None = Field(default=None, pattern="^(individual|business|driver)$")
    reopen_account_verification: bool = False


class AdminEmailTestRequest(BaseModel):
    user_id: UUID


class AdminAccountOtpRequest(BaseModel):
    channel: str | None = Field(default=None, pattern="^(email|phone)$")


class AdminOtpTestRequest(BaseModel):
    channel: str = Field(pattern="^(email|phone)$")
    destination: str = Field(min_length=3, max_length=254)


class AdminOtpTestVerifyRequest(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


ADMIN_TEST_OTP_TTL_SECONDS = 10 * 60
ADMIN_TEST_OTP_COOLDOWN_SECONDS = 10


def _admin_test_otp_key(admin_id: UUID) -> str:
    return f"rovanta:admin-otp-test:{admin_id}"


def _admin_test_otp_hash(admin_id: UUID, code: str) -> str:
    return hmac.new(
        settings.jwt_secret.encode("utf-8"),
        f"admin-otp-test:{admin_id}:{code}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _admin_test_otp_code_key(admin_id: UUID) -> str:
    return f"rovanta:admin-otp-test-code:{admin_id}"


async def _admin_test_otp_display(admin_id: UUID) -> dict | None:
    try:
        raw = await redis_client.get(_admin_test_otp_code_key(admin_id))
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    code = str(data.get("code") or "")
    if not code:
        return None
    return {
        "code": code,
        "channel": str(data.get("channel") or ""),
        "recipient_masked": str(data.get("recipient_masked") or ""),
        "expires_at": data.get("expires_at"),
    }


def _serialize_admin_user(
    u: User,
    vehicles_count: int = 0,
    bookings_count: int = 0,
) -> dict:
    return {
        "id": str(u.id),
        "email": u.email,
        "account_verified": u.account_verified,
        "account_status": "ACTIVE" if u.account_verified else "SUSPENDED",
        "account_verification_channel": u.account_verification_channel,
        "account_verification_expires_at": (
            u.account_verification_expires_at.isoformat()
            if u.account_verification_expires_at
            else None
        ),
        "username": u.username,
        "full_name": u.full_name,
        "phone": u.phone,
        "account_type": u.account_type,
        "verification_status": u.verification_status,
        "business_name": u.business_name,
        "tin_number": u.tin_number,
        "nida_or_passport": u.nida_or_passport,
        "driving_licence_no": u.driving_licence_no,
        "city": u.city,
        "residential_address": u.residential_address,
        "date_of_birth": u.date_of_birth.isoformat() if u.date_of_birth else None,
        "emergency_contact_name": u.emergency_contact_name,
        "emergency_contact_phone": u.emergency_contact_phone,
        "avatar_url": u.avatar_url,
        "is_admin": u.is_admin,
        "staff_role": effective_staff_role(u),
        "custom_permissions": list(u.custom_permissions or []),
        "assigned_support_agent_id": str(u.assigned_support_agent_id) if u.assigned_support_agent_id else None,
        "kyc_submitted_at": u.kyc_submitted_at.isoformat() if u.kyc_submitted_at else None,
        "kyc_reviewed_at": u.kyc_reviewed_at.isoformat() if u.kyc_reviewed_at else None,
        "kyc_review_note": u.kyc_review_note,
        "vehicles_count": vehicles_count,
        "bookings_count": bookings_count,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }


class AdminVehicleUpdate(BaseModel):
    is_verified: bool | None = None
    is_available: bool | None = None
    auto_locked_reason: str | None = None


class AdminDisputeUpdate(BaseModel):
    action: str = Field(pattern="^(freeze|resolve|cancel)$")
    deposit_deducted_tzs: int = Field(default=0, ge=0)
    reason_or_resolution: str = Field(min_length=3, max_length=1000)


class VehicleCategoryConfig(BaseModel):
    id: str = Field(min_length=2, max_length=40)
    label: str = Field(min_length=2, max_length=80)
    group: str = Field(pattern="^(Cars & Road|Commercial & Farm|Two & Three-Wheelers|Marine & Water|Aviation & Air)$")
    desc: str = Field(default="", max_length=160)


class PlatformSettingsUpdate(BaseModel):
    individual_commission_pct: float = Field(ge=0, le=40)
    fleet_pro_commission_pct: float = Field(ge=0, le=40)
    enterprise_commission_pct: float = Field(ge=0, le=40)
    efine_reconciliation_days: int = Field(ge=1, le=60)
    min_deposit_tzs: int = Field(ge=0)
    auto_lock_expired_compliance: bool
    maintenance_mode: bool
    vehicle_categories: list[VehicleCategoryConfig] = Field(
        default_factory=lambda: [VehicleCategoryConfig(**c) for c in DEFAULT_VEHICLE_CATEGORIES],
        min_length=1,
        max_length=80,
    )

    @field_validator("vehicle_categories")
    @classmethod
    def _validate_vehicle_categories(cls, value: list[VehicleCategoryConfig]) -> list[VehicleCategoryConfig]:
        cleaned = normalize_vehicle_categories([c.model_dump() for c in value])
        if not cleaned:
            raise ValueError("At least one vehicle category is required.")
        seen: set[str] = set()
        result: list[VehicleCategoryConfig] = []
        for item in cleaned:
            key = item["id"].casefold()
            if key in seen:
                raise ValueError("Vehicle category IDs must be unique.")
            seen.add(key)
            result.append(VehicleCategoryConfig(**item))
        return result


@router.get("/overview")
async def admin_overview(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    cfg = await get_platform_settings(db)

    users_total = (await db.execute(select(func.count(User.id)))).scalar_one() or 0
    users_pending = (
        await db.execute(select(func.count(User.id)).where(User.verification_status == "PENDING_REVIEW"))
    ).scalar_one() or 0
    users_suspended = (
        await db.execute(
            select(func.count(User.id)).where(
                or_(User.account_verified.is_(False), User.verification_status == "SUSPENDED")
            )
        )
    ).scalar_one() or 0
    business_accounts = (
        await db.execute(select(func.count(User.id)).where(User.account_type == "business"))
    ).scalar_one() or 0

    vehicles_total = (await db.execute(select(func.count(Vehicle.id)))).scalar_one() or 0
    vehicles_live = (
        await db.execute(select(func.count(Vehicle.id)).where(Vehicle.is_available.is_(True)))
    ).scalar_one() or 0
    vehicles_unverified = (
        await db.execute(select(func.count(Vehicle.id)).where(Vehicle.is_verified.is_(False)))
    ).scalar_one() or 0
    vehicles_locked = (
        await db.execute(select(func.count(Vehicle.id)).where(Vehicle.auto_locked_reason.is_not(None)))
    ).scalar_one() or 0

    bookings_all = (await db.execute(select(Booking))).scalars().all()
    bookings_total = len(bookings_all)
    bookings_active = sum(1 for b in bookings_all if b.status == "ACTIVE")
    bookings_disputed = sum(1 for b in bookings_all if b.status == "DISPUTED")
    bookings_completed = sum(1 for b in bookings_all if b.status == "COMPLETED")

    gmv_tzs = sum(
        (b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs)
        for b in bookings_all
        if b.status != "CANCELLED"
    )
    commission_pct = float(cfg.get("fleet_pro_commission_pct", 6.0)) / 100.0
    platform_revenue_tzs = int(round(gmv_tzs * commission_pct))
    deposits_held_tzs = sum(
        b.deposit_tzs
        for b in bookings_all
        if b.status in ("READY_FOR_HANDOVER", "ACTIVE", "DISPUTED")
    )

    chat_messages_total = 0
    try:
        chat_messages_total = (await db.execute(text("SELECT count(*) FROM chat_messages"))).scalar_one() or 0
    except Exception:
        await db.rollback()

    redis_ok = False
    try:
        redis_ok = bool(await redis_client.ping())
    except Exception:
        pass

    phoenix_health = {"status": "offline"}
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            r = await client.get(f"{settings.realtime_chat_url}/health")
            if r.status_code == 200:
                phoenix_health = r.json()
    except Exception:
        pass

    recent_logs = (
        await db.execute(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(8))
    ).scalars().all()

    return {
        "kpis": {
            "users_total": users_total,
            "users_pending": users_pending,
            "users_suspended": users_suspended,
            "business_accounts": business_accounts,
            "vehicles_total": vehicles_total,
            "vehicles_live": vehicles_live,
            "vehicles_unverified": vehicles_unverified,
            "vehicles_locked": vehicles_locked,
            "bookings_total": bookings_total,
            "bookings_active": bookings_active,
            "bookings_disputed": bookings_disputed,
            "bookings_completed": bookings_completed,
            "gmv_tzs": gmv_tzs,
            "platform_revenue_tzs": platform_revenue_tzs,
            "deposits_held_tzs": deposits_held_tzs,
            "chat_messages_total": chat_messages_total,
        },
        "infrastructure": {
            "postgres": True,
            "redis": redis_ok,
            "fastapi": True,
            "phoenix_chat": phoenix_health,
        },
        "settings": cfg,
        "recent_audit_logs": [
            {
                "id": str(l.id),
                "actor_name": l.actor_name,
                "action": l.action,
                "entity_type": l.entity_type,
                "entity_id": l.entity_id,
                "summary": l.summary,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in recent_logs
        ],
    }


@router.get("/stream")
async def admin_realtime_stream(
    ticket: str | None = Query(default=None),
    token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Real-time SSE stream for Admin Panel (prefers scoped ephemeral ticket over raw JWT)."""
    admin: User | None = None
    if ticket:
        t_data = await validate_ephemeral_ticket(ticket, expected_scope="admin_stream")
        if not t_data:
            raise HTTPException(status_code=401, detail="Invalid or expired admin stream ticket")
        admin = (
            await db.execute(select(User).where(User.id == UUID(t_data["user_id"])))
        ).scalar_one_or_none()
    elif token:
        admin = await get_user_from_token_str(token, db)
    if not admin or not (admin.is_admin or has_rbac_permission(admin, "admin:overview")):
        raise HTTPException(status_code=403, detail="Platform Administrator privileges required")
    return StreamingResponse(
        subscribe_admin_stream(str(admin.id)),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/analytics")
async def admin_analytics(
    days: int = Query(default=30, ge=7, le=365),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Executive analytics payload powering professional graphs on the Admin Panel."""
    cfg = await get_platform_settings(db)
    commission_pct = float(cfg.get("fleet_pro_commission_pct", 6.0)) / 100.0

    users_all = (await db.execute(select(User))).scalars().all()
    vehicles_all = (await db.execute(select(Vehicle))).scalars().all()
    bookings_all = (await db.execute(select(Booking))).scalars().all()
    driver_bookings_count = (await db.execute(select(func.count(DriverBooking.id)))).scalar_one() or 0

    now = datetime.now(timezone.utc)
    today = now.date()
    start_date = today - timedelta(days=days - 1)

    # Build time buckets (daily for <= 30 days, grouped buckets for > 30 days)
    bucket_size = 1 if days <= 30 else (3 if days <= 90 else 14)
    buckets: list[dict] = []
    bucket_index_by_date: dict = {}

    cursor = start_date
    while cursor <= today:
        bucket_end = min(cursor + timedelta(days=bucket_size - 1), today)
        label = (
            cursor.strftime("%b %d")
            if bucket_size == 1
            else f"{cursor.strftime('%b %d')}"
        )
        idx = len(buckets)
        buckets.append(
            {
                "date": cursor.isoformat(),
                "end_date": bucket_end.isoformat(),
                "label": label,
                "gmv_tzs": 0,
                "commission_tzs": 0,
                "bookings_count": 0,
                "new_users": 0,
                "kyc_submitted": 0,
                "kyc_verified": 0,
            }
        )
        d = cursor
        while d <= bucket_end:
            bucket_index_by_date[d] = idx
            d += timedelta(days=1)
        cursor = bucket_end + timedelta(days=1)

    for b in bookings_all:
        b_date = b.created_at.date() if b.created_at else b.start_date
        idx = bucket_index_by_date.get(b_date)
        if idx is not None:
            buckets[idx]["bookings_count"] += 1
            if b.status != "CANCELLED":
                gmv = int(b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs)
                buckets[idx]["gmv_tzs"] += gmv
                buckets[idx]["commission_tzs"] += int(round(gmv * commission_pct))

    for u in users_all:
        if u.created_at:
            idx = bucket_index_by_date.get(u.created_at.date())
            if idx is not None:
                buckets[idx]["new_users"] += 1
        if u.kyc_submitted_at:
            idx = bucket_index_by_date.get(u.kyc_submitted_at.date())
            if idx is not None:
                buckets[idx]["kyc_submitted"] += 1
        if u.kyc_reviewed_at and u.verification_status == "VERIFIED":
            idx = bucket_index_by_date.get(u.kyc_reviewed_at.date())
            if idx is not None:
                buckets[idx]["kyc_verified"] += 1
        elif u.verification_status == "VERIFIED" and not u.kyc_reviewed_at and u.created_at:
            idx = bucket_index_by_date.get(u.created_at.date())
            if idx is not None:
                buckets[idx]["kyc_verified"] += 1

    total_users = len(users_all) or 1
    status_order = ["VERIFIED", "PENDING_REVIEW", "UNVERIFIED", "REJECTED", "SUSPENDED", "EXPIRED"]
    status_counts = defaultdict(int)
    for u in users_all:
        status_counts[u.verification_status] += 1

    kyc_breakdown = [
        {
            "status": st,
            "count": status_counts[st],
            "pct": round((status_counts[st] / total_users) * 100, 1) if users_all else 0.0,
        }
        for st in status_order
    ]

    with_nida = sum(1 for u in users_all if (u.nida_or_passport or "").strip())
    with_licence = sum(1 for u in users_all if (u.driving_licence_no or "").strip())
    with_tin = sum(1 for u in users_all if (u.tin_number or "").strip())
    with_any_doc = sum(
        1
        for u in users_all
        if (u.nida_or_passport or "").strip()
        or (u.driving_licence_no or "").strip()
        or (u.tin_number or "").strip()
    )
    with_both_nida_and_licence = sum(
        1
        for u in users_all
        if (u.nida_or_passport or "").strip() and (u.driving_licence_no or "").strip()
    )

    credential_coverage = {
        "total_users": len(users_all),
        "with_nida": with_nida,
        "with_licence": with_licence,
        "with_tin": with_tin,
        "with_any_doc": with_any_doc,
        "with_both_nida_and_licence": with_both_nida_and_licence,
        "verified_count": status_counts["VERIFIED"],
        "pending_count": status_counts["PENDING_REVIEW"],
        "verification_rate_pct": round((status_counts["VERIFIED"] / total_users) * 100, 1)
        if users_all
        else 0.0,
    }

    type_labels = {
        "individual": "Individual Renters",
        "business": "Business Fleets",
        "driver": "Professional Drivers",
        "admin": "Platform Admins",
    }
    type_counts = defaultdict(int)
    for u in users_all:
        if u.is_admin:
            type_counts["admin"] += 1
        else:
            type_counts[u.account_type] += 1
    account_types = [
        {
            "type": k,
            "label": type_labels.get(k, k.title()),
            "count": type_counts[k],
            "pct": round((type_counts[k] / total_users) * 100, 1) if users_all else 0.0,
        }
        for k in ("individual", "business", "driver", "admin")
    ]

    # Booking status breakdown
    b_total = len(bookings_all) or 1
    b_status_counts = defaultdict(int)
    b_status_gmv = defaultdict(int)
    for b in bookings_all:
        b_status_counts[b.status] += 1
        b_status_gmv[b.status] += int(b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs)

    booking_statuses = [
        {
            "status": st,
            "count": b_status_counts[st],
            "gmv_tzs": b_status_gmv[st],
            "pct": round((b_status_counts[st] / b_total) * 100, 1) if bookings_all else 0.0,
        }
        for st in (
            "ACTIVE",
            "COMPLETED",
            "READY_FOR_HANDOVER",
            "OWNER_APPROVED",
            "REQUESTED",
            "DISPUTED",
            "CANCELLED",
        )
        if b_status_counts[st] > 0 or st in ("ACTIVE", "COMPLETED", "REQUESTED", "DISPUTED")
    ]

    # City metrics
    city_map: dict[str, dict] = {}

    def _city_slot(name: str | None) -> dict:
        c = (name or "Dar es Salaam").strip() or "Dar es Salaam"
        if c not in city_map:
            city_map[c] = {
                "city": c,
                "users": 0,
                "vehicles": 0,
                "verified_vehicles": 0,
                "bookings": 0,
                "gmv_tzs": 0,
            }
        return city_map[c]

    for u in users_all:
        _city_slot(u.city)["users"] += 1
    for v in vehicles_all:
        slot = _city_slot(v.city)
        slot["vehicles"] += 1
        if v.is_verified:
            slot["verified_vehicles"] += 1
    for b in bookings_all:
        slot = _city_slot(b.pickup_city)
        slot["bookings"] += 1
        if b.status != "CANCELLED":
            slot["gmv_tzs"] += int(b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs)

    city_metrics = sorted(
        city_map.values(),
        key=lambda x: (x["gmv_tzs"], x["vehicles"], x["users"]),
        reverse=True,
    )[:8]

    # Payment methods distribution
    pm_counts = defaultdict(int)
    pm_amounts = defaultdict(int)
    non_cancelled_bookings = [b for b in bookings_all if b.status != "CANCELLED"]
    for b in non_cancelled_bookings:
        m = (b.payment_method or "MOBILE_MONEY").strip()
        pm_counts[m] += 1
        pm_amounts[m] += int(b.total_amount_tzs or 0)
    pm_total = len(non_cancelled_bookings) or 1
    payment_methods = sorted(
        [
            {
                "method": m,
                "count": pm_counts[m],
                "amount_tzs": pm_amounts[m],
                "pct": round((pm_counts[m] / pm_total) * 100, 1) if non_cancelled_bookings else 0.0,
            }
            for m in pm_counts
        ],
        key=lambda x: x["amount_tzs"],
        reverse=True,
    )

    total_vehicles = len(vehicles_all) or 1
    verified_vehicles = sum(1 for v in vehicles_all if v.is_verified)
    live_vehicles = sum(1 for v in vehicles_all if v.is_available)
    total_non_cancelled_gmv = sum(
        int(b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs) for b in non_cancelled_bookings
    )
    avg_booking_tzs = (
        int(round(total_non_cancelled_gmv / len(non_cancelled_bookings)))
        if non_cancelled_bookings
        else 0
    )

    return {
        "range_days": days,
        "generated_at": now.isoformat(),
        "timeseries": buckets,
        "kyc_breakdown": kyc_breakdown,
        "credential_coverage": credential_coverage,
        "account_types": account_types,
        "booking_statuses": booking_statuses,
        "city_metrics": city_metrics,
        "payment_methods": payment_methods,
        "performance": {
            "verification_rate_pct": credential_coverage["verification_rate_pct"],
            "fleet_verified_pct": round((verified_vehicles / total_vehicles) * 100, 1) if vehicles_all else 0.0,
            "fleet_live_pct": round((live_vehicles / total_vehicles) * 100, 1) if vehicles_all else 0.0,
            "dispute_rate_pct": round((b_status_counts["DISPUTED"] / b_total) * 100, 1) if bookings_all else 0.0,
            "completion_rate_pct": round((b_status_counts["COMPLETED"] / b_total) * 100, 1)
            if bookings_all
            else 0.0,
            "avg_booking_tzs": avg_booking_tzs,
            "total_driver_bookings": driver_bookings_count,
        },
    }


@router.get("/users")
async def admin_list_users(
    q: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    account_type: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    priority_order = case(
        (User.verification_status == "PENDING_REVIEW", 0),
        (User.verification_status == "UNVERIFIED", 1),
        (User.verification_status == "REJECTED", 2),
        else_=3,
    )
    stmt = select(User).order_by(
        priority_order,
        desc(User.kyc_submitted_at).nulls_last(),
        desc(User.created_at),
    )
    if status_filter and status_filter != "ALL":
        if status_filter == "SUSPENDED":
            stmt = stmt.where(
                or_(User.account_verified.is_(False), User.verification_status == "SUSPENDED")
            )
        elif status_filter == "ACTIVE":
            stmt = stmt.where(User.account_verified.is_(True))
        else:
            stmt = stmt.where(User.account_verified.is_(True), User.verification_status == status_filter)
    if account_type and account_type != "ALL":
        if account_type == "admin":
            stmt = stmt.where(User.is_admin.is_(True))
        else:
            stmt = stmt.where(User.account_type == account_type)
    if q:
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                User.full_name.ilike(pat),
                User.email.ilike(pat),
                User.business_name.ilike(pat),
                User.city.ilike(pat),
                User.phone.ilike(pat),
                User.nida_or_passport.ilike(pat),
                User.driving_licence_no.ilike(pat),
                User.tin_number.ilike(pat),
            )
        )
    users = (await db.execute(stmt)).scalars().all()

    # Aggregate vehicle & booking counts cleanly in two lightweight queries
    v_counts_rows = (
        await db.execute(select(Vehicle.owner_id, func.count(Vehicle.id)).group_by(Vehicle.owner_id))
    ).all()
    v_counts = {str(uid): cnt for uid, cnt in v_counts_rows}

    b_renter_rows = (
        await db.execute(select(Booking.renter_id, func.count(Booking.id)).group_by(Booking.renter_id))
    ).all()
    b_owner_rows = (
        await db.execute(select(Booking.owner_id, func.count(Booking.id)).group_by(Booking.owner_id))
    ).all()
    b_counts: dict[str, int] = defaultdict(int)
    for uid, cnt in b_renter_rows:
        b_counts[str(uid)] += cnt
    for uid, cnt in b_owner_rows:
        b_counts[str(uid)] += cnt

    return [
        _serialize_admin_user(
            u,
            vehicles_count=v_counts.get(str(u.id), 0),
            bookings_count=b_counts.get(str(u.id), 0),
        )
        for u in users
    ]


@router.patch("/users/{user_id}")
async def admin_update_user(
    user_id: UUID,
    payload: AdminUserUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id and payload.verification_status == "SUSPENDED":
        raise HTTPException(status_code=400, detail="Cannot suspend your own admin account")

    now = datetime.now(timezone.utc)
    changes: list[str] = []
    status_changed = False
    old_status = user.verification_status

    if payload.verification_status is not None and payload.verification_status != user.verification_status:
        user.verification_status = payload.verification_status
        if "business" in (user.enabled_roles or []) or user.account_type == "business":
            user.owner_verification_status = payload.verification_status
        user.kyc_reviewed_at = now
        user.kyc_review_note = payload.reason.strip() if payload.reason and payload.reason.strip() else None
        status_changed = True
        changes.append(f"status {old_status} -> {payload.verification_status}")
    elif payload.reason is not None:
        user.kyc_review_note = payload.reason.strip() or None
        user.kyc_reviewed_at = now
        changes.append("updated KYC review note")

    # Customer support / admin approval also lifts an account-verification suspension
    reopened_window = False
    if payload.verification_status == "VERIFIED" and not user.account_verified:
        user.account_verified = True
        user.account_verification_expires_at = None
        try:
            await redis_client.delete(f"rovanta:account-verification:otp:{user.id}")
        except Exception:
            pass
        await clear_account_otp_code(user.id)
        changes.append("account verification completed by admin")
    elif payload.reopen_account_verification and not user.account_verified:
        expires_at = await reopen_account_verification_window(user, db)
        reopened_window = True
        delivery_accepted = False
        try:
            delivery = await issue_account_otp(user, db=db)
            delivery_accepted = delivery.accepted
        except Exception:
            delivery_accepted = False
        changes.append(
            f"account verification unsuspended; fresh 2-minute window opened until {expires_at.isoformat()}"
            + ("; new verification code sent" if delivery_accepted else "; new verification code pending delivery")
        )
        db.add(
            Notification(
                user_id=user.id,
                kind="account_verification_reopened",
                title="Account Unsuspended — Enter Your Verification Code",
                body=(
                    "Customer support unsuspended your account verification and opened a fresh 2-minute window. "
                    + (
                        "A new verification code is ready — enter it to activate your account."
                        if delivery_accepted
                        else "Request a new verification code on the sign-in screen to activate your account."
                    )
                ),
                link="/auth",
            )
        )

    if payload.is_admin is not None and payload.is_admin != user.is_admin:
        if user.id == admin.id and not payload.is_admin:
            raise HTTPException(status_code=400, detail="Cannot remove your own admin role")
        user.is_admin = payload.is_admin
        if payload.is_admin and (user.staff_role or "user") == "user":
            user.staff_role = "super_admin"
        elif not payload.is_admin and user.staff_role == "super_admin":
            user.staff_role = "user"
        changes.append(f"is_admin={payload.is_admin}")

    if payload.staff_role is not None and payload.staff_role != user.staff_role:
        if user.id == admin.id and payload.staff_role != "super_admin":
            raise HTTPException(status_code=400, detail="Cannot downgrade your own super_admin role")
        old_role = user.staff_role
        user.staff_role = payload.staff_role
        if payload.staff_role == "super_admin":
            user.is_admin = True
        changes.append(f"staff_role {old_role} -> {payload.staff_role}")

    if payload.custom_permissions is not None:
        user.custom_permissions = [p.strip() for p in payload.custom_permissions if p.strip()]
        changes.append("custom_permissions updated")

    if payload.clear_assigned_support_agent:
        user.assigned_support_agent_id = None
        changes.append("assigned_support_agent cleared")
    elif payload.assigned_support_agent_id is not None:
        agent = (
            await db.execute(select(User).where(User.id == payload.assigned_support_agent_id))
        ).scalar_one_or_none()
        if not agent:
            raise HTTPException(status_code=404, detail="Selected support agent user not found")
        user.assigned_support_agent_id = agent.id
        changes.append(f"assigned to support agent {agent.full_name}")

    for field in (
        "full_name",
        "phone",
        "city",
        "business_name",
        "tin_number",
        "nida_or_passport",
        "driving_licence_no",
        "residential_address",
        "account_type",
    ):
        val = getattr(payload, field)
        if val is not None:
            cleaned = val.strip() if isinstance(val, str) else val
            if cleaned == "" and field not in ("full_name", "account_type"):
                cleaned = None
            if getattr(user, field) != cleaned:
                setattr(user, field, cleaned)
                changes.append(f"{field} updated")

    if status_changed:
        # Sync owner payment profile verification status when applicable
        pay_prof = (
            await db.execute(
                select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == user.id)
            )
        ).scalar_one_or_none()
        if pay_prof:
            pay_prof.verification_status = (
                "VERIFIED" if user.verification_status == "VERIFIED" else "PENDING_REVIEW"
            )
            pay_prof.updated_at = now

        # Create real-time in-app notification for the user
        notif_titles = {
            "VERIFIED": "Identity Verified ✓ — NIDA / Licence Approved",
            "REJECTED": "Identity Verification Needs Correction",
            "SUSPENDED": "Account Suspended by MyRydeLink Administration",
            "PENDING_REVIEW": "Identity Verification Moved to Review",
            "UNVERIFIED": "Identity Verification Status Reset",
            "EXPIRED": "Identity Document Expired — Re-verification Required",
        }
        notif_bodies = {
            "VERIFIED": f"Your submitted credentials (NIDA / Driving Licence) have been verified by {admin.full_name}. Full platform trust badge is now active.",
            "REJECTED": f"Your KYC details could not be verified. {user.kyc_review_note or 'Please review your NIDA / Driving Licence number in Settings and resubmit.'}",
            "SUSPENDED": f"Your account has been suspended. {user.kyc_review_note or 'Contact MyRydeLink support for assistance.'}",
            "PENDING_REVIEW": "Your identity verification is currently under live review by the MyRydeLink compliance team.",
            "UNVERIFIED": "Please submit your NIDA / Passport or Driving Licence in Account Settings to get verified.",
            "EXPIRED": "Your identity or licence verification has expired. Please update your details in Settings.",
        }
        portal_link = "/owner" if user.account_type == "business" else "/renter"
        db.add(
            Notification(
                user_id=user.id,
                kind=f"kyc_{user.verification_status.lower()}",
                title=notif_titles.get(user.verification_status, f"Verification Status: {user.verification_status}"),
                body=notif_bodies.get(user.verification_status, user.kyc_review_note or ""),
                link=portal_link,
            )
        )

    await record_audit(
        db,
        admin,
        action="USER_KYC_VERIFIED"
        if status_changed and user.verification_status == "VERIFIED"
        else "USER_KYC_REJECTED"
        if status_changed and user.verification_status == "REJECTED"
        else "USER_GOVERNANCE_UPDATE",
        entity_type="user",
        entity_id=str(user.id),
        summary=f"Updated {user.full_name} ({user.email}): {', '.join(changes) or 'no-op'}"
        + (f" | Note: {payload.reason}" if payload.reason else ""),
        meta={"changes": changes, "reason": payload.reason, "new_status": user.verification_status},
    )
    await db.commit()
    await db.refresh(user)

    serialized = _serialize_admin_user(user)
    user_public = UserPublic.model_validate(user).model_dump(mode="json")

    # Real-time sync to both the affected user's open browser tabs and all connected Admin Panels!
    await publish_user_event(
        str(user.id),
        "account_verification_reopened" if reopened_window else "kyc_status_changed",
        {
            "verification_status": user.verification_status,
            "previous_status": old_status,
            "account_verified": user.account_verified,
            "account_verification_expires_at": serialized["account_verification_expires_at"],
            "kyc_review_note": user.kyc_review_note,
            "kyc_reviewed_at": user.kyc_reviewed_at.isoformat() if user.kyc_reviewed_at else None,
            "reviewed_by": admin.full_name,
            "user": user_public,
        },
    )
    await publish_admin_event(
        "user_updated",
        {
            "user": serialized,
            "updated_by": admin.full_name,
            "changes": changes,
            "status_changed": status_changed,
        },
    )
    if not user.account_verified:
        live_challenge = verification_challenge(
            user,
            delivery=await last_delivery_outcome(user),
            code_active=await account_has_active_otp(user.id),
            reopen_state=await verification_reopen_state(user.id),
        )
        if reopened_window:
            await publish_verification_event(
                user.email, "account_verification_reopened", live_challenge
            )
        else:
            await publish_verification_event(user.email, "verification_updated", live_challenge)

    if status_changed and user.verification_status in ("VERIFIED", "REJECTED", "SUSPENDED"):
        fire_and_forget_email(
            to_email=user.email,
            subject=f"MyRydeLink Verification Update · {user.verification_status.replace('_', ' ')}",
            headline=f"Account Verification: {user.verification_status.replace('_', ' ')}",
            badge="KYC Verification",
            body_lines=[
                f"Hi {user.full_name}, your MyRydeLink identity verification status was updated to {user.verification_status.replace('_', ' ')}.",
                user.kyc_review_note
                or (
                    "Your NIDA / Driving Licence credentials have been approved by our compliance team."
                    if user.verification_status == "VERIFIED"
                    else "Please open Settings to check or update your NIDA / Driving Licence details."
                ),
            ],
            details=[
                ("Account", user.email),
                ("NIDA / Passport", user.nida_or_passport or "Not provided"),
                ("Driving Licence", user.driving_licence_no or "Not provided"),
                ("Reviewed By", admin.full_name),
            ],
            cta_label="Open MyRydeLink",
            cta_url=f"{settings.frontend_base_url}/{'owner' if user.account_type == 'business' else 'renter'}",
        )

    return serialized


@router.delete("/users/{user_id}")
async def admin_delete_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Permanently delete a user account and cascade all owned records."""
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own currently signed-in admin account")
    if user.is_admin:
        remaining_admins = (
            await db.execute(select(func.count(User.id)).where(User.is_admin.is_(True)))
        ).scalar_one() or 0
        if remaining_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot delete the last remaining platform administrator")

    deleted_summary = {
        "id": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "account_type": user.account_type,
    }

    await db.execute(delete(User).where(User.id == user_id))
    await record_audit(
        db,
        admin,
        action="USER_DELETED",
        entity_type="user",
        entity_id=deleted_summary["id"],
        summary=f"Permanently deleted user {deleted_summary['full_name']} ({deleted_summary['email']})",
        meta=deleted_summary,
    )
    await db.commit()

    await publish_admin_event(
        "user_deleted",
        {
            "user_id": deleted_summary["id"],
            "email": deleted_summary["email"],
            "deleted_by": admin.full_name,
        },
    )
    return {"ok": True, "deleted": deleted_summary}


@router.get("/vehicles")
async def admin_list_vehicles(
    q: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    stmt = (
        select(Vehicle)
        .options(selectinload(Vehicle.owner))
        .order_by(desc(Vehicle.created_at))
    )
    if q:
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Vehicle.title.ilike(pat),
                Vehicle.plate_number.ilike(pat),
                Vehicle.city.ilike(pat),
                Vehicle.category.ilike(pat),
            )
        )
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(v.id),
            "slug": v.slug,
            "title": v.title,
            "plate_number": v.plate_number,
            "city": v.city,
            "category": v.category,
            "operating_zone": v.operating_zone,
            "cross_border_allowed": v.cross_border_allowed,
            "daily_rate_tzs": v.daily_rate_tzs,
            "deposit_tzs": v.deposit_tzs,
            "image_url": v.image_url,
            "insurance_type": v.insurance_type,
            "insurance_expires_at": v.insurance_expires_at.isoformat() if v.insurance_expires_at else None,
            "latra_expires_at": v.latra_expires_at.isoformat() if v.latra_expires_at else None,
            "roadworthiness_expires_at": v.roadworthiness_expires_at.isoformat() if v.roadworthiness_expires_at else None,
            "is_verified": v.is_verified,
            "is_available": v.is_available,
            "auto_locked_reason": v.auto_locked_reason,
            "views_count": v.views_count,
            "trips_count": v.trips_count,
            "rating_avg": float(v.rating_avg or 5.0),
            "owner_name": (v.owner.business_name or v.owner.full_name) if v.owner else "Unknown",
            "owner_email": v.owner.email if v.owner else "",
        }
        for v in rows
    ]


@router.patch("/vehicles/{vehicle_id}")
async def admin_update_vehicle(
    vehicle_id: UUID,
    payload: AdminVehicleUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    v = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not v:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    notes = []
    if payload.is_verified is not None:
        v.is_verified = payload.is_verified
        notes.append(f"verified={payload.is_verified}")
    if payload.is_available is not None:
        v.is_available = payload.is_available
        notes.append(f"available={payload.is_available}")
    if payload.auto_locked_reason is not None:
        v.auto_locked_reason = payload.auto_locked_reason.strip() or None
        if v.auto_locked_reason:
            v.is_available = False
            notes.append(f"locked: {v.auto_locked_reason}")
        else:
            notes.append("lock cleared")

    await record_audit(
        db,
        admin,
        action="VEHICLE_COMPLIANCE_ACTION",
        entity_type="vehicle",
        entity_id=str(v.id),
        summary=f"Vehicle {v.title} ({v.plate_number}): {', '.join(notes)}",
        meta=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    await publish_admin_event("vehicle_updated", {"vehicle_id": str(v.id), "plate_number": v.plate_number})
    return {
        "id": str(v.id),
        "is_verified": v.is_verified,
        "is_available": v.is_available,
        "auto_locked_reason": v.auto_locked_reason,
    }


@router.delete("/vehicles/{vehicle_id}")
async def admin_delete_vehicle(
    vehicle_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    v = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not v:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    summary = f"Removed vehicle listing {v.title} ({v.plate_number})"
    await db.delete(v)
    await record_audit(
        db,
        admin,
        action="VEHICLE_DELETED",
        entity_type="vehicle",
        entity_id=str(vehicle_id),
        summary=summary,
    )
    await db.commit()
    await publish_admin_event("vehicle_updated", {"vehicle_id": str(vehicle_id), "deleted": True})
    return {"deleted": True}


@router.get("/bookings")
async def admin_list_bookings(
    status_filter: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    stmt = (
        select(Booking)
        .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
        .order_by(desc(Booking.created_at))
    )
    if status_filter and status_filter != "ALL":
        stmt = stmt.where(Booking.status == status_filter)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(b.id),
            "booking_ref": b.booking_ref,
            "vehicle_title": b.vehicle.title if b.vehicle else "Unknown",
            "plate_number": b.vehicle.plate_number if b.vehicle else "",
            "renter_name": b.renter.full_name if b.renter else "Unknown",
            "owner_name": (b.owner.business_name or b.owner.full_name) if b.owner else "Unknown",
            "start_date": b.start_date.isoformat(),
            "end_date": b.end_date.isoformat(),
            "pickup_city": b.pickup_city,
            "dropoff_city": b.dropoff_city,
            "payment_method": b.payment_method,
            "corporate_lpo_ref": b.corporate_lpo_ref,
            "base_amount_tzs": b.base_amount_tzs,
            "deposit_tzs": b.deposit_tzs,
            "total_amount_tzs": b.total_amount_tzs,
            "status": b.status,
            "deposit_status": b.deposit_status or "HELD",
            "deposit_deducted_tzs": b.deposit_deducted_tzs or 0,
            "dispute_reason": b.dispute_reason,
            "dispute_resolution": b.dispute_resolution,
            "agreement_hash": b.agreement_hash,
            "receipt_number": b.receipt_number,
            "transaction_ref": b.transaction_ref,
            "fines": b.fines or [],
            "has_handover_inspection": bool(b.handover_inspection),
            "has_return_inspection": bool(b.return_inspection),
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }
        for b in rows
    ]


@router.patch("/bookings/{booking_id}/dispute")
async def admin_handle_dispute(
    booking_id: UUID,
    payload: AdminDisputeUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    b = (await db.execute(select(Booking).where(Booking.id == booking_id))).scalar_one_or_none()
    if not b:
        raise HTTPException(status_code=404, detail="Booking not found")

    if payload.action == "freeze":
        b.status = "DISPUTED"
        b.deposit_status = "DISPUTE_HOLD"
        b.dispute_reason = payload.reason_or_resolution
        summary = f"Froze booking {b.booking_ref} & deposit under dispute: {payload.reason_or_resolution}"
    elif payload.action == "resolve":
        deduct = min(payload.deposit_deducted_tzs, b.deposit_tzs)
        b.deposit_deducted_tzs = deduct
        b.deposit_status = "PARTIALLY_DEDUCTED" if deduct > 0 else "REFUNDED"
        b.dispute_resolution = payload.reason_or_resolution
        b.status = "COMPLETED"
        summary = f"Resolved dispute on {b.booking_ref}: deducted TZS {deduct:,} from deposit ({payload.reason_or_resolution})"
    else:
        b.status = "CANCELLED"
        b.deposit_status = "REFUNDED"
        b.dispute_resolution = payload.reason_or_resolution
        summary = f"Force-cancelled booking {b.booking_ref}: {payload.reason_or_resolution}"

    b.updated_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        admin,
        action=f"BOOKING_{payload.action.upper()}",
        entity_type="booking",
        entity_id=str(b.id),
        summary=summary,
        meta=payload.model_dump(),
    )
    await db.commit()
    await publish_admin_event("booking_updated", {"booking_id": str(b.id), "status": b.status})
    return {
        "id": str(b.id),
        "status": b.status,
        "deposit_status": b.deposit_status,
        "deposit_deducted_tzs": b.deposit_deducted_tzs,
    }


@router.get("/settings")
async def admin_get_settings(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    return await get_platform_settings(db)


@router.put("/settings")
async def admin_update_settings(
    payload: PlatformSettingsUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    data = payload.model_dump()
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "governance"))
    ).scalar_one_or_none()
    if row:
        row.value = data
        row.updated_by = admin.id
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(PlatformSetting(key="governance", value=data, updated_by=admin.id))

    await record_audit(
        db,
        admin,
        action="PLATFORM_SETTINGS_UPDATED",
        entity_type="settings",
        entity_id="governance",
        summary=f"Updated commissions ({data['individual_commission_pct']}%/{data['fleet_pro_commission_pct']}%/{data['enterprise_commission_pct']}%), e-Fine window ({data['efine_reconciliation_days']}d) & {len(data['vehicle_categories'])} vehicle category(ies)",
        meta=data,
    )
    await db.commit()
    return data


class AdminBroadcastRequest(BaseModel):
    target: str = Field(default="all", pattern="^(all|owners|renters|user)$")
    user_id: UUID | None = None
    title: str = Field(min_length=3, max_length=180)
    body: str = Field(min_length=5, max_length=1000)


@router.post("/broadcast")
async def admin_broadcast_notification(
    payload: AdminBroadcastRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    stmt = select(User.id)
    if payload.target == "owners":
        stmt = stmt.where(User.account_type == "business")
    elif payload.target == "renters":
        stmt = stmt.where(User.account_type == "individual")
    elif payload.target == "user" and payload.user_id:
        stmt = stmt.where(User.id == payload.user_id)

    recipient_ids = (await db.execute(stmt)).scalars().all()
    for uid in recipient_ids:
        await db.execute(
            text(
                """
                INSERT INTO notifications (id, user_id, kind, title, body, link, is_read)
                VALUES (gen_random_uuid(), :uid, 'admin_notice', :title, :body, '/renter', FALSE)
                """
            ),
            {"uid": uid, "title": payload.title.strip(), "body": payload.body.strip()},
        )

    await record_audit(
        db,
        admin,
        action="ADMIN_BROADCAST_SENT",
        entity_type="notification",
        entity_id=payload.target,
        summary=f"Broadcast '{payload.title.strip()}' sent to {len(recipient_ids)} user(s) ({payload.target})",
        meta={"recipient_count": len(recipient_ids), "target": payload.target},
    )
    await db.commit()
    return {"sent_to": len(recipient_ids)}


@router.get("/audit-logs")
async def admin_audit_logs(
    entity_type: str | None = Query(default=None),
    limit: int = Query(default=100, le=500),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    stmt = select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)
    if entity_type and entity_type != "ALL":
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(l.id),
            "actor_name": l.actor_name,
            "action": l.action,
            "entity_type": l.entity_type,
            "entity_id": l.entity_id,
            "summary": l.summary,
            "meta": l.meta or {},
            "created_at": l.created_at.isoformat() if l.created_at else None,
        }
        for l in rows
    ]


async def _latest_delivery_summary(db: AsyncSession, channel: str) -> dict | None:
    row = (
        await db.execute(
            select(DeliveryLog)
            .where(DeliveryLog.channel == channel)
            .order_by(desc(DeliveryLog.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()
    if not row:
        return None
    return {
        "status": row.status,
        "failure_code": row.failure_code,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/email/status")
async def admin_email_status(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    email_ready = email_delivery_ready()
    return {
        "email": {
            "provider": "resend",
            "enabled": email_ready,
            "ready": email_ready,
            "host": "api.resend.com",
            "port": 443,
            "from": email_delivery_from(),
            "frontend_url": settings.frontend_base_url,
            "last_delivery": await _latest_delivery_summary(db, "email"),
        },
        "sms": {
            "provider": settings.sms_provider or None,
            "ready": sms_delivery_ready(),
            "last_delivery": await _latest_delivery_summary(db, "sms"),
        },
    }


@router.get("/email/deliveries")
async def admin_delivery_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    rows = (
        await db.execute(select(DeliveryLog).order_by(desc(DeliveryLog.created_at)).limit(limit))
    ).scalars().all()
    admin_test_display = await _admin_test_otp_display(_admin.id)
    account_display_cache: dict[str, dict | None] = {}
    result = []
    for row in rows:
        otp_code = None
        otp_expires_at = None
        ref = row.otp_ref or ""
        if ref.startswith("account:"):
            if ref not in account_display_cache:
                try:
                    account_display_cache[ref] = await get_active_account_otp_display(
                        UUID(ref.split(":", 1)[1])
                    )
                except (ValueError, TypeError):
                    account_display_cache[ref] = None
            display = account_display_cache.get(ref)
            if display:
                otp_code = display.get("code")
                otp_expires_at = display.get("expires_at")
        elif ref == f"admin:{_admin.id}" and admin_test_display:
            otp_code = admin_test_display.get("code")
            otp_expires_at = admin_test_display.get("expires_at")
        result.append(
            {
                "id": str(row.id),
                "channel": row.channel,
                "recipient_masked": row.recipient_masked,
                "purpose": row.purpose,
                "status": row.status,
                "failure_code": row.failure_code,
                "otp_code": otp_code,
                "otp_expires_at": otp_expires_at,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
        )
    return result


@router.post("/email/test")
async def admin_send_test_email(
    payload: AdminEmailTestRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    target = (await db.execute(select(User).where(User.id == payload.user_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    rate_key = f"rovanta:admin-email-test:{admin.id}"
    if not await redis_client.set(rate_key, "1", ex=60, nx=True):
        raise HTTPException(status_code=429, detail="Wait one minute before sending another test email.")

    accepted, error = await send_email_async(
        to_email=target.email,
        subject="MyRydeLink email delivery test",
        headline="MyRydeLink email test",
        badge="Delivery Test",
        body_lines=[
            f"Hi {target.full_name}, this is a test of MyRydeLink's production email delivery.",
            "No action is required.",
        ],
        delivery_kind="admin_test",
    )
    failure_code = email_failure_code(error)
    await record_audit(
        db,
        admin,
        action="ADMIN_EMAIL_TEST",
        entity_type="email",
        entity_id=str(target.id),
        summary=f"Email test {('accepted' if accepted else 'failed')} for {mask_destination('email', target.email)}",
        meta={"status": "accepted" if accepted else "failed", "failure_code": failure_code},
    )
    await db.commit()
    return {
        "accepted": accepted,
        "recipient_masked": mask_destination("email", target.email),
        "failure_code": failure_code,
        "message": (
            "Resend accepted the test email; inbox placement is not confirmed."
            if accepted
            else "Resend did not accept the test email. Check the delivery log and Resend configuration."
        ),
    }


@router.get("/users/{user_id}/account-otp/status")
async def admin_account_otp_status(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    target = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    expires_at = target.account_verification_expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    expired = bool(expires_at and expires_at <= datetime.now(timezone.utc))
    channel = target.account_verification_channel
    destination = verification_destination(target)
    status = await account_otp_status(target)
    return {
        "account_verified": target.account_verified,
        "channel": channel,
        "destination_masked": mask_destination(channel, destination) if destination else "unknown",
        "expires_at": expires_at.isoformat() if expires_at else None,
        "expired": expired,
        **status,
        "email_ready": email_delivery_ready(),
        "phone_ready": sms_delivery_ready(),
        "has_email": bool((target.email or "").strip()),
        "has_phone": bool((target.phone or "").strip()),
        "otp_code": await get_active_account_otp_code(target),
    }


@router.post("/users/{user_id}/resend-account-otp")
async def admin_resend_account_otp(
    user_id: UUID,
    payload: AdminAccountOtpRequest | None = None,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    target = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.account_verified:
        raise HTTPException(status_code=409, detail="This account is already verified.")
    channel_override = payload.channel if payload else None
    if channel_override == "phone" and not (target.phone or "").strip():
        raise HTTPException(
            status_code=400,
            detail="This user has no phone number on file. Add a phone number in Users & KYC before sending SMS.",
        )
    # Support-triggered resend reopens a fresh 2-minute verification window for expired/suspended accounts
    delivery = await issue_account_otp(
        target,
        support_resend=True,
        reset_window=True,
        channel_override=channel_override,
        db=db,
    )
    accepted = delivery.accepted
    await db.commit()
    channel = target.account_verification_channel
    destination = verification_destination(target)
    await record_audit(
        db,
        admin,
        action="ADMIN_ACCOUNT_OTP_RESEND",
        entity_type="user",
        entity_id=str(target.id),
        summary=f"Account verification {'code' if channel == 'phone' else 'link'} resend {('accepted' if accepted else 'failed')} to {mask_destination(channel, destination)}",
        meta={
            "channel": channel,
            "delivery_accepted": accepted,
            "delivery_error_code": delivery.error_code,
            "window_reset": True,
        },
    )
    await db.commit()
    challenge = verification_challenge(
        target,
        delivery=delivery,
        code_active=await account_has_active_otp(target.id),
        reopen_state=await verification_reopen_state(target.id),
    )
    await publish_verification_event(target.email, "verification_updated", challenge)
    try:
        await publish_user_event(
            str(target.id),
            "verification_updated",
            {"account_verification_expires_at": challenge["expires_at"], "code_active": challenge["code_active"]},
        )
    except Exception:
        pass
    return challenge


@router.post("/otp/test")
async def admin_send_test_otp(
    payload: AdminOtpTestRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if payload.channel == "email":
        if not email_delivery_ready():
            raise HTTPException(
                status_code=503,
                detail="Email delivery is not configured. Set RESEND_API_KEY, RESEND_FROM_EMAIL and FRONTEND_URL first.",
            )
        destination = payload.destination.strip().lower()
        local, separator, domain = destination.partition("@")
        if not separator or not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
            raise HTTPException(status_code=400, detail="Enter a valid email address.")
    else:
        if not sms_delivery_ready():
            raise HTTPException(
                status_code=503,
                detail="SMS delivery is not configured. Set Africa's Talking SMS environment variables first.",
            )
        try:
            destination = normalize_tanzanian_phone(payload.destination)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    cooldown_key = f"rovanta:admin-otp-test-cooldown:{admin.id}:{payload.channel}"
    if not await redis_client.set(
        cooldown_key, "1", ex=ADMIN_TEST_OTP_COOLDOWN_SECONDS, nx=True
    ):
        raise HTTPException(
            status_code=429,
            detail="Wait a few seconds before sending another test OTP on this channel.",
        )

    code = f"{secrets.randbelow(1_000_000):06d}"
    key = _admin_test_otp_key(admin.id)
    await redis_client.hset(
        key,
        mapping={"code_hash": _admin_test_otp_hash(admin.id, code), "attempts": "0"},
    )
    await redis_client.expire(key, ADMIN_TEST_OTP_TTL_SECONDS)
    masked = mask_destination(payload.channel, destination)
    display_expires_at = datetime.now(timezone.utc) + timedelta(seconds=ADMIN_TEST_OTP_TTL_SECONDS)
    await redis_client.set(
        _admin_test_otp_code_key(admin.id),
        json.dumps(
            {
                "code": code,
                "channel": payload.channel,
                "recipient_masked": masked,
                "expires_at": display_expires_at.isoformat(),
            }
        ),
        ex=ADMIN_TEST_OTP_TTL_SECONDS,
    )

    if payload.channel == "email":
        accepted, error = await send_email_async(
            to_email=destination,
            subject="MyRydeLink test OTP code",
            headline="MyRydeLink OTP delivery test",
            badge="Admin OTP Test",
            body_lines=[
                f"Hi {admin.full_name}, use the 6-digit test code below to confirm end-to-end OTP delivery.",
                "This code expires in 10 minutes and is only for admin delivery testing.",
            ],
            highlight_code=code,
            highlight_label="Test 6-Digit OTP",
            delivery_kind="admin_test",
            otp_ref=f"admin:{admin.id}",
        )
    else:
        accepted, error = await send_sms_async(
            destination,
            f"MyRydeLink admin test OTP: {code}. Expires in 10 minutes. Never share this code.",
            purpose="admin_test",
            otp_ref=f"admin:{admin.id}",
        )

    failure_code = email_failure_code(error)
    await record_audit(
        db,
        admin,
        action="ADMIN_OTP_TEST",
        entity_type="otp",
        entity_id=str(admin.id),
        summary=f"Test OTP {('accepted' if accepted else 'failed')} via {payload.channel} to {masked}",
        meta={
            "channel": payload.channel,
            "status": "accepted" if accepted else "failed",
            "failure_code": failure_code,
        },
    )
    await db.commit()
    return {
        "accepted": accepted,
        "channel": payload.channel,
        "destination_masked": masked,
        "failure_code": failure_code,
        "expires_in_seconds": ADMIN_TEST_OTP_TTL_SECONDS,
        "code": code,
        "otp_expires_at": display_expires_at.isoformat(),
        "message": (
            "The provider accepted the test OTP. Enter the received code below to verify end-to-end delivery."
            if accepted
            else "The provider did not accept the test OTP. Check the delivery log and channel configuration."
        ),
    }


@router.post("/otp/test/verify")
async def admin_verify_test_otp(
    payload: AdminOtpTestVerifyRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    key = _admin_test_otp_key(admin.id)
    result = await verify_stored_otp(key, _admin_test_otp_hash(admin.id, payload.code))
    if result == -1:
        raise HTTPException(
            status_code=410,
            detail="Too many incorrect attempts. Send a new test OTP.",
        )
    if result != 1:
        raise HTTPException(status_code=400, detail="The test OTP is incorrect or expired.")
    try:
        await redis_client.delete(_admin_test_otp_code_key(admin.id))
    except Exception:
        pass
    await record_audit(
        db,
        admin,
        action="ADMIN_OTP_TEST_VERIFIED",
        entity_type="otp",
        entity_id=str(admin.id),
        summary="Admin test OTP verified end-to-end",
        meta={},
    )
    await db.commit()
    return {"verified": True, "message": "Test OTP verified successfully."}
