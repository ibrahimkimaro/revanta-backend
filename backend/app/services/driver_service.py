from __future__ import annotations

import base64
from datetime import date, datetime, timezone
import hashlib
import hmac
import json
import math
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models import AuditLog, DriverProfile, Notification, PlatformSetting, User
from app.services.email_service import fire_and_forget_email

PRIVATE_DRIVER_DOCS_DIR = Path("/app/private_driver_docs")

DEFAULT_DRIVER_PRICING = {
    "one_way_base_tzs": 25000,
    "return_trip_base_tzs": 45000,
    "hourly_rate_tzs": 18000,
    "half_day_rate_tzs": 65000,
    "full_day_rate_tzs": 110000,
    "long_distance_per_km_tzs": 1500,
    "per_km_tzs": 1200,
    "extra_stop_fee_tzs": 5000,
    "waiting_fee_per_15m_tzs": 5000,
    "overtime_per_hour_tzs": 20000,
    "cancellation_fee_tzs": 10000,
    "commission_pct": 12.0,
    "cancellation_policy_text": (
        "Free cancellation before driver dispatch; TZS 10,000 dispatch fee once driver is en route."
    ),
}

ALLOWED_APPLICATION_STATUSES = {
    "DRAFT",
    "SUBMITTED",
    "UNDER_REVIEW",
    "ADDITIONAL_INFORMATION_REQUIRED",
    "APPROVED",
    "REJECTED",
    "SUSPENDED",
    "EXPIRED",
}

AUTHORIZED_TRACKING_STATUSES = {
    "DRIVER_ARRIVING",
    "DRIVER_ARRIVED",
    "HANDOVER_PENDING",
    "TRIP_IN_PROGRESS",
    "DESTINATION_REACHED",
    "HANDOVER_COMPLETED",
}

ASSIGNED_DRIVER_VISIBLE_STATUSES = {
    "DRIVER_ACCEPTED",
    "DRIVER_ASSIGNED",
    "DRIVER_ARRIVING",
    "DRIVER_ARRIVED",
    "HANDOVER_PENDING",
    "TRIP_IN_PROGRESS",
    "DESTINATION_REACHED",
    "HANDOVER_COMPLETED",
    "COMPLETED",
    "DISPUTED",
}

ALLOWED_DRIVER_BOOKING_TRANSITIONS = {
    "DRAFT": {"PENDING_DRIVER", "CANCELLED"},
    "PENDING_DRIVER": {"DRIVER_ACCEPTED", "DRIVER_ASSIGNED", "DRIVER_DECLINED", "CANCELLED", "EXPIRED"},
    "DRIVER_DECLINED": {"PENDING_DRIVER", "CANCELLED"},
    "DRIVER_ACCEPTED": {"DRIVER_ASSIGNED", "DRIVER_ARRIVING", "CANCELLED"},
    "DRIVER_ASSIGNED": {"DRIVER_ARRIVING", "DRIVER_ARRIVED", "CANCELLED", "DISPUTED"},
    "DRIVER_ARRIVING": {"DRIVER_ARRIVED", "CANCELLED", "DISPUTED"},
    "DRIVER_ARRIVED": {"HANDOVER_PENDING", "CANCELLED", "DISPUTED"},
    "HANDOVER_PENDING": {"TRIP_IN_PROGRESS", "CANCELLED", "DISPUTED"},
    "TRIP_IN_PROGRESS": {"DESTINATION_REACHED", "DISPUTED"},
    "DESTINATION_REACHED": {"HANDOVER_COMPLETED", "COMPLETED", "DISPUTED"},
    "HANDOVER_COMPLETED": {"COMPLETED", "DISPUTED"},
    "DISPUTED": {"COMPLETED", "CANCELLED"},
}


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1 - a))), 2)


def estimate_route_distance_km(
    pickup_lat: float,
    pickup_lng: float,
    dest_lat: float,
    dest_lng: float,
    stops: list[dict] | None = None,
) -> float:
    pts: list[tuple[float, float]] = [(pickup_lat, pickup_lng)]
    for s in stops or []:
        if s.get("lat") is not None and s.get("lng") is not None:
            pts.append((float(s["lat"]), float(s["lng"])))
    pts.append((dest_lat, dest_lng))
    total = 0.0
    for i in range(len(pts) - 1):
        # Road-distance factor (~1.25x straight-line distance in TZ urban/highway corridors)
        total += haversine_km(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1]) * 1.25
    return round(max(1.5, total), 2)


def estimate_eta_minutes(
    driver_lat: float | None,
    driver_lng: float | None,
    target_lat: float,
    target_lng: float,
) -> int:
    if driver_lat is None or driver_lng is None:
        return 18
    dist = haversine_km(driver_lat, driver_lng, target_lat, target_lng)
    # Average urban speed ~28 km/h
    return max(5, min(180, int(round((dist / 28.0) * 60)) + 4))


def point_distance_from_corridor_km(
    lat: float,
    lng: float,
    a_lat: float,
    a_lng: float,
    b_lat: float,
    b_lng: float,
) -> float:
    """Approximate cross-track distance in km from point to pickup->destination segment."""
    ab = haversine_km(a_lat, a_lng, b_lat, b_lng)
    if ab < 0.2:
        return haversine_km(lat, lng, a_lat, a_lng)
    ap = haversine_km(a_lat, a_lng, lat, lng)
    bp = haversine_km(b_lat, b_lng, lat, lng)
    # Triangle area via Heron's formula -> altitude = 2*area/ab
    s = (ab + ap + bp) / 2.0
    area_sq = max(0.0, s * (s - ab) * (s - ap) * (s - bp))
    if ap ** 2 > ab ** 2 + bp ** 2:
        return bp
    if bp ** 2 > ab ** 2 + ap ** 2:
        return ap
    return round((2.0 * math.sqrt(area_sq)) / ab, 2)


def mask_identity_number(doc_number: str | None) -> str | None:
    if not doc_number:
        return None
    cleaned = doc_number.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"{'*' * max(4, len(cleaned) - 4)}{cleaned[-4:]}"


def is_driver_licence_valid(prof: DriverProfile) -> bool:
    if not prof.licence_expiry_date:
        return False
    return prof.licence_expiry_date >= date.today()


def is_driver_eligible(prof: DriverProfile, require_available: bool = True) -> bool:
    if prof.application_status != "APPROVED":
        return False
    if not is_driver_licence_valid(prof):
        return False
    if require_available and not prof.is_available:
        return False
    return True


async def get_driver_pricing(db: AsyncSession) -> dict:
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "driver_pricing"))
    ).scalar_one_or_none()
    merged = dict(DEFAULT_DRIVER_PRICING)
    if row and isinstance(row.value, dict):
        merged.update(row.value)
    return merged


def calculate_driver_quote(
    pricing: dict,
    booking_type: str,
    distance_km: float,
    duration_hours: int,
    stops_count: int = 0,
    waiting_minutes: int = 0,
    overtime_hours: int = 0,
) -> dict:
    bt = booking_type.upper()
    dist = max(1.0, float(distance_km))
    hrs = max(1, int(duration_hours))

    base_fare = 0
    distance_fee = 0
    if bt == "ONE_WAY":
        base_fare = int(pricing["one_way_base_tzs"])
        distance_fee = int(round(max(0.0, dist - 5.0) * int(pricing["per_km_tzs"])))
    elif bt == "RETURN_TRIP":
        base_fare = int(pricing["return_trip_base_tzs"])
        distance_fee = int(round(max(0.0, dist - 5.0) * int(pricing["per_km_tzs"]) * 1.6))
    elif bt == "HOURLY":
        base_fare = int(pricing["hourly_rate_tzs"]) * hrs
        distance_fee = int(round(max(0.0, dist - 15.0) * int(pricing["per_km_tzs"])))
    elif bt == "HALF_DAY":
        base_fare = int(pricing["half_day_rate_tzs"])
        distance_fee = int(round(max(0.0, dist - 40.0) * int(pricing["per_km_tzs"])))
    elif bt == "FULL_DAY":
        base_fare = int(pricing["full_day_rate_tzs"])
        distance_fee = int(round(max(0.0, dist - 80.0) * int(pricing["per_km_tzs"])))
    elif bt == "LONG_DISTANCE":
        base_fare = int(pricing["full_day_rate_tzs"])
        distance_fee = int(round(dist * int(pricing["long_distance_per_km_tzs"])))
    elif bt == "MULTI_STOP":
        base_fare = int(pricing["one_way_base_tzs"])
        distance_fee = int(round(dist * int(pricing["per_km_tzs"])))
    else:  # SCHEDULED
        base_fare = int(pricing["one_way_base_tzs"])
        distance_fee = int(round(max(0.0, dist - 5.0) * int(pricing["per_km_tzs"])))

    stops_fee = max(0, int(stops_count)) * int(pricing["extra_stop_fee_tzs"])
    waiting_fee = (max(0, int(waiting_minutes)) // 15) * int(pricing["waiting_fee_per_15m_tzs"])
    overtime_fee = max(0, int(overtime_hours)) * int(pricing["overtime_per_hour_tzs"])

    total = base_fare + distance_fee + stops_fee + waiting_fee + overtime_fee
    comm_pct = float(pricing.get("commission_pct", 12.0))
    commission = int(round(total * (comm_pct / 100.0)))
    driver_earnings = max(0, total - commission)

    return {
        "base_fare_tzs": base_fare,
        "distance_fee_tzs": distance_fee,
        "stops_fee_tzs": stops_fee,
        "waiting_fee_tzs": waiting_fee,
        "overtime_fee_tzs": overtime_fee,
        "platform_commission_tzs": commission,
        "driver_earnings_tzs": driver_earnings,
        "total_amount_tzs": total,
        "commission_pct": comm_pct,
        "cancellation_policy": pricing.get("cancellation_policy_text", DEFAULT_DRIVER_PRICING["cancellation_policy_text"]),
    }


def sign_driver_doc_token(
    profile_id: str,
    doc_field: str,
    stored_path: str,
    viewer_id: str,
    ttl_seconds: int = 300,
) -> tuple[str, int]:
    """Create HMAC-SHA256 signed, time-limited (5 min) token for private driver document download."""
    exp = int(datetime.now(timezone.utc).timestamp()) + ttl_seconds
    payload = {
        "pid": profile_id,
        "fld": doc_field,
        "pth": stored_path,
        "vid": viewer_id,
        "exp": exp,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}", exp


def verify_driver_doc_token(token: str) -> dict | None:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(
            settings.jwt_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(datetime.now(timezone.utc).timestamp()):
            return None
        return payload
    except Exception:
        return None


async def push_driver_notification(
    db: AsyncSession,
    user_id: UUID,
    kind: str,
    title: str,
    body: str,
    link: str,
    booking_id: UUID | None = None,
    email_to: str | None = None,
    email_badge: str | None = None,
    email_details: list[tuple[str, str]] | None = None,
    cta_label: str | None = None,
) -> None:
    db.add(
        Notification(
            user_id=user_id,
            kind=kind,
            title=title[:200],
            body=body,
            link=link,
            booking_id=booking_id,
            is_read=False,
        )
    )
    if email_to:
        fire_and_forget_email(
            to_email=email_to,
            subject=title,
            headline=title,
            badge=email_badge or "ROVANTA Pro Driver",
            body_lines=[body],
            details=email_details,
            cta_label=cta_label or "Open ROVANTA",
            cta_url=f"{settings.app_public_url}{link}",
        )


async def record_driver_audit(
    db: AsyncSession,
    actor: User,
    action: str,
    entity_type: str,
    entity_id: str | UUID,
    summary: str,
    meta: dict | None = None,
) -> None:
    db.add(
        AuditLog(
            actor_id=actor.id,
            actor_name=actor.business_name or actor.full_name,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id),
            summary=summary,
            meta=meta or {},
        )
    )
