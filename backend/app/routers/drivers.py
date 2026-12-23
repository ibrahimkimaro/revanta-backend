from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import random
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user
from app.database import get_db
from app.models import (
    CustomerVehicle,
    DriverBooking,
    DriverIncident,
    DriverProfile,
    PlatformSetting,
    User,
    VerificationDocument,
)
from app.routers.admin import require_admin
from app.routers.uploads import _matches_magic
from app.services.driver_service import (
    ALLOWED_APPLICATION_STATUSES,
    calculate_driver_quote,
    estimate_eta_minutes,
    estimate_route_distance_km,
    get_driver_pricing,
    haversine_km,
    is_driver_eligible,
    is_driver_licence_valid,
    push_driver_notification,
    record_driver_audit,
    sign_driver_doc_token,
    verify_driver_doc_token,
)
from app.security import (
    decrypt_file_bytes,
    encrypt_file_bytes,
    evaluate_abac_policy,
    mask_sensitive,
)
from app.services.email_service import send_email_async
from app.services.realtime_sync import publish_admin_event, publish_user_event
from app.services.storage_service import storage_service

router = APIRouter(prefix="/api/drivers", tags=["drivers"])

DOC_ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
}
DOC_MAX_BYTES = 5 * 1024 * 1024  # 5 MB

DOC_FIELD_ATTR = {
    "identity_front": "identity_doc_front_path",
    "identity_back": "identity_doc_back_path",
    "selfie_liveness": "selfie_liveness_path",
    "licence_photo": "licence_photo_path",
}


# ==============================================================================
# PYDANTIC SCHEMAS
# ==============================================================================


class CustomerVehicleIn(BaseModel):
    make: str = Field(min_length=2, max_length=60)
    model: str = Field(min_length=1, max_length=80)
    year: int = Field(default=2020, ge=1985, le=2028)
    plate_number: str = Field(min_length=3, max_length=32)
    color: str = Field(default="Silver", max_length=40)
    category: str = Field(default="SUV", max_length=40)
    transmission: str = Field(default="Automatic", pattern="^(Automatic|Manual)$")
    fuel_type: str = Field(default="Petrol", max_length=24)
    current_fuel_level: str = Field(default="3/4 (75%)", max_length=32)
    odometer_km: int = Field(default=0, ge=0)
    photos: list[str] = Field(default_factory=list)
    special_instructions: str | None = Field(default=None, max_length=1000)


class CustomerVehiclePatch(BaseModel):
    make: str | None = None
    model: str | None = None
    year: int | None = Field(default=None, ge=1985, le=2028)
    plate_number: str | None = None
    color: str | None = None
    category: str | None = None
    transmission: str | None = Field(default=None, pattern="^(Automatic|Manual)$")
    fuel_type: str | None = None
    current_fuel_level: str | None = None
    odometer_km: int | None = Field(default=None, ge=0)
    photos: list[str] | None = None
    special_instructions: str | None = None


class DriverEstimateRequest(BaseModel):
    booking_type: str = Field(
        default="ONE_WAY",
        pattern="^(ONE_WAY|RETURN_TRIP|HOURLY|HALF_DAY|FULL_DAY|LONG_DISTANCE|SCHEDULED|MULTI_STOP)$",
    )
    pickup_lat: float
    pickup_lng: float
    dest_lat: float
    dest_lng: float
    stops: list[dict] = Field(default_factory=list)
    duration_hours: int = Field(default=2, ge=1, le=72)


class DriverProfileUpsertRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=160)
    profile_photo_url: str | None = Field(default=None, max_length=500)
    date_of_birth: date | None = None
    residential_address: str | None = Field(default=None, max_length=255)
    emergency_contact_name: str | None = Field(default=None, max_length=140)
    emergency_contact_phone: str | None = Field(default=None, max_length=32)
    phone: str | None = Field(default=None, max_length=32)
    identity_doc_type: str | None = Field(default=None, pattern="^(NIDA|PASSPORT|NATIONAL_ID)$")
    identity_doc_number: str | None = Field(default=None, max_length=80)
    identity_doc_front_path: str | None = Field(default=None, max_length=500)
    identity_doc_back_path: str | None = Field(default=None, max_length=500)
    selfie_liveness_path: str | None = Field(default=None, max_length=500)
    licence_number: str | None = Field(default=None, max_length=64)
    licence_photo_path: str | None = Field(default=None, max_length=500)
    licence_categories: list[str] | None = None
    licence_expiry_date: date | None = None
    years_experience: int | None = Field(default=None, ge=0, le=60)
    transmission_capability: str | None = Field(default=None, pattern="^(both|automatic|manual)$")
    vehicle_categories: list[str] | None = None
    bio: str | None = Field(default=None, max_length=2000)
    previous_employers: list[str] | None = None
    languages: list[str] | None = None
    training_certificates: list[dict] | None = None
    references_list: list[dict] | None = None
    working_hours: dict | None = None
    service_areas: list[str] | None = None
    base_city: str | None = Field(default=None, max_length=80)
    payout_provider: str | None = Field(default=None, max_length=40)
    payout_number: str | None = Field(default=None, max_length=32)
    payout_account_name: str | None = Field(default=None, max_length=160)
    location_consent: bool | None = None
    data_processing_consent: bool | None = None


class DriverAvailabilityUpdate(BaseModel):
    is_available: bool | None = None
    working_hours: dict | None = None
    service_areas: list[str] | None = None
    base_city: str | None = None
    current_lat: float | None = Field(default=None, ge=-90, le=90)
    current_lng: float | None = Field(default=None, ge=-180, le=180)
    location_consent: bool | None = None


class PhoneOtpVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class AdminDriverReviewRequest(BaseModel):
    status: str = Field(
        pattern="^(UNDER_REVIEW|ADDITIONAL_INFORMATION_REQUIRED|APPROVED|REJECTED|SUSPENDED|EXPIRED)$"
    )
    notes: str = Field(min_length=3, max_length=1200)
    requested_documents_note: str | None = Field(default=None, max_length=800)


class DriverPricingUpdateRequest(BaseModel):
    one_way_base_tzs: int = Field(ge=5000)
    return_trip_base_tzs: int = Field(ge=5000)
    hourly_rate_tzs: int = Field(ge=5000)
    half_day_rate_tzs: int = Field(ge=10000)
    full_day_rate_tzs: int = Field(ge=15000)
    long_distance_per_km_tzs: int = Field(ge=200)
    per_km_tzs: int = Field(ge=200)
    extra_stop_fee_tzs: int = Field(ge=0)
    waiting_fee_per_15m_tzs: int = Field(ge=0)
    overtime_per_hour_tzs: int = Field(ge=0)
    cancellation_fee_tzs: int = Field(ge=0)
    commission_pct: float = Field(ge=0, le=40)
    cancellation_policy_text: str = Field(min_length=5, max_length=500)


class AdminIncidentUpdateRequest(BaseModel):
    status: str = Field(pattern="^(OPEN|INVESTIGATING|RESOLVED)$")
    admin_notes: str = Field(min_length=3, max_length=1500)


class AdminDriverBookingActionRequest(BaseModel):
    action: str = Field(pattern="^(resolve_dispute|cancel|adjust_fees)$")
    notes: str = Field(min_length=3, max_length=1200)
    waiting_fee_tzs: int | None = Field(default=None, ge=0)
    overtime_fee_tzs: int | None = Field(default=None, ge=0)


# ==============================================================================
# SERIALIZERS (STRICT SEPARATION: PUBLIC vs SELF vs ADMIN)
# ==============================================================================


def _serialize_customer_vehicle(v: CustomerVehicle) -> dict:
    return {
        "id": str(v.id),
        "owner_user_id": str(v.owner_user_id),
        "make": v.make,
        "model": v.model,
        "year": v.year,
        "plate_number": v.plate_number,
        "color": v.color,
        "category": v.category,
        "transmission": v.transmission,
        "fuel_type": v.fuel_type,
        "current_fuel_level": v.current_fuel_level,
        "odometer_km": v.odometer_km,
        "photos": v.photos or [],
        "special_instructions": v.special_instructions,
        "created_at": v.created_at.isoformat() if v.created_at else None,
    }


def _serialize_public_driver(
    prof: DriverProfile,
    pickup_lat: float | None = None,
    pickup_lng: float | None = None,
    estimated_price_tzs: int | None = None,
    reviews: list[dict] | None = None,
) -> dict:
    """
    Strictly public driver profile for marketplace discovery.
    NEVER exposes passport numbers, NIDA numbers, private residential addresses,
    phone/email (until assigned), or private KYC document file paths!
    """
    dist_km = None
    eta_min = 15
    if pickup_lat is not None and pickup_lng is not None and prof.current_lat is not None and prof.current_lng is not None:
        dist_km = haversine_km(prof.current_lat, prof.current_lng, pickup_lat, pickup_lng)
        eta_min = estimate_eta_minutes(prof.current_lat, prof.current_lng, pickup_lat, pickup_lng)

    badges = ["Verified Pro Driver"]
    if prof.identity_verified:
        badges.append("ID Verified")
    if is_driver_licence_valid(prof):
        badges.append("Active Licence")
    if prof.years_experience >= 5:
        badges.append(f"{prof.years_experience}+ Yrs Exp")
    if prof.training_certificates:
        badges.append("Defensive Driving Certified")

    return {
        "profile_id": str(prof.id),
        "driver_user_id": str(prof.user_id),
        "display_name": prof.display_name,
        "profile_photo_url": prof.profile_photo_url or (prof.user.avatar_url if prof.user else None),
        "badges": badges,
        "years_experience": prof.years_experience,
        "licence_categories": prof.licence_categories or ["B"],
        "transmission_capability": prof.transmission_capability,
        "vehicle_categories": prof.vehicle_categories or ["Sedan", "SUV"],
        "languages": prof.languages or ["English", "Swahili"],
        "bio": prof.bio,
        "training_certificates": [
            {"title": c.get("title"), "issuer": c.get("issuer"), "year": c.get("year")}
            for c in (prof.training_certificates or [])
            if isinstance(c, dict)
        ],
        "base_city": prof.base_city,
        "service_areas": prof.service_areas or [prof.base_city],
        "working_hours": prof.working_hours or {},
        "is_available": bool(prof.is_available and is_driver_eligible(prof, require_available=False)),
        "rating_avg": float(prof.rating_avg or 5.0),
        "completed_bookings_count": prof.completed_bookings_count or 0,
        "distance_km": dist_km,
        "eta_minutes": eta_min,
        "estimated_price_tzs": estimated_price_tzs,
        # Approximate area marker (rounded to ~500m for privacy until assigned)
        "approx_lat": round(prof.current_lat, 3) if prof.current_lat is not None else None,
        "approx_lng": round(prof.current_lng, 3) if prof.current_lng is not None else None,
        "reviews": reviews if reviews is not None else [],
    }


def _serialize_driver_full(prof: DriverProfile, include_admin_fields: bool = False) -> dict:
    days_to_expiry = None
    if prof.licence_expiry_date:
        days_to_expiry = (prof.licence_expiry_date - date.today()).days

    data = {
        "id": str(prof.id),
        "user_id": str(prof.user_id),
        "application_status": prof.application_status,
        "display_name": prof.display_name,
        "email": prof.user.email if prof.user else None,
        "phone": prof.user.phone if prof.user else None,
        "profile_photo_url": prof.profile_photo_url or (prof.user.avatar_url if prof.user else None),
        "date_of_birth": prof.date_of_birth.isoformat() if prof.date_of_birth else None,
        "residential_address": prof.residential_address,
        "emergency_contact_name": prof.emergency_contact_name,
        "emergency_contact_phone": prof.emergency_contact_phone,
        "phone_verified": bool(prof.phone_verified_at),
        "identity_doc_type": prof.identity_doc_type,
        "identity_doc_number": prof.identity_doc_number,
        "identity_verified": prof.identity_verified,
        "nida_verification_status": getattr(prof, "_nida_status", "VERIFIED" if prof.identity_verified else "NOT_SUBMITTED"),
        "licence_verification_status": getattr(prof, "_licence_status", "NOT_SUBMITTED"),
        "has_identity_front": bool(prof.identity_doc_front_path),
        "has_identity_back": bool(prof.identity_doc_back_path),
        "has_selfie_liveness": bool(prof.selfie_liveness_path),
        "has_licence_photo": bool(prof.licence_photo_path),
        "licence_number": prof.licence_number,
        "licence_categories": prof.licence_categories or [],
        "licence_expiry_date": prof.licence_expiry_date.isoformat() if prof.licence_expiry_date else None,
        "licence_days_to_expiry": days_to_expiry,
        "licence_expired": bool(days_to_expiry is not None and days_to_expiry < 0),
        "years_experience": prof.years_experience,
        "transmission_capability": prof.transmission_capability,
        "vehicle_categories": prof.vehicle_categories or [],
        "bio": prof.bio,
        "previous_employers": prof.previous_employers or [],
        "languages": prof.languages or [],
        "training_certificates": prof.training_certificates or [],
        "references_list": prof.references_list or [],
        "is_available": prof.is_available,
        "eligible_for_bookings": is_driver_eligible(prof, require_available=False),
        "working_hours": prof.working_hours or {},
        "service_areas": prof.service_areas or [],
        "base_city": prof.base_city,
        "current_lat": prof.current_lat,
        "current_lng": prof.current_lng,
        "last_location_at": prof.last_location_at.isoformat() if prof.last_location_at else None,
        "location_consent": prof.location_consent,
        "data_processing_consent": prof.data_processing_consent,
        "payout_provider": prof.payout_provider,
        "payout_number": prof.payout_number,
        "payout_account_name": prof.payout_account_name,
        "admin_review_notes": prof.admin_review_notes,
        "requested_documents_note": prof.requested_documents_note,
        "verified_at": prof.verified_at.isoformat() if prof.verified_at else None,
        "verification_history": prof.verification_history or [],
        "rating_avg": float(prof.rating_avg or 5.0),
        "completed_bookings_count": prof.completed_bookings_count or 0,
        "created_at": prof.created_at.isoformat() if prof.created_at else None,
        "updated_at": prof.updated_at.isoformat() if prof.updated_at else None,
    }
    if include_admin_fields:
        data["documents_meta"] = {
            "identity_front": bool(prof.identity_doc_front_path),
            "identity_back": bool(prof.identity_doc_back_path),
            "selfie_liveness": bool(prof.selfie_liveness_path),
            "licence_photo": bool(prof.licence_photo_path),
        }
    return data


async def _sync_driver_profile_with_verifications(
    db: AsyncSession, prof: DriverProfile, user: User
) -> DriverProfile:
    """Keep DriverProfile automatically synced with the same user's VerificationDocuments (NIDA & Driving Licence)."""
    v_docs = (
        await db.execute(
            select(VerificationDocument)
            .where(
                VerificationDocument.user_id == user.id,
                VerificationDocument.doc_type.in_(["nida", "driving_licence"]),
            )
            .order_by(desc(VerificationDocument.updated_at))
        )
    ).scalars().all()

    nida_doc = next((d for d in v_docs if d.doc_type == "nida"), None)
    lic_doc = next((d for d in v_docs if d.doc_type == "driving_licence"), None)

    changed = False
    # Always keep personal basics synced with the same User account
    if user.avatar_url and not prof.profile_photo_url:
        prof.profile_photo_url = user.avatar_url
        changed = True
    if user.date_of_birth and not prof.date_of_birth:
        prof.date_of_birth = user.date_of_birth
        changed = True
    if user.residential_address and not prof.residential_address:
        prof.residential_address = user.residential_address
        changed = True

    if nida_doc:
        if nida_doc.document_number and "*" not in nida_doc.document_number and not prof.identity_doc_number:
            prof.identity_doc_number = nida_doc.document_number
            prof.identity_doc_type = "NIDA"
            changed = True
        if nida_doc.image_path and not prof.identity_doc_front_path:
            prof.identity_doc_front_path = nida_doc.image_path
            changed = True
        if nida_doc.back_image_path and not prof.identity_doc_back_path:
            prof.identity_doc_back_path = nida_doc.back_image_path
            changed = True
        if nida_doc.status == "VERIFIED" and not prof.identity_verified:
            prof.identity_verified = True
            changed = True
    elif user.nida_or_passport and not prof.identity_doc_number:
        prof.identity_doc_number = user.nida_or_passport
        changed = True

    if lic_doc:
        if lic_doc.document_number and "*" not in lic_doc.document_number and not prof.licence_number:
            prof.licence_number = lic_doc.document_number
            changed = True
        if lic_doc.expires_at and not prof.licence_expiry_date:
            prof.licence_expiry_date = lic_doc.expires_at
            changed = True
        if lic_doc.licence_categories and not prof.licence_categories:
            prof.licence_categories = lic_doc.licence_categories
            changed = True
        if lic_doc.image_path and not prof.licence_photo_path:
            prof.licence_photo_path = lic_doc.image_path
            changed = True
    elif user.driving_licence_no and not prof.licence_number:
        prof.licence_number = user.driving_licence_no
        changed = True

    # Auto-approve driver profile if both NIDA & Driving Licence are VERIFIED on the same user account
    if (
        nida_doc
        and nida_doc.status == "VERIFIED"
        and lic_doc
        and lic_doc.status == "VERIFIED"
        and prof.application_status in ("DRAFT", "SUBMITTED", "UNDER_REVIEW")
    ):
        prof.application_status = "APPROVED"
        prof.verified_at = prof.verified_at or datetime.now(timezone.utc)
        changed = True

    if changed:
        await db.commit()
        await db.refresh(prof)
        prof.user = user

    setattr(
        prof,
        "_nida_status",
        nida_doc.status if nida_doc else ("VERIFIED" if prof.identity_verified else "NOT_SUBMITTED"),
    )
    setattr(prof, "_licence_status", lic_doc.status if lic_doc else "NOT_SUBMITTED")
    return prof


async def _get_or_create_driver_profile(db: AsyncSession, user: User) -> DriverProfile:
    prof = (
        await db.execute(
            select(DriverProfile)
            .options(selectinload(DriverProfile.user))
            .where(DriverProfile.user_id == user.id)
        )
    ).scalar_one_or_none()
    if prof:
        return await _sync_driver_profile_with_verifications(db, prof, user)
    prof = DriverProfile(
        user_id=user.id,
        application_status="DRAFT",
        display_name=user.full_name,
        profile_photo_url=user.avatar_url,
        date_of_birth=user.date_of_birth,
        residential_address=user.residential_address,
        emergency_contact_name=user.emergency_contact_name,
        emergency_contact_phone=user.emergency_contact_phone,
        identity_doc_number=user.nida_or_passport,
        licence_number=user.driving_licence_no,
        licence_categories=["B"],
        vehicle_categories=["Sedan", "SUV"],
        languages=["English", "Swahili"],
        base_city=user.city or "Dar es Salaam",
        service_areas=[user.city or "Dar es Salaam"],
        payout_account_name=user.full_name,
        payout_number=user.phone,
    )
    db.add(prof)
    await db.commit()
    await db.refresh(prof)
    prof.user = user
    return await _sync_driver_profile_with_verifications(db, prof, user)


# ==============================================================================
# 1. CUSTOMER PERSONAL VEHICLES (FOR HIRE A DRIVER)
# ==============================================================================


@router.get("/my-vehicles")
async def list_my_customer_vehicles(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        await db.execute(
            select(CustomerVehicle)
            .where(CustomerVehicle.owner_user_id == current_user.id, CustomerVehicle.is_active.is_(True))
            .order_by(desc(CustomerVehicle.created_at))
        )
    ).scalars().all()
    return [_serialize_customer_vehicle(v) for v in rows]


@router.post("/my-vehicles", status_code=status.HTTP_201_CREATED)
async def create_customer_vehicle(
    payload: CustomerVehicleIn,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    v = CustomerVehicle(
        owner_user_id=current_user.id,
        make=payload.make.strip(),
        model=payload.model.strip(),
        year=payload.year,
        plate_number=payload.plate_number.strip().upper(),
        color=payload.color.strip(),
        category=payload.category.strip(),
        transmission=payload.transmission,
        fuel_type=payload.fuel_type.strip(),
        current_fuel_level=payload.current_fuel_level.strip(),
        odometer_km=payload.odometer_km,
        photos=payload.photos,
        special_instructions=payload.special_instructions.strip() if payload.special_instructions else None,
    )
    db.add(v)
    await db.commit()
    await db.refresh(v)
    return _serialize_customer_vehicle(v)


@router.patch("/my-vehicles/{vehicle_id}")
async def update_customer_vehicle(
    vehicle_id: UUID,
    payload: CustomerVehiclePatch,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    v = (await db.execute(select(CustomerVehicle).where(CustomerVehicle.id == vehicle_id))).scalar_one_or_none()
    if not v or v.owner_user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Customer vehicle not found")

    for field, val in payload.model_dump(exclude_unset=True).items():
        if field == "plate_number" and isinstance(val, str):
            val = val.strip().upper()
        elif isinstance(val, str):
            val = val.strip()
        setattr(v, field, val)
    v.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(v)
    return _serialize_customer_vehicle(v)


@router.delete("/my-vehicles/{vehicle_id}")
async def delete_customer_vehicle(
    vehicle_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    v = (await db.execute(select(CustomerVehicle).where(CustomerVehicle.id == vehicle_id))).scalar_one_or_none()
    if not v or v.owner_user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Customer vehicle not found")
    v.is_active = False
    v.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return {"deleted": True}


# ==============================================================================
# 2. PRICING ESTIMATOR & PUBLIC DRIVER DISCOVERY (SAFE FIELDS ONLY)
# ==============================================================================


@router.get("/pricing")
async def get_public_driver_pricing(db: AsyncSession = Depends(get_db)):
    return await get_driver_pricing(db)


@router.post("/estimate")
async def estimate_driver_trip(
    payload: DriverEstimateRequest,
    db: AsyncSession = Depends(get_db),
):
    pricing = await get_driver_pricing(db)
    distance_km = estimate_route_distance_km(
        payload.pickup_lat,
        payload.pickup_lng,
        payload.dest_lat,
        payload.dest_lng,
        payload.stops,
    )
    quote = calculate_driver_quote(
        pricing=pricing,
        booking_type=payload.booking_type,
        distance_km=distance_km,
        duration_hours=payload.duration_hours,
        stops_count=len(payload.stops or []),
    )
    return {
        "estimated_distance_km": distance_km,
        "estimated_drive_minutes": max(10, int(round((distance_km / 34.0) * 60))),
        **quote,
    }


@router.get("/discover")
async def discover_available_drivers(
    city: str | None = Query(default=None),
    transmission: str | None = Query(default=None),
    vehicle_category: str | None = Query(default=None),
    language: str | None = Query(default=None),
    booking_type: str = Query(default="ONE_WAY"),
    pickup_lat: float | None = Query(default=None),
    pickup_lng: float | None = Query(default=None),
    dest_lat: float | None = Query(default=None),
    dest_lng: float | None = Query(default=None),
    duration_hours: int = Query(default=2, ge=1, le=72),
    stops_count: int = Query(default=0, ge=0, le=10),
    db: AsyncSession = Depends(get_db),
):
    pricing = await get_driver_pricing(db)
    est_price = None
    if pickup_lat is not None and pickup_lng is not None and dest_lat is not None and dest_lng is not None:
        dist = estimate_route_distance_km(pickup_lat, pickup_lng, dest_lat, dest_lng)
        est_price = calculate_driver_quote(
            pricing, booking_type, dist, duration_hours, stops_count
        )["total_amount_tzs"]
    else:
        est_price = calculate_driver_quote(pricing, booking_type, 12.0, duration_hours, stops_count)["total_amount_tzs"]

    rows = (
        await db.execute(
            select(DriverProfile)
            .options(selectinload(DriverProfile.user))
            .where(
                DriverProfile.application_status == "APPROVED",
                DriverProfile.is_available.is_(True),
            )
            .order_by(desc(DriverProfile.rating_avg), desc(DriverProfile.completed_bookings_count))
        )
    ).scalars().all()

    results = []
    for prof in rows:
        # Strict compliance gate: expired licences NEVER appear in discovery!
        if not is_driver_eligible(prof, require_available=True):
            continue
        if city and city != "All":
            areas_low = [a.lower() for a in (prof.service_areas or [])] + [(prof.base_city or "").lower()]
            if not any(city.lower() in a for a in areas_low):
                continue
        if transmission and transmission.lower() != "any":
            req_t = transmission.lower()
            if prof.transmission_capability != "both" and prof.transmission_capability != req_t:
                continue
        if vehicle_category and vehicle_category != "All":
            cats_low = [c.lower() for c in (prof.vehicle_categories or [])]
            if cats_low and vehicle_category.lower() not in cats_low:
                continue
        if language and language != "All":
            langs_low = [l.lower() for l in (prof.languages or [])]
            if language.lower() not in langs_low:
                continue

        # Load last 3 verified customer reviews
        revs = (
            await db.execute(
                select(DriverBooking)
                .options(selectinload(DriverBooking.customer))
                .where(
                    DriverBooking.driver_id == prof.user_id,
                    DriverBooking.customer_rating.is_not(None),
                )
                .order_by(desc(DriverBooking.completed_at))
                .limit(3)
            )
        ).scalars().all()
        reviews_out = [
            {
                "rating": r.customer_rating,
                "comment": r.customer_review,
                "customer_first_name": (r.customer.full_name.split()[0] if r.customer else "Customer"),
                "date": r.completed_at.date().isoformat() if r.completed_at else None,
            }
            for r in revs
        ]

        results.append(
            _serialize_public_driver(
                prof,
                pickup_lat=pickup_lat,
                pickup_lng=pickup_lng,
                estimated_price_tzs=est_price,
                reviews=reviews_out,
            )
        )

    if pickup_lat is not None and pickup_lng is not None:
        results.sort(key=lambda d: (d["eta_minutes"], -d["rating_avg"]))
    return results


@router.get("/public/{driver_user_id}")
async def get_public_driver_profile(
    driver_user_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    prof = (
        await db.execute(
            select(DriverProfile)
            .options(selectinload(DriverProfile.user))
            .where(DriverProfile.user_id == driver_user_id, DriverProfile.application_status == "APPROVED")
        )
    ).scalar_one_or_none()
    if not prof:
        raise HTTPException(status_code=404, detail="Verified driver profile not found")

    revs = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer))
            .where(
                DriverBooking.driver_id == prof.user_id,
                DriverBooking.customer_rating.is_not(None),
            )
            .order_by(desc(DriverBooking.completed_at))
            .limit(10)
        )
    ).scalars().all()
    reviews_out = [
        {
            "rating": r.customer_rating,
            "comment": r.customer_review,
            "customer_first_name": (r.customer.full_name.split()[0] if r.customer else "Customer"),
            "date": r.completed_at.date().isoformat() if r.completed_at else None,
        }
        for r in revs
    ]
    return _serialize_public_driver(prof, reviews=reviews_out)


# ==============================================================================
# 3. DRIVER REGISTRATION, PRIVATE DOCUMENT STORAGE & DASHBOARD
# ==============================================================================


@router.post("/documents/upload")
async def upload_driver_private_document(
    doc_field: str = Query(pattern="^(identity_front|identity_back|selfie_liveness|licence_photo|certificate)$"),
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Upload sensitive driver KYC document into private storage (NOT served statically)."""
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    ext = DOC_ALLOWED_TYPES.get(content_type)
    if not ext:
        raise HTTPException(status_code=400, detail="Only JPG, PNG, WEBP, or PDF files are accepted.")

    data = await file.read()
    if not data or len(data) > DOC_MAX_BYTES:
        raise HTTPException(status_code=400, detail="Document file must be smaller than 5 MB.")
    if not _matches_magic(data, ext):
        raise HTTPException(status_code=400, detail="File signature does not match the declared format.")

    stored_name = f"drv_{current_user.id.hex[:8]}_{doc_field}_{secrets.token_hex(10)}{ext}"
    encrypted_bytes = encrypt_file_bytes(data, aad=f"driver_kyc:{doc_field}")
    await storage_service.put(
        f"private_driver_docs/{stored_name}",
        encrypted_bytes,
        "application/octet-stream",
        "driver_verification",
    )

    prof = await _get_or_create_driver_profile(db, current_user)
    if doc_field in DOC_FIELD_ATTR:
        setattr(prof, DOC_FIELD_ATTR[doc_field], stored_name)
        prof.updated_at = datetime.now(timezone.utc)
        await db.commit()

    return {
        "doc_field": doc_field,
        "stored_path": stored_name,
        "filename": (file.filename or stored_name)[:200],
        "size": len(data),
    }


@router.get("/{profile_id}/documents/{doc_field}/signed-url")
async def create_signed_driver_doc_url(
    profile_id: UUID,
    doc_field: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Issue a 5-minute HMAC-signed download URL strictly for Platform Admins or the owning driver."""
    if doc_field not in DOC_FIELD_ATTR:
        raise HTTPException(status_code=400, detail="Unsupported document field")

    prof = (
        await db.execute(select(DriverProfile).where(DriverProfile.id == profile_id))
    ).scalar_one_or_none()
    if not prof:
        raise HTTPException(status_code=404, detail="Driver profile not found")

    allowed_abac, abac_reason = evaluate_abac_policy(
        current_user,
        "pii:decrypt",
        {"sensitivity": "restricted_pii", "owner_id": str(prof.user_id)},
    )
    if not allowed_abac:
        raise HTTPException(status_code=403, detail=abac_reason)

    stored_path = getattr(prof, DOC_FIELD_ATTR[doc_field])
    if not stored_path:
        raise HTTPException(status_code=404, detail="Document has not been uploaded")

    token, exp = sign_driver_doc_token(
        profile_id=str(prof.id),
        doc_field=doc_field,
        stored_path=stored_path,
        viewer_id=str(current_user.id),
        ttl_seconds=300,
    )
    if current_user.is_admin:
        await record_driver_audit(
            db,
            current_user,
            action="DRIVER_PRIVATE_DOC_ACCESSED",
            entity_type="driver_profile",
            entity_id=prof.id,
            summary=f"Admin viewed private driver document ({doc_field}) for {prof.display_name}",
            meta={"doc_field": doc_field, "expires_at": exp},
        )
        await db.commit()

    return {
        "signed_url": f"/api/drivers/documents/download/{token}",
        "expires_at": exp,
        "expires_in_seconds": 300,
    }


@router.get("/documents/download/{signed_token}")
async def download_signed_driver_doc(signed_token: str):
    payload = verify_driver_doc_token(signed_token)
    if not payload:
        raise HTTPException(status_code=403, detail="Signed document link is invalid or has expired")

    stored_path = str(payload["pth"])
    safe_name = Path(stored_path).name
    doc_field = str(payload.get("fld") or "")
    if not stored_path.startswith("private_driver_docs/"):
        stored_path = f"private_driver_docs/{safe_name}"
    try:
        raw = await storage_service.get(stored_path, "driver_verification")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Stored document file not found")
    try:
        plain = decrypt_file_bytes(raw, aad=f"driver_kyc:{doc_field}")
    except ValueError:
        raise HTTPException(status_code=500, detail="Document integrity verification failed")

    ext = Path(safe_name).suffix.lower()
    mime = {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".webp": "image/webp",
        ".pdf": "application/pdf",
    }.get(ext, "application/octet-stream")
    return Response(
        content=plain,
        media_type=mime,
        headers={
            "Cache-Control": "no-store, private, max-age=0",
            "Content-Disposition": f'inline; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/me/profile")
async def get_my_driver_profile(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    return _serialize_driver_full(prof)


@router.put("/me/profile")
async def upsert_my_driver_profile(
    payload: DriverProfileUpsertRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    data = payload.model_dump(exclude_unset=True)

    phone = data.pop("phone", None)
    if phone is not None:
        current_user.phone = phone.strip()

    for key, val in data.items():
        if isinstance(val, str):
            val = val.strip()
        setattr(prof, key, val)

    if payload.data_processing_consent and not prof.consent_accepted_at:
        prof.consent_accepted_at = datetime.now(timezone.utc)

    # Mirror basic user contact fields
    if payload.profile_photo_url:
        current_user.avatar_url = payload.profile_photo_url.strip()
    if payload.date_of_birth:
        current_user.date_of_birth = payload.date_of_birth
    if payload.residential_address:
        current_user.residential_address = payload.residential_address.strip()
    if payload.emergency_contact_name:
        current_user.emergency_contact_name = payload.emergency_contact_name.strip()
    if payload.emergency_contact_phone:
        current_user.emergency_contact_phone = payload.emergency_contact_phone.strip()

    prof.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(prof)
    prof.user = current_user
    return _serialize_driver_full(prof)


@router.post("/me/phone-otp")
async def send_driver_phone_otp(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    code = f"{random.randint(100000, 999999)}"
    prof.phone_otp_code = code
    prof.phone_otp_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    await db.commit()

    sent, err = await send_email_async(
        to_email=current_user.email,
        subject=f"MyRydeLink Driver Verification OTP: {code}",
        headline="Verify Your Driver Phone & Identity",
        badge="Driver KYC",
        body_lines=[
            f"Use this 6-digit verification code to confirm your contact number ({current_user.phone or 'registered phone'}) for your MyRydeLink Professional Driver application.",
            "This code expires in 10 minutes.",
        ],
        highlight_code=code,
        highlight_label="Driver Verification OTP",
    )
    return {
        "status": "sent",
        "sent_to": current_user.email,
        "email_sent": sent,
        "demo_otp": None if sent else code,
    }


@router.post("/me/verify-phone-otp")
async def verify_driver_phone_otp(
    payload: PhoneOtpVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    now = datetime.now(timezone.utc)
    if not prof.phone_otp_code or payload.code.strip() != prof.phone_otp_code:
        raise HTTPException(status_code=400, detail="Invalid 6-digit verification OTP")
    if prof.phone_otp_expires_at and prof.phone_otp_expires_at < now:
        raise HTTPException(status_code=400, detail="OTP expired — request a new code")

    prof.phone_verified_at = now
    prof.phone_otp_code = None
    prof.phone_otp_expires_at = None
    await db.commit()
    return {"verified": True, "phone_verified_at": now.isoformat()}


@router.post("/me/submit")
async def submit_driver_application(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    missing = []
    if not prof.display_name:
        missing.append("Full legal name")
    if not prof.identity_doc_number:
        missing.append("NIDA / Passport number")
    if not prof.licence_number:
        missing.append("Driving licence number")
    if not prof.licence_expiry_date:
        missing.append("Driving licence expiry date")
    elif prof.licence_expiry_date < date.today():
        raise HTTPException(status_code=400, detail="Driving licence is expired and cannot be submitted")
    if not prof.data_processing_consent:
        missing.append("Identity & data processing consent")
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Complete required fields before submitting: {', '.join(missing)}",
        )

    now = datetime.now(timezone.utc)
    prof.application_status = "SUBMITTED"
    prof.is_available = False  # Cannot go online until admin approves!
    prof.requested_documents_note = None
    history = list(prof.verification_history or [])
    history.append(
        {
            "status": "SUBMITTED",
            "actor": current_user.full_name,
            "notes": "Application & verification documents submitted for admin compliance review.",
            "at": now.isoformat(),
        }
    )
    prof.verification_history = history
    prof.updated_at = now

    # Notify all platform admins
    admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
    for adm in admins:
        await push_driver_notification(
            db=db,
            user_id=adm.id,
            kind="driver_application_submitted",
            title=f"New Driver Application · {prof.display_name}",
            body=f"{prof.display_name} ({prof.base_city}, {prof.years_experience} yrs exp) submitted KYC & driving licence documents for approval.",
            link="/admin?tab=drivers",
            email_to=adm.email,
            email_badge="Admin KYC Review",
            cta_label="Review Driver Application",
        )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_APPLICATION_SUBMITTED",
        entity_type="driver_profile",
        entity_id=prof.id,
        summary=f"Professional driver application submitted by {prof.display_name}",
    )
    await db.commit()
    await db.refresh(prof)
    prof.user = current_user
    await publish_admin_event(
        "kyc_submitted",
        {
            "user_id": str(current_user.id),
            "full_name": prof.display_name,
            "email": current_user.email,
            "account_type": current_user.account_type,
            "verification_status": "PENDING_REVIEW",
            "nida_or_passport": mask_sensitive(prof.identity_doc_number),
            "driving_licence_no": mask_sensitive(prof.licence_number),
            "city": prof.base_city,
            "submitted_fields": ["Driver KYC", "NIDA / Passport", "Driving Licence"],
            "kyc_submitted_at": now.isoformat(),
        },
    )
    return _serialize_driver_full(prof)


@router.patch("/me/availability")
async def update_my_driver_availability(
    payload: DriverAvailabilityUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)

    if payload.is_available is True:
        if prof.application_status != "APPROVED":
            raise HTTPException(
                status_code=403,
                detail=f"Cannot go online while application status is {prof.application_status}. Admin approval is required.",
            )
        if not is_driver_licence_valid(prof):
            prof.application_status = "EXPIRED"
            prof.is_available = False
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="Your driving licence has expired. Upload a renewed licence to reactivate.",
            )

    if payload.is_available is not None:
        prof.is_available = payload.is_available
    if payload.working_hours is not None:
        prof.working_hours = payload.working_hours
    if payload.service_areas is not None:
        prof.service_areas = payload.service_areas
    if payload.base_city is not None:
        prof.base_city = payload.base_city.strip()
    if payload.location_consent is not None:
        prof.location_consent = payload.location_consent
    if payload.current_lat is not None and payload.current_lng is not None:
        if prof.location_consent or payload.location_consent:
            prof.current_lat = payload.current_lat
            prof.current_lng = payload.current_lng
            prof.last_location_at = datetime.now(timezone.utc)

    prof.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(prof)
    prof.user = current_user
    return _serialize_driver_full(prof)


@router.get("/me/dashboard")
async def get_driver_dashboard(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    prof = await _get_or_create_driver_profile(db, current_user)
    eligible = is_driver_eligible(prof, require_available=False)

    # All bookings assigned to this driver
    my_bookings = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer))
            .where(DriverBooking.driver_id == current_user.id)
            .order_by(desc(DriverBooking.created_at))
        )
    ).scalars().all()

    # Pending requests only visible to APPROVED, non-expired drivers
    pending_requests = []
    if eligible:
        open_rows = (
            await db.execute(
                select(DriverBooking)
                .options(selectinload(DriverBooking.customer))
                .where(
                    DriverBooking.status == "PENDING_DRIVER",
                    DriverBooking.customer_id != current_user.id,
                    or_(
                        DriverBooking.preferred_driver_id == current_user.id,
                        DriverBooking.preferred_driver_id.is_(None),
                    ),
                )
                .order_by(desc(DriverBooking.created_at))
            )
        ).scalars().all()
        for b in open_rows:
            if str(current_user.id) in (b.declined_driver_ids or []):
                continue
            # Match transmission capability if specified on vehicle
            v_trans = str((b.vehicle_snapshot or {}).get("transmission", "Automatic")).lower()
            if prof.transmission_capability != "both" and prof.transmission_capability != v_trans:
                continue
            pending_requests.append(b)

    total_earnings = sum(b.driver_earnings_tzs for b in my_bookings if b.status == "COMPLETED")
    confirmed_payouts = sum(
        b.driver_earnings_tzs for b in my_bookings if b.payment_status == "CONFIRMED"
    )
    active_trips_list = [
        b
        for b in my_bookings
        if b.status
        in (
            "DRIVER_ACCEPTED",
            "DRIVER_ASSIGNED",
            "DRIVER_ARRIVING",
            "DRIVER_ARRIVED",
            "HANDOVER_PENDING",
            "TRIP_IN_PROGRESS",
            "DESTINATION_REACHED",
            "HANDOVER_COMPLETED",
        )
    ]
    active_count = len(active_trips_list)
    active_hired = active_trips_list[0] if active_trips_list else None
    if active_hired:
        hired_status = "HIRED"
    elif prof.application_status == "APPROVED" and prof.is_available and eligible:
        hired_status = "AVAILABLE"
    elif prof.application_status == "APPROVED":
        hired_status = "OFFLINE"
    else:
        hired_status = prof.application_status

    completed_count = sum(1 for b in my_bookings if b.status == "COMPLETED")
    reviews = [
        {
            "booking_ref": b.booking_ref,
            "rating": b.customer_rating,
            "review": b.customer_review,
            "customer_name": b.customer.full_name if b.customer else "Customer",
            "date": b.completed_at.isoformat() if b.completed_at else None,
        }
        for b in my_bookings
        if b.customer_rating is not None
    ]

    # Document expiration reminder check (<= 30 days)
    expiry_warning = None
    if prof.licence_expiry_date:
        days_left = (prof.licence_expiry_date - date.today()).days
        if days_left < 0:
            expiry_warning = "Your driving licence has expired. Please upload a renewed licence."
        elif days_left <= 30:
            expiry_warning = f"Your driving licence expires in {days_left} day(s). Renew soon to avoid suspension."

    def _brief(b: DriverBooking) -> dict:
        return {
            "id": str(b.id),
            "booking_ref": b.booking_ref,
            "status": b.status,
            "booking_type": b.booking_type,
            "discovery_mode": b.discovery_mode,
            "booking_date": b.booking_date.isoformat(),
            "pickup_time": b.pickup_time,
            "duration_hours": b.duration_hours,
            "pickup_address": b.pickup_address,
            "pickup_city": b.pickup_city,
            "dest_address": b.dest_address,
            "dest_city": b.dest_city,
            "estimated_distance_km": b.estimated_distance_km,
            "vehicle_summary": f"{(b.vehicle_snapshot or {}).get('make', '')} {(b.vehicle_snapshot or {}).get('model', '')} ({(b.vehicle_snapshot or {}).get('transmission', '')})".strip(),
            "vehicle_plate": (b.vehicle_snapshot or {}).get("plate_number"),
            "customer_name": b.customer.full_name if b.customer else "Customer",
            "total_amount_tzs": b.total_amount_tzs,
            "driver_earnings_tzs": b.driver_earnings_tzs,
            "payment_method": b.payment_method,
            "payment_status": b.payment_status,
            "payer_phone": b.payer_phone,
            "has_payment_evidence": bool(b.payment_evidence_path),
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }

    return {
        "profile": _serialize_driver_full(prof),
        "hired_status": hired_status,
        "active_hired_booking_id": str(active_hired.id) if active_hired else None,
        "active_hired_booking_ref": active_hired.booking_ref if active_hired else None,
        "expiry_warning": expiry_warning,
        "kpis": {
            "pending_requests": len(pending_requests),
            "active_trips": active_count,
            "completed_trips": completed_count,
            "total_earnings_tzs": total_earnings,
            "confirmed_payouts_tzs": confirmed_payouts,
            "rating_avg": float(prof.rating_avg or 5.0),
        },
        "pending_requests": [_brief(b) for b in pending_requests],
        "my_bookings": [_brief(b) for b in my_bookings],
        "reviews": reviews,
    }


# ==============================================================================
# 4. ADMIN PROFESSIONAL DRIVER MANAGEMENT, VERIFICATION & PRICING
# ==============================================================================


@router.get("/admin/applications")
async def admin_list_driver_applications(
    status_filter: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    stmt = (
        select(DriverProfile)
        .options(selectinload(DriverProfile.user))
        .order_by(desc(DriverProfile.updated_at))
    )
    if status_filter and status_filter != "ALL":
        stmt = stmt.where(DriverProfile.application_status == status_filter)
    rows = (await db.execute(stmt)).scalars().all()
    out = []
    for p in rows:
        row = _serialize_driver_full(p, include_admin_fields=True)
        if q:
            hay = f"{row['display_name']} {row['email'] or ''} {row['phone'] or ''} {row['base_city']} {row['licence_number'] or ''}".lower()
            if q.strip().lower() not in hay:
                continue
        out.append(row)
    return out


@router.patch("/admin/applications/{profile_id}/review")
async def admin_review_driver_application(
    profile_id: UUID,
    payload: AdminDriverReviewRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if payload.status not in ALLOWED_APPLICATION_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid driver application status")

    prof = (
        await db.execute(
            select(DriverProfile)
            .options(selectinload(DriverProfile.user))
            .where(DriverProfile.id == profile_id)
        )
    ).scalar_one_or_none()
    if not prof:
        raise HTTPException(status_code=404, detail="Driver application not found")

    now = datetime.now(timezone.utc)
    old_status = prof.application_status
    prof.application_status = payload.status
    prof.admin_review_notes = payload.notes.strip()
    prof.requested_documents_note = (
        payload.requested_documents_note.strip() if payload.requested_documents_note else None
    )

    if payload.status == "APPROVED":
        if not is_driver_licence_valid(prof):
            raise HTTPException(status_code=400, detail="Cannot approve driver with missing or expired licence")
        prof.identity_verified = True
        prof.verified_by_id = admin.id
        prof.verified_at = now
        prof.is_available = True
        if prof.user:
            prof.user.verification_status = "VERIFIED"
    elif payload.status in ("REJECTED", "SUSPENDED", "EXPIRED", "ADDITIONAL_INFORMATION_REQUIRED"):
        prof.is_available = False
        if prof.user and payload.status in ("REJECTED", "SUSPENDED", "EXPIRED"):
            prof.user.verification_status = payload.status

    hist = list(prof.verification_history or [])
    hist.append(
        {
            "status": payload.status,
            "actor": admin.full_name,
            "notes": payload.notes.strip(),
            "at": now.isoformat(),
        }
    )
    prof.verification_history = hist
    prof.updated_at = now

    if prof.user:
        title_map = {
            "APPROVED": "Driver Account Approved · You Can Now Accept Trips",
            "REJECTED": "Driver Application Not Approved",
            "ADDITIONAL_INFORMATION_REQUIRED": "Additional Documents Needed for Driver Verification",
            "SUSPENDED": "Driver Account Suspended",
            "EXPIRED": "Driver Licence Expired — Renewal Required",
            "UNDER_REVIEW": "Driver Application Under Compliance Review",
        }
        await push_driver_notification(
            db=db,
            user_id=prof.user.id,
            kind=f"driver_status_{payload.status.lower()}",
            title=title_map.get(payload.status, f"Driver Status Updated: {payload.status}"),
            body=payload.notes.strip()
            + (f" Requested: {prof.requested_documents_note}" if prof.requested_documents_note else ""),
            link="/driver",
            email_to=prof.user.email,
            email_badge=payload.status.replace("_", " "),
            cta_label="Open Driver Console",
        )

    await record_driver_audit(
        db,
        admin,
        action=f"DRIVER_VERIFICATION_{payload.status}",
        entity_type="driver_profile",
        entity_id=prof.id,
        summary=f"Changed driver {prof.display_name} from {old_status} to {payload.status}: {payload.notes.strip()}",
        meta={"old_status": old_status, "new_status": payload.status, "notes": payload.notes.strip()},
    )
    await db.commit()
    await db.refresh(prof)
    if prof.user:
        await publish_user_event(
            str(prof.user.id),
            "kyc_status_changed",
            {
                "verification_status": prof.user.verification_status,
                "kyc_review_note": payload.notes.strip(),
                "kyc_reviewed_at": now.isoformat(),
            },
        )
    await publish_admin_event(
        "user_updated",
        {
            "user_id": str(prof.user.id) if prof.user else str(prof.user_id),
            "full_name": prof.display_name,
            "verification_status": prof.user.verification_status if prof.user else payload.status,
        },
    )
    return _serialize_driver_full(prof, include_admin_fields=True)


@router.get("/admin/bookings")
async def admin_list_driver_bookings(
    status_filter: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    stmt = (
        select(DriverBooking)
        .options(selectinload(DriverBooking.customer), selectinload(DriverBooking.driver))
        .order_by(desc(DriverBooking.created_at))
    )
    if status_filter and status_filter != "ALL":
        stmt = stmt.where(DriverBooking.status == status_filter)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(b.id),
            "booking_ref": b.booking_ref,
            "status": b.status,
            "booking_type": b.booking_type,
            "booking_date": b.booking_date.isoformat(),
            "pickup_time": b.pickup_time,
            "pickup_address": b.pickup_address,
            "pickup_city": b.pickup_city,
            "dest_address": b.dest_address,
            "dest_city": b.dest_city,
            "customer_name": b.customer.full_name if b.customer else "Customer",
            "driver_name": b.driver.full_name if b.driver else "Unassigned",
            "vehicle_summary": f"{(b.vehicle_snapshot or {}).get('make', '')} {(b.vehicle_snapshot or {}).get('model', '')} · {(b.vehicle_snapshot or {}).get('plate_number', '')}",
            "total_amount_tzs": b.total_amount_tzs,
            "platform_commission_tzs": b.platform_commission_tzs,
            "driver_earnings_tzs": b.driver_earnings_tzs,
            "payment_method": b.payment_method,
            "payment_status": b.payment_status,
            "receipt_number": b.receipt_number,
            "location_tracking_enabled": b.location_tracking_enabled,
            "route_deviation_alert": b.route_deviation_alert,
            "delay_alert": b.delay_alert,
            "dispute_reason": b.dispute_reason,
            "dispute_resolution": b.dispute_resolution,
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }
        for b in rows
    ]


@router.patch("/admin/bookings/{booking_id}/resolve")
async def admin_manage_driver_booking(
    booking_id: UUID,
    payload: AdminDriverBookingActionRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    b = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer), selectinload(DriverBooking.driver))
            .where(DriverBooking.id == booking_id)
        )
    ).scalar_one_or_none()
    if not b:
        raise HTTPException(status_code=404, detail="Driver booking not found")

    now = datetime.now(timezone.utc)
    if payload.action == "resolve_dispute":
        b.dispute_resolution = payload.notes.strip()
        b.status = "COMPLETED"
        b.location_tracking_enabled = False
        b.completed_at = b.completed_at or now
    elif payload.action == "cancel":
        b.status = "CANCELLED"
        b.location_tracking_enabled = False
        b.cancellation_reason = payload.notes.strip()
        b.cancelled_at = now
    elif payload.action == "adjust_fees":
        if payload.waiting_fee_tzs is not None:
            b.waiting_fee_tzs = payload.waiting_fee_tzs
        if payload.overtime_fee_tzs is not None:
            b.overtime_fee_tzs = payload.overtime_fee_tzs
        pricing = await get_driver_pricing(db)
        b.total_amount_tzs = (
            b.base_fare_tzs
            + b.distance_fee_tzs
            + b.stops_fee_tzs
            + b.waiting_fee_tzs
            + b.overtime_fee_tzs
            + b.cancellation_fee_tzs
        )
        comm_pct = float(pricing.get("commission_pct", 12.0))
        b.platform_commission_tzs = int(round(b.total_amount_tzs * (comm_pct / 100.0)))
        b.driver_earnings_tzs = max(0, b.total_amount_tzs - b.platform_commission_tzs)

    b.updated_at = now
    await record_driver_audit(
        db,
        admin,
        action=f"ADMIN_DRIVER_BOOKING_{payload.action.upper()}",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Admin action {payload.action} on {b.booking_ref}: {payload.notes.strip()}",
        meta=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    return {"id": str(b.id), "status": b.status, "total_amount_tzs": b.total_amount_tzs}


@router.get("/admin/incidents")
async def admin_list_driver_incidents(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    rows = (
        await db.execute(
            select(DriverIncident)
            .options(selectinload(DriverIncident.booking), selectinload(DriverIncident.reporter))
            .order_by(desc(DriverIncident.created_at))
        )
    ).scalars().all()
    return [
        {
            "id": str(i.id),
            "booking_id": str(i.booking_id),
            "booking_ref": i.booking.booking_ref if i.booking else "",
            "reporter_name": i.reporter.full_name if i.reporter else "User",
            "reporter_role": i.reporter_role,
            "kind": i.kind,
            "severity": i.severity,
            "description": i.description,
            "lat": i.lat,
            "lng": i.lng,
            "status": i.status,
            "admin_notes": i.admin_notes,
            "created_at": i.created_at.isoformat() if i.created_at else None,
            "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None,
        }
        for i in rows
    ]


@router.patch("/admin/incidents/{incident_id}")
async def admin_update_driver_incident(
    incident_id: UUID,
    payload: AdminIncidentUpdateRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    inc = (await db.execute(select(DriverIncident).where(DriverIncident.id == incident_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    inc.status = payload.status
    inc.admin_notes = payload.admin_notes.strip()
    if payload.status == "RESOLVED":
        inc.resolved_by_id = admin.id
        inc.resolved_at = datetime.now(timezone.utc)

    await record_driver_audit(
        db,
        admin,
        action=f"DRIVER_INCIDENT_{payload.status}",
        entity_type="driver_incident",
        entity_id=inc.id,
        summary=f"Incident {inc.kind} marked {payload.status}: {payload.admin_notes.strip()}",
    )
    await db.commit()
    return {"id": str(inc.id), "status": inc.status, "admin_notes": inc.admin_notes}


@router.put("/admin/pricing")
async def admin_update_driver_pricing(
    payload: DriverPricingUpdateRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    data = payload.model_dump()
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "driver_pricing"))
    ).scalar_one_or_none()
    if row:
        row.value = data
        row.updated_by = admin.id
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(PlatformSetting(key="driver_pricing", value=data, updated_by=admin.id))

    await record_driver_audit(
        db,
        admin,
        action="DRIVER_PRICING_UPDATED",
        entity_type="settings",
        entity_id="driver_pricing",
        summary=f"Updated Pro Driver pricing (One-Way TZS {data['one_way_base_tzs']:,}, Full-Day TZS {data['full_day_rate_tzs']:,}, Commission {data['commission_pct']}%)",
        meta=data,
    )
    await db.commit()
    return data
