from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import random
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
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
    DriverLocationPoint,
    DriverProfile,
    User,
)
from app.security import decrypt_file_bytes, encrypt_file_bytes
from app.services.monetization_service import post_driver_booking_commission
from app.services.driver_service import (
    ALLOWED_DRIVER_BOOKING_TRANSITIONS,
    ASSIGNED_DRIVER_VISIBLE_STATUSES,
    AUTHORIZED_TRACKING_STATUSES,
    calculate_driver_quote,
    estimate_eta_minutes,
    estimate_route_distance_km,
    get_driver_pricing,
    is_driver_eligible,
    mask_identity_number,
    point_distance_from_corridor_km,
    push_driver_notification,
    record_driver_audit,
)

router = APIRouter(prefix="/api/driver-bookings", tags=["driver-bookings"])

PRIVATE_EVIDENCE_DIR = Path("/app/private_evidence")
EVIDENCE_MAX_BYTES = 5 * 1024 * 1024
EVIDENCE_ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
}


def _evidence_matches_magic(data: bytes, ext: str) -> bool:
    if ext == ".jpg":
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == ".pdf":
        return data.startswith(b"%PDF-")
    return False


# ==============================================================================
# REQUEST SCHEMAS
# ==============================================================================


class StopPoint(BaseModel):
    lat: float
    lng: float
    address: str = Field(min_length=2, max_length=255)
    label: str | None = Field(default=None, max_length=80)


class InlineVehiclePayload(BaseModel):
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
    save_to_account: bool = True


class DriverBookingCreate(BaseModel):
    booking_type: str = Field(
        default="ONE_WAY",
        pattern="^(ONE_WAY|RETURN_TRIP|HOURLY|HALF_DAY|FULL_DAY|LONG_DISTANCE|SCHEDULED|MULTI_STOP)$",
    )
    discovery_mode: str = Field(default="AUTO_MATCH", pattern="^(AUTO_MATCH|MANUAL)$")
    preferred_driver_id: UUID | None = None
    customer_vehicle_id: UUID | None = None
    inline_vehicle: InlineVehiclePayload | None = None

    booking_date: date
    pickup_time: str = Field(min_length=4, max_length=16)
    duration_hours: int = Field(default=2, ge=1, le=72)

    pickup_lat: float = Field(ge=-90, le=90)
    pickup_lng: float = Field(ge=-180, le=180)
    pickup_address: str = Field(min_length=3, max_length=255)
    pickup_city: str = Field(default="Dar es Salaam", max_length=80)
    pickup_landmark: str | None = Field(default=None, max_length=200)
    pickup_instructions: str | None = Field(default=None, max_length=1000)

    dest_lat: float = Field(ge=-90, le=90)
    dest_lng: float = Field(ge=-180, le=180)
    dest_address: str = Field(min_length=3, max_length=255)
    dest_city: str = Field(default="Dar es Salaam", max_length=80)
    dest_instructions: str | None = Field(default=None, max_length=1000)
    stops: list[StopPoint] = Field(default_factory=list)

    handover_to_recipient: bool = False
    recipient_name: str | None = Field(default=None, max_length=140)
    recipient_phone: str | None = Field(default=None, max_length=32)

    emergency_contact_name: str | None = Field(default=None, max_length=140)
    emergency_contact_phone: str | None = Field(default=None, max_length=32)
    payment_method: str = Field(default="M-Pesa", max_length=40)


class DriverStatusTransitionRequest(BaseModel):
    status: str = Field(
        pattern="^(DRIVER_ARRIVING|DRIVER_ARRIVED|HANDOVER_PENDING|DESTINATION_REACHED|HANDOVER_COMPLETED|CANCELLED|DISPUTED)$"
    )
    reason: str | None = Field(default=None, max_length=1000)


class HandoverInspectionRequest(BaseModel):
    phase: str = Field(pattern="^(pre_trip|post_trip)$")
    scratches: str = Field(default="None observed", max_length=600)
    existing_damage: str = Field(default="None observed", max_length=600)
    fuel_level: str = Field(default="3/4 (75%)", max_length=40)
    odometer_km: int = Field(ge=0)
    accessories: list[str] = Field(default_factory=list)
    keys_count: int = Field(default=1, ge=1, le=5)
    photos: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=800)
    disagreement_note: str | None = Field(default=None, max_length=800)
    confirm: bool = True


class TripStartOtpRequest(BaseModel):
    otp_code: str = Field(min_length=6, max_length=6)


class TripCompleteRequest(BaseModel):
    delivery_otp: str | None = Field(default=None, min_length=6, max_length=6)
    recipient_confirmed: bool = True
    notes: str | None = Field(default=None, max_length=600)


class DriverLocationPingRequest(BaseModel):
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)
    speed_kmh: float | None = Field(default=None, ge=0, le=220)
    heading: float | None = Field(default=None, ge=0, le=360)


class DriverPaymentSubmitRequest(BaseModel):
    payment_method: str = Field(min_length=2, max_length=40)
    payer_phone: str | None = Field(default=None, max_length=32)
    payment_reference: str | None = Field(default=None, max_length=80)
    payment_evidence_path: str | None = Field(default=None, max_length=500)


class DriverPaymentConfirmRequest(BaseModel):
    notes: str | None = Field(default=None, max_length=400)


class DriverPaymentRejectRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=600)


class DriverIncidentCreateRequest(BaseModel):
    kind: str = Field(
        pattern="^(SOS_EMERGENCY|DAMAGE_REPORT|MISSING_ACCESSORY|ROUTE_DEVIATION|DELAY|DISPUTE|OTHER)$"
    )
    severity: str = Field(default="MEDIUM", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    description: str = Field(min_length=5, max_length=1500)
    lat: float | None = Field(default=None, ge=-90, le=90)
    lng: float | None = Field(default=None, ge=-180, le=180)
    photos: list[str] = Field(default_factory=list)


class DriverReviewRequest(BaseModel):
    rating: int = Field(ge=1, le=5)
    review: str = Field(min_length=3, max_length=1000)


# ==============================================================================
# HELPERS & AUTHORIZED SERIALIZER
# ==============================================================================


async def _load_booking(db: AsyncSession, booking_id: UUID) -> DriverBooking:
    b = (
        await db.execute(
            select(DriverBooking)
            .options(
                selectinload(DriverBooking.customer),
                selectinload(DriverBooking.driver),
                selectinload(DriverBooking.customer_vehicle),
            )
            .where(DriverBooking.id == booking_id)
        )
    ).scalar_one_or_none()
    if not b:
        raise HTTPException(status_code=404, detail="Driver booking not found")
    return b


async def _serialize_driver_booking(
    db: AsyncSession,
    b: DriverBooking,
    viewer: User,
    include_trail: bool = False,
) -> dict:
    is_customer = viewer.id == b.customer_id
    is_assigned_driver = b.driver_id is not None and viewer.id == b.driver_id
    is_admin = viewer.is_admin

    assigned_driver = None
    if b.driver_id and (is_admin or is_assigned_driver or (is_customer and b.status in ASSIGNED_DRIVER_VISIBLE_STATUSES)):
        d_prof = (
            await db.execute(
                select(DriverProfile)
                .options(selectinload(DriverProfile.user))
                .where(DriverProfile.user_id == b.driver_id)
            )
        ).scalar_one_or_none()
        d_user = b.driver or (d_prof.user if d_prof else None)
        if d_user:
            eta = estimate_eta_minutes(
                b.last_driver_lat or (d_prof.current_lat if d_prof else None),
                b.last_driver_lng or (d_prof.current_lng if d_prof else None),
                b.dest_lat if b.status == "TRIP_IN_PROGRESS" else b.pickup_lat,
                b.dest_lng if b.status == "TRIP_IN_PROGRESS" else b.pickup_lng,
            )
            assigned_driver = {
                "user_id": str(d_user.id),
                "profile_id": str(d_prof.id) if d_prof else None,
                "full_name": d_prof.display_name if d_prof else d_user.full_name,
                "profile_photo_url": (d_prof.profile_photo_url if d_prof else None) or d_user.avatar_url,
                "phone": d_user.phone,
                "email": d_user.email,
                "identity_verified": bool(d_prof.identity_verified) if d_prof else False,
                "identity_doc_type": d_prof.identity_doc_type if d_prof else "NIDA",
                # Privacy-preserving masked ID for customer pickup verification (never raw passport/NIDA publicly!)
                "identity_doc_masked": mask_identity_number(d_prof.identity_doc_number if d_prof else d_user.nida_or_passport),
                "licence_number": d_prof.licence_number if d_prof else d_user.driving_licence_no,
                "licence_categories": (d_prof.licence_categories or ["B"]) if d_prof else ["B"],
                "licence_expiry_date": d_prof.licence_expiry_date.isoformat() if (d_prof and d_prof.licence_expiry_date) else None,
                "years_experience": d_prof.years_experience if d_prof else 1,
                "transmission_capability": d_prof.transmission_capability if d_prof else "both",
                "languages": (d_prof.languages or ["English", "Swahili"]) if d_prof else ["English", "Swahili"],
                "rating_avg": float(d_prof.rating_avg or 5.0) if d_prof else 5.0,
                "completed_bookings_count": d_prof.completed_bookings_count if d_prof else 0,
                "eta_minutes": eta,
                "payout_provider": d_prof.payout_provider if d_prof else "M-Pesa",
                "payout_number": (d_prof.payout_number if d_prof else None) or d_user.phone,
                "payout_account_name": (d_prof.payout_account_name if d_prof else None) or d_user.full_name,
            }

    # Customer info: full details ONLY to the customer themselves, assigned driver, or admin!
    customer_info = None
    if b.customer:
        if is_customer or is_assigned_driver or is_admin:
            customer_info = {
                "user_id": str(b.customer.id),
                "full_name": b.customer.full_name,
                "phone": b.customer.phone,
                "email": b.customer.email,
                "avatar_url": b.customer.avatar_url,
                "verification_status": b.customer.verification_status,
                "emergency_contact_name": b.customer.emergency_contact_name,
                "emergency_contact_phone": b.customer.emergency_contact_phone,
            }
        else:
            # Unassigned driver viewing open pending request sees minimal first-name preview only
            customer_info = {
                "user_id": str(b.customer.id),
                "full_name": b.customer.full_name.split()[0],
                "verification_status": b.customer.verification_status,
            }

    trail = []
    if include_trail and b.status in AUTHORIZED_TRACKING_STATUSES | {"COMPLETED", "DISPUTED"}:
        pts = (
            await db.execute(
                select(DriverLocationPoint)
                .where(DriverLocationPoint.booking_id == b.id)
                .order_by(DriverLocationPoint.recorded_at.asc())
                .limit(200)
            )
        ).scalars().all()
        trail = [
            {
                "lat": pt.lat,
                "lng": pt.lng,
                "speed_kmh": pt.speed_kmh,
                "heading": pt.heading,
                "recorded_at": pt.recorded_at.isoformat() if pt.recorded_at else None,
            }
            for pt in pts
        ]

    incidents = []
    if include_trail and (is_customer or is_assigned_driver or is_admin):
        inc_rows = (
            await db.execute(
                select(DriverIncident)
                .where(DriverIncident.booking_id == b.id)
                .order_by(desc(DriverIncident.created_at))
            )
        ).scalars().all()
        incidents = [
            {
                "id": str(i.id),
                "kind": i.kind,
                "severity": i.severity,
                "reporter_role": i.reporter_role,
                "description": i.description,
                "status": i.status,
                "admin_notes": i.admin_notes,
                "created_at": i.created_at.isoformat() if i.created_at else None,
            }
            for i in inc_rows
        ]

    return {
        "id": str(b.id),
        "booking_ref": b.booking_ref,
        "role": "customer" if is_customer else ("driver" if is_assigned_driver else ("admin" if is_admin else "candidate")),
        "status": b.status,
        "booking_type": b.booking_type,
        "discovery_mode": b.discovery_mode,
        "preferred_driver_id": str(b.preferred_driver_id) if b.preferred_driver_id else None,
        "booking_date": b.booking_date.isoformat(),
        "pickup_time": b.pickup_time,
        "duration_hours": b.duration_hours,
        "estimated_distance_km": b.estimated_distance_km,
        "pickup_lat": b.pickup_lat,
        "pickup_lng": b.pickup_lng,
        "pickup_address": b.pickup_address,
        "pickup_city": b.pickup_city,
        "pickup_landmark": b.pickup_landmark,
        "pickup_instructions": b.pickup_instructions,
        "dest_lat": b.dest_lat,
        "dest_lng": b.dest_lng,
        "dest_address": b.dest_address,
        "dest_city": b.dest_city,
        "dest_instructions": b.dest_instructions,
        "stops": b.stops or [],
        "handover_to_recipient": b.handover_to_recipient,
        "recipient_name": b.recipient_name if (is_customer or is_assigned_driver or is_admin) else None,
        "recipient_phone": b.recipient_phone if (is_customer or is_assigned_driver or is_admin) else None,
        "vehicle_snapshot": b.vehicle_snapshot or {},
        "customer": customer_info,
        "assigned_driver": assigned_driver,
        # Security OTPs strictly visible ONLY to customer or admin (NEVER exposed to driver!)
        "trip_start_otp": b.trip_start_otp if (is_customer or is_admin) else None,
        "delivery_confirm_otp": b.delivery_confirm_otp if (is_customer or is_admin) else None,
        "accepted_at": b.accepted_at.isoformat() if b.accepted_at else None,
        "arrived_at": b.arrived_at.isoformat() if b.arrived_at else None,
        "started_at": b.started_at.isoformat() if b.started_at else None,
        "destination_reached_at": b.destination_reached_at.isoformat() if b.destination_reached_at else None,
        "completed_at": b.completed_at.isoformat() if b.completed_at else None,
        "cancelled_at": b.cancelled_at.isoformat() if b.cancelled_at else None,
        "cancellation_reason": b.cancellation_reason,
        "pre_trip_inspection": b.pre_trip_inspection,
        "post_trip_inspection": b.post_trip_inspection,
        "base_fare_tzs": b.base_fare_tzs,
        "distance_fee_tzs": b.distance_fee_tzs,
        "stops_fee_tzs": b.stops_fee_tzs,
        "waiting_fee_tzs": b.waiting_fee_tzs,
        "overtime_fee_tzs": b.overtime_fee_tzs,
        "cancellation_fee_tzs": b.cancellation_fee_tzs,
        "platform_commission_tzs": b.platform_commission_tzs,
        "driver_earnings_tzs": b.driver_earnings_tzs,
        "total_amount_tzs": b.total_amount_tzs,
        "payment_method": b.payment_method,
        "payment_status": b.payment_status,
        "payer_phone": b.payer_phone,
        "payment_reference": b.payment_reference,
        "has_payment_evidence": bool(b.payment_evidence_path),
        "payment_evidence_url": (
            f"/api/driver-bookings/{b.id}/payment/evidence"
            if (b.payment_evidence_path and (is_customer or is_assigned_driver or is_admin))
            else None
        ),
        "payment_confirmed_at": b.payment_confirmed_at.isoformat() if b.payment_confirmed_at else None,
        "payment_confirmed_by_name": b.payment_confirmed_by_name,
        "receipt_number": b.receipt_number,
        "receipt_verification_token": b.receipt_verification_token,
        "location_tracking_enabled": b.location_tracking_enabled,
        "last_driver_lat": b.last_driver_lat if b.status in AUTHORIZED_TRACKING_STATUSES else None,
        "last_driver_lng": b.last_driver_lng if b.status in AUTHORIZED_TRACKING_STATUSES else None,
        "last_driver_heading": b.last_driver_heading if b.status in AUTHORIZED_TRACKING_STATUSES else None,
        "last_driver_speed_kmh": b.last_driver_speed_kmh if b.status in AUTHORIZED_TRACKING_STATUSES else None,
        "last_driver_loc_at": b.last_driver_loc_at.isoformat() if (b.last_driver_loc_at and b.status in AUTHORIZED_TRACKING_STATUSES) else None,
        "route_deviation_alert": b.route_deviation_alert,
        "delay_alert": b.delay_alert,
        "location_trail": trail,
        "incidents": incidents,
        "customer_rating": b.customer_rating,
        "customer_review": b.customer_review,
        "driver_rating": b.driver_rating,
        "driver_review": b.driver_review,
        "dispute_reason": b.dispute_reason,
        "dispute_resolution": b.dispute_resolution,
        "created_at": b.created_at.isoformat() if b.created_at else None,
    }


# ==============================================================================
# 1. CREATE, LIST & GET DRIVER BOOKINGS
# ==============================================================================


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_driver_booking(
    payload: DriverBookingCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.handover_to_recipient and (not payload.recipient_name or not payload.recipient_phone):
        raise HTTPException(
            status_code=400,
            detail="Recipient full name and phone number are required when handing over your vehicle to another person.",
        )

    # Optionally persist emergency contact to customer account so they never re-enter it
    if payload.emergency_contact_name and not current_user.emergency_contact_name:
        current_user.emergency_contact_name = payload.emergency_contact_name.strip()
    if payload.emergency_contact_phone and not current_user.emergency_contact_phone:
        current_user.emergency_contact_phone = payload.emergency_contact_phone.strip()

    # Resolve customer vehicle (existing OR inline registration)
    vehicle_obj: CustomerVehicle | None = None
    vehicle_snapshot: dict = {}
    if payload.customer_vehicle_id:
        vehicle_obj = (
            await db.execute(
                select(CustomerVehicle).where(
                    CustomerVehicle.id == payload.customer_vehicle_id,
                    CustomerVehicle.owner_user_id == current_user.id,
                    CustomerVehicle.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if not vehicle_obj:
            raise HTTPException(status_code=404, detail="Selected customer vehicle not found")
        vehicle_snapshot = {
            "id": str(vehicle_obj.id),
            "make": vehicle_obj.make,
            "model": vehicle_obj.model,
            "year": vehicle_obj.year,
            "plate_number": vehicle_obj.plate_number,
            "color": vehicle_obj.color,
            "category": vehicle_obj.category,
            "transmission": vehicle_obj.transmission,
            "fuel_type": vehicle_obj.fuel_type,
            "current_fuel_level": vehicle_obj.current_fuel_level,
            "odometer_km": vehicle_obj.odometer_km,
            "photos": vehicle_obj.photos or [],
            "special_instructions": vehicle_obj.special_instructions,
        }
    elif payload.inline_vehicle:
        iv = payload.inline_vehicle
        if iv.save_to_account:
            vehicle_obj = CustomerVehicle(
                owner_user_id=current_user.id,
                make=iv.make.strip(),
                model=iv.model.strip(),
                year=iv.year,
                plate_number=iv.plate_number.strip().upper(),
                color=iv.color.strip(),
                category=iv.category.strip(),
                transmission=iv.transmission,
                fuel_type=iv.fuel_type.strip(),
                current_fuel_level=iv.current_fuel_level.strip(),
                odometer_km=iv.odometer_km,
                photos=iv.photos,
                special_instructions=iv.special_instructions.strip() if iv.special_instructions else None,
            )
            db.add(vehicle_obj)
            await db.flush()
        vehicle_snapshot = {
            "id": str(vehicle_obj.id) if vehicle_obj else None,
            "make": iv.make.strip(),
            "model": iv.model.strip(),
            "year": iv.year,
            "plate_number": iv.plate_number.strip().upper(),
            "color": iv.color.strip(),
            "category": iv.category.strip(),
            "transmission": iv.transmission,
            "fuel_type": iv.fuel_type.strip(),
            "current_fuel_level": iv.current_fuel_level.strip(),
            "odometer_km": iv.odometer_km,
            "photos": iv.photos,
            "special_instructions": iv.special_instructions,
        }
    else:
        raise HTTPException(status_code=400, detail="Select a saved vehicle or enter your vehicle details")

    # Validate manual driver selection if specified
    target_drivers: list[DriverProfile] = []
    if payload.discovery_mode == "MANUAL":
        if not payload.preferred_driver_id:
            raise HTTPException(status_code=400, detail="Please select a preferred driver or choose Auto-Match")
        if payload.preferred_driver_id == current_user.id:
            raise HTTPException(
                status_code=400,
                detail="You cannot hire yourself as your own professional driver. Select another verified driver or use Auto-Match.",
            )
        prof = (
            await db.execute(
                select(DriverProfile)
                .options(selectinload(DriverProfile.user))
                .where(DriverProfile.user_id == payload.preferred_driver_id)
            )
        ).scalar_one_or_none()
        if not prof or not is_driver_eligible(prof, require_available=True):
            raise HTTPException(
                status_code=400,
                detail="Selected driver is not currently verified and available. Please choose another driver or Auto-Match.",
            )
        v_trans = str(vehicle_snapshot.get("transmission", "Automatic")).lower()
        if prof.transmission_capability != "both" and prof.transmission_capability != v_trans:
            raise HTTPException(
                status_code=400,
                detail=f"Selected driver is certified for {prof.transmission_capability} transmission only.",
            )
        target_drivers = [prof]
    else:
        # Auto-match: notify all eligible verified available drivers supporting this transmission
        all_eligible = (
            await db.execute(
                select(DriverProfile)
                .options(selectinload(DriverProfile.user))
                .where(DriverProfile.application_status == "APPROVED", DriverProfile.is_available.is_(True))
            )
        ).scalars().all()
        v_trans = str(vehicle_snapshot.get("transmission", "Automatic")).lower()
        for prof in all_eligible:
            if not is_driver_eligible(prof, require_available=True):
                continue
            if prof.transmission_capability != "both" and prof.transmission_capability != v_trans:
                continue
            if prof.user_id == current_user.id:
                continue
            target_drivers.append(prof)

    stops_data = [s.model_dump() for s in payload.stops]
    dist_km = estimate_route_distance_km(
        payload.pickup_lat, payload.pickup_lng, payload.dest_lat, payload.dest_lng, stops_data
    )
    pricing = await get_driver_pricing(db)
    quote = calculate_driver_quote(
        pricing=pricing,
        booking_type=payload.booking_type,
        distance_km=dist_km,
        duration_hours=payload.duration_hours,
        stops_count=len(stops_data),
    )

    ref = f"DRV-{secrets.token_hex(3).upper()}"
    booking = DriverBooking(
        booking_ref=ref,
        customer_id=current_user.id,
        preferred_driver_id=payload.preferred_driver_id if payload.discovery_mode == "MANUAL" else None,
        customer_vehicle_id=vehicle_obj.id if vehicle_obj else None,
        booking_type=payload.booking_type,
        discovery_mode=payload.discovery_mode,
        booking_date=payload.booking_date,
        pickup_time=payload.pickup_time.strip(),
        duration_hours=payload.duration_hours,
        estimated_distance_km=dist_km,
        pickup_lat=payload.pickup_lat,
        pickup_lng=payload.pickup_lng,
        pickup_address=payload.pickup_address.strip(),
        pickup_city=payload.pickup_city.strip(),
        pickup_landmark=payload.pickup_landmark.strip() if payload.pickup_landmark else None,
        pickup_instructions=payload.pickup_instructions.strip() if payload.pickup_instructions else None,
        dest_lat=payload.dest_lat,
        dest_lng=payload.dest_lng,
        dest_address=payload.dest_address.strip(),
        dest_city=payload.dest_city.strip(),
        dest_instructions=payload.dest_instructions.strip() if payload.dest_instructions else None,
        stops=stops_data,
        handover_to_recipient=payload.handover_to_recipient,
        recipient_name=payload.recipient_name.strip() if payload.recipient_name else None,
        recipient_phone=payload.recipient_phone.strip() if payload.recipient_phone else None,
        vehicle_snapshot=vehicle_snapshot,
        status="PENDING_DRIVER",
        base_fare_tzs=quote["base_fare_tzs"],
        distance_fee_tzs=quote["distance_fee_tzs"],
        stops_fee_tzs=quote["stops_fee_tzs"],
        platform_commission_tzs=quote["platform_commission_tzs"],
        driver_earnings_tzs=quote["driver_earnings_tzs"],
        total_amount_tzs=quote["total_amount_tzs"],
        payment_method=payload.payment_method.strip(),
        payment_status="UNPAID",
    )
    db.add(booking)
    await db.flush()

    veh_label = f"{vehicle_snapshot.get('make')} {vehicle_snapshot.get('model')} ({vehicle_snapshot.get('transmission')})"
    for prof in target_drivers:
        if prof.user:
            await push_driver_notification(
                db=db,
                user_id=prof.user.id,
                kind="driver_booking_request",
                title=f"New Pro Driver Request · {ref}",
                body=(
                    f"{payload.booking_type.replace('_', ' ')} trip on {payload.booking_date} at {payload.pickup_time}: "
                    f"{payload.pickup_address} → {payload.dest_address} ({veh_label}). Est. earnings TZS {quote['driver_earnings_tzs']:,}."
                ),
                link=f"/driver/trips/{booking.id}",
                booking_id=booking.id,
                email_to=prof.user.email,
                email_badge="New Driver Job",
                email_details=[
                    ("Booking Ref", ref),
                    ("Pickup", payload.pickup_address),
                    ("Destination", payload.dest_address),
                    ("Customer Vehicle", veh_label),
                    ("Your Earnings", f"TZS {quote['driver_earnings_tzs']:,}"),
                ],
                cta_label="View & Accept Request",
            )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_BOOKING_CREATED",
        entity_type="driver_booking",
        entity_id=booking.id,
        summary=f"Created {payload.booking_type} driver request {ref} ({payload.discovery_mode}), notified {len(target_drivers)} driver(s)",
    )
    await db.commit()

    reloaded = await _load_booking(db, booking.id)
    out = await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)
    out["notified_drivers_count"] = len(target_drivers)
    return out


@router.get("")
async def list_my_driver_bookings(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer), selectinload(DriverBooking.driver))
            .where(or_(DriverBooking.customer_id == current_user.id, DriverBooking.driver_id == current_user.id))
            .order_by(desc(DriverBooking.created_at))
        )
    ).scalars().all()
    return [await _serialize_driver_booking(db, b, current_user, include_trail=False) for b in rows]


@router.get("/receipts/verify/{token}")
async def verify_driver_receipt_public(
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """Public privacy-safe QR verification endpoint for Pro Driver service receipts."""
    b = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer), selectinload(DriverBooking.driver))
            .where(DriverBooking.receipt_verification_token == token)
        )
    ).scalar_one_or_none()
    if not b or b.payment_status != "CONFIRMED":
        raise HTTPException(status_code=404, detail="Driver receipt not found")

    def _mask_name(name: str | None) -> str:
        if not name:
            return "Verified User"
        parts = name.split()
        return " ".join(p[0] + "*" * max(2, len(p) - 1) for p in parts)

    return {
        "valid": True,
        "service": "MyRydeLink Professional Driver Hiring",
        "receipt_number": b.receipt_number,
        "booking_ref": b.booking_ref,
        "booking_type": b.booking_type,
        "customer_masked_name": _mask_name(b.customer.full_name if b.customer else None),
        "driver_name": b.driver.full_name if b.driver else "Verified Driver",
        "route": f"{b.pickup_city} → {b.dest_city}",
        "amount_received_tzs": b.total_amount_tzs,
        "currency": "TZS",
        "payment_method": b.payment_method,
        "confirmed_at": b.payment_confirmed_at.isoformat() if b.payment_confirmed_at else None,
        "confirmed_by_name": b.payment_confirmed_by_name,
        "statement": "Professional driver service payment confirmed through MyRydeLink.",
    }


@router.get("/{booking_id}")
async def get_driver_booking_detail(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)

    # Strict object-level access control!
    allowed = current_user.is_admin or current_user.id in (b.customer_id, b.driver_id)
    if not allowed and b.status == "PENDING_DRIVER":
        # Allow APPROVED, non-expired drivers to preview open requests targeted to them or auto-match
        prof = (
            await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id))
        ).scalar_one_or_none()
        if prof and is_driver_eligible(prof, require_available=False):
            if b.preferred_driver_id is None or b.preferred_driver_id == current_user.id:
                allowed = True

    if not allowed:
        raise HTTPException(status_code=403, detail="Unauthorized access to this driver booking")

    return await _serialize_driver_booking(db, b, current_user, include_trail=True)


# ==============================================================================
# 2. CONCURRENCY-SAFE ACCEPT / DECLINE & STATE TRANSITIONS
# ==============================================================================


@router.post("/{booking_id}/accept")
async def driver_accept_booking(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Atomically assigns the booking to a verified professional driver using SELECT ... FOR UPDATE.
    Prevents two drivers from accepting the same booking and blocks unverified/expired/conflicting drivers.
    """
    prof = (
        await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id).with_for_update())
    ).scalar_one_or_none()
    if not prof or not is_driver_eligible(prof, require_available=False):
        raise HTTPException(
            status_code=403,
            detail="Only APPROVED professional drivers with a valid, non-expired driving licence can accept bookings.",
        )

    # Lock booking row so concurrent driver accepts cannot double-assign!
    b = (
        await db.execute(
            select(DriverBooking)
            .options(selectinload(DriverBooking.customer))
            .where(DriverBooking.id == booking_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if not b:
        raise HTTPException(status_code=404, detail="Driver booking not found")

    if b.customer_id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot accept your own customer booking")
    if b.driver_id is not None or b.status != "PENDING_DRIVER":
        raise HTTPException(
            status_code=409,
            detail="This booking has already been assigned to another driver or is no longer open.",
        )
    if b.preferred_driver_id and b.preferred_driver_id != current_user.id:
        raise HTTPException(status_code=403, detail="This booking was requested specifically for another driver.")

    # Check schedule conflict with driver's active/upcoming accepted bookings on same date
    conflicts = (
        await db.execute(
            select(DriverBooking).where(
                DriverBooking.driver_id == current_user.id,
                DriverBooking.booking_date == b.booking_date,
                DriverBooking.status.in_(
                    [
                        "DRIVER_ACCEPTED",
                        "DRIVER_ASSIGNED",
                        "DRIVER_ARRIVING",
                        "DRIVER_ARRIVED",
                        "HANDOVER_PENDING",
                        "TRIP_IN_PROGRESS",
                        "DESTINATION_REACHED",
                        "HANDOVER_COMPLETED",
                    ]
                ),
            )
        )
    ).scalars().all()
    if conflicts:
        raise HTTPException(
            status_code=409,
            detail=f"Schedule conflict: you already have an active/assigned booking ({conflicts[0].booking_ref}) on {b.booking_date}.",
        )

    now = datetime.now(timezone.utc)
    b.driver_id = current_user.id
    b.status = "DRIVER_ASSIGNED"
    b.accepted_at = now
    b.trip_start_otp = f"{random.randint(100000, 999999)}"
    b.trip_start_otp_attempts = 0
    b.trip_start_otp_expires_at = now + timedelta(hours=24)
    b.delivery_confirm_otp = f"{random.randint(100000, 999999)}"
    b.delivery_otp_attempts = 0
    b.updated_at = now

    # Automatically mark driver unavailable while booked for today's trip
    if b.booking_date <= date.today():
        prof.is_available = False
        prof.updated_at = now

    if b.customer:
        masked_id = mask_identity_number(prof.identity_doc_number)
        await push_driver_notification(
            db=db,
            user_id=b.customer.id,
            kind="driver_booking_accepted",
            title=f"Driver Confirmed · {prof.display_name} ({b.booking_ref})",
            body=(
                f"Verified Professional Driver {prof.display_name} accepted your booking. "
                f"Phone: {current_user.phone or 'in app'} · Licence: {prof.licence_number} · "
                f"{prof.identity_doc_type} Verified ({masked_id or 'Verified'}). "
                f"Your Trip Start OTP is {b.trip_start_otp} (share ONLY after completing vehicle handover)."
            ),
            link=f"/renter/driver-trips/{b.id}",
            booking_id=b.id,
            email_to=b.customer.email,
            email_badge="Driver Assigned",
            email_details=[
                ("Booking Ref", b.booking_ref),
                ("Driver Full Name", prof.display_name),
                ("Driver Phone", current_user.phone or "Available in app"),
                ("Driver Email", current_user.email),
                ("Driving Licence", f"{prof.licence_number} ({', '.join(prof.licence_categories or ['B'])})"),
                ("Verified ID", f"{prof.identity_doc_type} · {masked_id or 'Verified'}"),
                ("Trip Start OTP", b.trip_start_otp),
            ],
            cta_label="View Verified Driver & Live Map",
        )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_BOOKING_ACCEPTED",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Driver {prof.display_name} accepted booking {b.booking_ref}",
    )
    await db.commit()

    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


@router.post("/{booking_id}/decline")
async def driver_decline_booking(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if b.status != "PENDING_DRIVER":
        raise HTTPException(status_code=400, detail="Only pending driver requests can be declined")

    declined = list(b.declined_driver_ids or [])
    if str(current_user.id) not in declined:
        declined.append(str(current_user.id))
    b.declined_driver_ids = declined

    if b.discovery_mode == "MANUAL" and b.preferred_driver_id == current_user.id:
        b.status = "DRIVER_DECLINED"
        if b.customer:
            await push_driver_notification(
                db=db,
                user_id=b.customer.id,
                kind="driver_booking_declined",
                title=f"Driver Unavailable · {b.booking_ref}",
                body=f"{current_user.full_name} declined your request. Open your booking to switch to Auto-Match or pick another verified driver.",
                link=f"/renter/driver-trips/{b.id}",
                booking_id=b.id,
                email_to=b.customer.email,
                email_badge="Action Needed",
            )

    b.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return {"status": b.status, "declined": True}


@router.patch("/{booking_id}/status")
async def update_driver_booking_status(
    booking_id: UUID,
    payload: DriverStatusTransitionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    is_customer = current_user.id == b.customer_id
    is_driver = b.driver_id is not None and current_user.id == b.driver_id
    if not (is_customer or is_driver or current_user.is_admin):
        raise HTTPException(status_code=403, detail="Unauthorized")

    allowed = ALLOWED_DRIVER_BOOKING_TRANSITIONS.get(b.status, set())
    if payload.status not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid state transition from {b.status} to {payload.status}",
        )

    # Role gates for driver progression states
    driver_only = {"DRIVER_ARRIVING", "DRIVER_ARRIVED", "HANDOVER_PENDING", "DESTINATION_REACHED", "HANDOVER_COMPLETED"}
    if payload.status in driver_only and not (is_driver or current_user.is_admin):
        raise HTTPException(status_code=403, detail="Only the assigned driver can update this trip stage")

    now = datetime.now(timezone.utc)
    prev_status = b.status
    b.status = payload.status
    b.updated_at = now

    if payload.status == "DRIVER_ARRIVING":
        b.location_tracking_enabled = True
        if b.driver_id:
            prof = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == b.driver_id))).scalar_one_or_none()
            if prof and prof.current_lat is not None and prof.current_lng is not None:
                b.last_driver_lat = prof.current_lat
                b.last_driver_lng = prof.current_lng
                b.last_driver_loc_at = now
    elif payload.status == "DRIVER_ARRIVED":
        b.arrived_at = now
        b.location_tracking_enabled = True
    elif payload.status == "HANDOVER_PENDING":
        b.location_tracking_enabled = True
    elif payload.status == "DESTINATION_REACHED":
        b.destination_reached_at = now
    elif payload.status == "CANCELLED":
        b.cancelled_at = now
        b.cancellation_reason = payload.reason.strip() if payload.reason else "Cancelled by user"
        b.location_tracking_enabled = False
        # Apply dispatch cancellation fee if cancelled after driver was already en route
        if prev_status in ("DRIVER_ARRIVING", "DRIVER_ARRIVED", "HANDOVER_PENDING"):
            pricing = await get_driver_pricing(db)
            b.cancellation_fee_tzs = int(pricing.get("cancellation_fee_tzs", 10000))
        if b.driver_id:
            prof = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == b.driver_id))).scalar_one_or_none()
            if prof and prof.application_status == "APPROVED":
                prof.is_available = True
    elif payload.status == "DISPUTED":
        b.dispute_reason = payload.reason.strip() if payload.reason else "Dispute opened"

    # Push live notifications & real emails
    notify_map = {
        "DRIVER_ARRIVING": (
            f"Driver En Route · {b.booking_ref}",
            f"Your verified driver {b.driver.full_name if b.driver else ''} is on the way to {b.pickup_address}. Live map tracking is now active.",
        ),
        "DRIVER_ARRIVED": (
            f"Driver Arrived at Pickup · {b.booking_ref}",
            f"Your driver has arrived at {b.pickup_address}. Verify their identity card and complete the pre-trip vehicle handover checklist.",
        ),
        "HANDOVER_PENDING": (
            f"Vehicle Handover Checklist Ready · {b.booking_ref}",
            "Complete and confirm the pre-trip vehicle inspection checklist, then share your 6-digit Trip Start OTP to begin.",
        ),
        "DESTINATION_REACHED": (
            f"Arrived at Destination · {b.booking_ref}",
            f"Your vehicle has reached {b.dest_address}. Complete the post-trip vehicle inspection and confirm safe delivery.",
        ),
        "CANCELLED": (
            f"Driver Booking Cancelled · {b.booking_ref}",
            f"Booking {b.booking_ref} was cancelled. Reason: {b.cancellation_reason}",
        ),
        "DISPUTED": (
            f"Dispute Opened · {b.booking_ref}",
            f"A dispute was opened on {b.booking_ref}: {b.dispute_reason}. MyRydeLink Admins have been notified.",
        ),
    }

    if payload.status in notify_map:
        nt, nb = notify_map[payload.status]
        target = b.customer if is_driver else b.driver
        t_link = f"/renter/driver-trips/{b.id}" if is_driver else f"/driver/trips/{b.id}"
        if target:
            # Only send external email for high-value milestones (arrived, vehicle delivered, cancelled, disputed);
            # intermediate steps stay fast in-app notifications.
            email_milestones = {"DRIVER_ARRIVED", "DESTINATION_REACHED", "CANCELLED", "DISPUTED"}
            await push_driver_notification(
                db=db,
                user_id=target.id,
                kind=f"driver_trip_{payload.status.lower()}",
                title=nt,
                body=nb,
                link=t_link,
                booking_id=b.id,
                email_to=target.email if payload.status in email_milestones else None,
                email_badge=payload.status.replace("_", " "),
            )

    await record_driver_audit(
        db,
        current_user,
        action=f"DRIVER_BOOKING_STATUS_{payload.status}",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Transitioned {b.booking_ref}: {prev_status} -> {payload.status}",
    )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


# ==============================================================================
# 3. BEFORE & AFTER DIGITAL VEHICLE HANDOVER INSPECTION
# ==============================================================================


@router.post("/{booking_id}/inspection")
async def submit_handover_inspection(
    booking_id: UUID,
    payload: HandoverInspectionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    is_customer = current_user.id == b.customer_id
    is_driver = b.driver_id is not None and current_user.id == b.driver_id
    if not (is_customer or is_driver):
        raise HTTPException(status_code=403, detail="Only the customer or assigned driver can record vehicle handover inspection")

    now = datetime.now(timezone.utc)
    existing = dict((b.pre_trip_inspection if payload.phase == "pre_trip" else b.post_trip_inspection) or {})
    existing.update(
        {
            "scratches": payload.scratches.strip(),
            "existing_damage": payload.existing_damage.strip(),
            "fuel_level": payload.fuel_level.strip(),
            "odometer_km": payload.odometer_km,
            "accessories": payload.accessories,
            "keys_count": payload.keys_count,
            "photos": list(dict.fromkeys((existing.get("photos") or []) + payload.photos)),
            "updated_at": now.isoformat(),
        }
    )

    if is_customer:
        if payload.notes:
            existing["customer_notes"] = payload.notes.strip()
        if payload.confirm:
            existing["customer_confirmed_at"] = now.isoformat()
            existing["customer_confirmed_by"] = current_user.full_name
    if is_driver:
        if payload.notes:
            existing["driver_notes"] = payload.notes.strip()
        if payload.confirm:
            existing["driver_confirmed_at"] = now.isoformat()
            existing["driver_confirmed_by"] = current_user.full_name

    if payload.disagreement_note:
        disagreements = list(existing.get("disagreements") or [])
        disagreements.append(
            {
                "by": current_user.full_name,
                "role": "customer" if is_customer else "driver",
                "note": payload.disagreement_note.strip(),
                "at": now.isoformat(),
            }
        )
        existing["disagreements"] = disagreements

    if payload.phase == "pre_trip":
        b.pre_trip_inspection = existing
        if b.status == "DRIVER_ARRIVED":
            b.status = "HANDOVER_PENDING"
    else:
        b.post_trip_inspection = existing
        if existing.get("customer_confirmed_at") and existing.get("driver_confirmed_at") and b.status == "DESTINATION_REACHED":
            b.status = "HANDOVER_COMPLETED"

    b.updated_at = now
    await record_driver_audit(
        db,
        current_user,
        action=f"DRIVER_HANDOVER_{payload.phase.upper()}",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"{'Customer' if is_customer else 'Driver'} submitted {payload.phase} vehicle inspection on {b.booking_ref}",
    )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


# ==============================================================================
# 4. SERVER-VALIDATED TRIP START (OTP + DUAL HANDOVER) & TRIP COMPLETION
# ==============================================================================


@router.post("/{booking_id}/regenerate-otp")
async def regenerate_trip_otps(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if current_user.id != b.customer_id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only the customer can regenerate trip OTPs")
    now = datetime.now(timezone.utc)
    b.trip_start_otp = f"{random.randint(100000, 999999)}"
    b.trip_start_otp_attempts = 0
    b.trip_start_otp_expires_at = now + timedelta(hours=12)
    b.delivery_confirm_otp = f"{random.randint(100000, 999999)}"
    b.delivery_otp_attempts = 0
    await db.commit()
    return {
        "trip_start_otp": b.trip_start_otp,
        "delivery_confirm_otp": b.delivery_confirm_otp,
    }


@router.post("/{booking_id}/start-trip")
async def start_driver_trip(
    booking_id: UUID,
    payload: TripStartOtpRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Server-validated trip start: requires dual pre-trip handover confirmation + valid 6-digit OTP (brute-force protected)."""
    b = await _load_booking(db, booking_id)
    if b.driver_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only the assigned driver can start this trip")
    if b.status not in ("DRIVER_ARRIVED", "HANDOVER_PENDING"):
        raise HTTPException(status_code=400, detail=f"Cannot start trip while booking is {b.status}")

    pre = b.pre_trip_inspection or {}
    if not (pre.get("customer_confirmed_at") and pre.get("driver_confirmed_at")):
        raise HTTPException(
            status_code=400,
            detail="Both customer and driver must confirm the pre-trip vehicle handover checklist before starting the journey.",
        )

    if b.trip_start_otp_attempts >= 5:
        raise HTTPException(
            status_code=429,
            detail="Too many invalid OTP attempts. Ask the customer to regenerate a fresh Trip Start OTP.",
        )

    now = datetime.now(timezone.utc)
    if b.trip_start_otp_expires_at and b.trip_start_otp_expires_at < now:
        raise HTTPException(status_code=400, detail="Trip Start OTP expired — ask the customer to regenerate it.")

    if payload.otp_code.strip() != (b.trip_start_otp or ""):
        b.trip_start_otp_attempts += 1
        await db.commit()
        raise HTTPException(
            status_code=400,
            detail=f"Invalid 6-digit Trip Start OTP ({5 - b.trip_start_otp_attempts} attempt(s) remaining).",
        )

    b.status = "TRIP_IN_PROGRESS"
    b.started_at = now
    b.location_tracking_enabled = True
    b.trip_start_otp = None
    b.updated_at = now

    if b.customer:
        await push_driver_notification(
            db=db,
            user_id=b.customer.id,
            kind="driver_trip_started",
            title=f"Journey Started · {b.booking_ref}",
            body=f"Your vehicle is now en route to {b.dest_address} with {current_user.full_name}. Follow live GPS progress on your map.",
            link=f"/renter/driver-trips/{b.id}",
            booking_id=b.id,
            email_to=b.customer.email,
            email_badge="Trip In Progress",
        )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_TRIP_STARTED",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Trip {b.booking_ref} started after dual handover & OTP verification",
    )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


@router.post("/{booking_id}/complete-trip")
async def complete_driver_trip(
    booking_id: UUID,
    payload: TripCompleteRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Server-validated trip completion: requires post-trip handover + customer/recipient confirmation (or Delivery OTP)."""
    b = await _load_booking(db, booking_id)
    is_customer = current_user.id == b.customer_id
    is_driver = b.driver_id is not None and current_user.id == b.driver_id
    if not (is_customer or is_driver or current_user.is_admin):
        raise HTTPException(status_code=403, detail="Unauthorized")
    if b.status not in ("DESTINATION_REACHED", "HANDOVER_COMPLETED"):
        raise HTTPException(
            status_code=400,
            detail="Driver must mark Destination Reached before completing final delivery.",
        )

    post = b.post_trip_inspection or {}
    if not (post.get("customer_confirmed_at") or post.get("driver_confirmed_at")):
        raise HTTPException(
            status_code=400,
            detail="Complete the post-trip vehicle inspection checklist before confirming delivery.",
        )

    # If driver submits completion on behalf of recipient, verify Delivery Confirmation OTP!
    if is_driver and not is_customer:
        if b.delivery_otp_attempts >= 5:
            raise HTTPException(status_code=429, detail="Too many wrong Delivery OTP attempts.")
        if not payload.delivery_otp or payload.delivery_otp.strip() != (b.delivery_confirm_otp or ""):
            b.delivery_otp_attempts += 1
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="Enter the 6-digit Delivery Confirmation OTP from the customer/recipient, or have the customer tap Confirm Delivery.",
            )

    now = datetime.now(timezone.utc)
    b.status = "COMPLETED"
    b.completed_at = now
    b.location_tracking_enabled = False
    b.delivery_confirm_otp = None
    b.updated_at = now

    # Restore driver availability & increment completed trip count
    if b.driver_id:
        prof = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == b.driver_id))).scalar_one_or_none()
        if prof:
            prof.completed_bookings_count = (prof.completed_bookings_count or 0) + 1
            if prof.application_status == "APPROVED":
                prof.is_available = True
            prof.updated_at = now

    for target, link in (
        (b.customer, f"/renter/driver-trips/{b.id}"),
        (b.driver, f"/driver/trips/{b.id}"),
    ):
        if target:
            await push_driver_notification(
                db=db,
                user_id=target.id,
                kind="driver_trip_completed",
                title=f"Trip Completed · {b.booking_ref}",
                body=f"Safe vehicle delivery confirmed at {b.dest_address}. Total fare: TZS {b.total_amount_tzs:,}. Settle payment & leave a review.",
                link=link,
                booking_id=b.id,
                email_to=target.email,
                email_badge="Completed",
            )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_TRIP_COMPLETED",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Completed driver trip {b.booking_ref} with confirmed vehicle delivery",
    )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


# ==============================================================================
# 5. CONSENT-BASED AUTHORIZED LIVE GPS TRACKING
# ==============================================================================


@router.post("/{booking_id}/location")
async def post_driver_live_location(
    booking_id: UUID,
    payload: DriverLocationPingRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Records driver GPS strictly during authorized trip stages and only with explicit driver consent."""
    b = await _load_booking(db, booking_id)
    if b.driver_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the assigned driver can send trip GPS telemetry")
    if b.status not in AUTHORIZED_TRACKING_STATUSES or not b.location_tracking_enabled:
        raise HTTPException(
            status_code=400,
            detail="GPS tracking is only permitted while en route or during an active authorized trip.",
        )

    prof = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id))).scalar_one_or_none()
    if not prof or not prof.location_consent:
        raise HTTPException(
            status_code=403,
            detail="Location sharing requires explicit driver location consent in your availability settings.",
        )

    now = datetime.now(timezone.utc)
    b.last_driver_lat = payload.lat
    b.last_driver_lng = payload.lng
    b.last_driver_speed_kmh = payload.speed_kmh
    b.last_driver_heading = payload.heading
    b.last_driver_loc_at = now

    prof.current_lat = payload.lat
    prof.current_lng = payload.lng
    prof.last_location_at = now

    db.add(
        DriverLocationPoint(
            booking_id=b.id,
            driver_id=current_user.id,
            lat=payload.lat,
            lng=payload.lng,
            speed_kmh=payload.speed_kmh,
            heading=payload.heading,
        )
    )

    # Route deviation detection during active trip (> 6 km off pickup->destination corridor)
    deviation_km = 0.0
    if b.status == "TRIP_IN_PROGRESS":
        deviation_km = point_distance_from_corridor_km(
            payload.lat, payload.lng, b.pickup_lat, b.pickup_lng, b.dest_lat, b.dest_lng
        )
        if deviation_km > 6.0 and not b.route_deviation_alert:
            b.route_deviation_alert = True
            if b.customer:
                await push_driver_notification(
                    db=db,
                    user_id=b.customer.id,
                    kind="driver_route_deviation",
                    title=f"Route Deviation Alert · {b.booking_ref}",
                    body=f"Your vehicle is {deviation_km:.1f} km off the expected route corridor. Check the live tracking map or contact your driver.",
                    link=f"/renter/driver-trips/{b.id}",
                    booking_id=b.id,
                    email_to=b.customer.email,
                    email_badge="Safety Alert",
                )

    await db.commit()
    return {
        "recorded": True,
        "lat": payload.lat,
        "lng": payload.lng,
        "route_deviation_alert": b.route_deviation_alert,
        "deviation_km": deviation_km,
        "recorded_at": now.isoformat(),
    }


# ==============================================================================
# 6. DIRECT PAYMENTS & RECEIPTS (NO FAKE GATEWAY — EXPLICIT CONFIRMATION ONLY)
# ==============================================================================


@router.post("/{booking_id}/payment/submit")
async def submit_driver_booking_payment(
    booking_id: UUID,
    payload: DriverPaymentSubmitRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if current_user.id != b.customer_id:
        raise HTTPException(status_code=403, detail="Only the booking customer can submit payment details")
    if b.payment_status == "CONFIRMED":
        raise HTTPException(status_code=409, detail="Payment is already confirmed")

    method = payload.payment_method.strip()
    is_cash = method.lower() == "cash"
    if not is_cash and not payload.payer_phone and not payload.payment_reference:
        raise HTTPException(
            status_code=400,
            detail="Please enter the mobile money phone number (or bank reference) you used to pay.",
        )

    b.payment_method = method
    b.payer_phone = payload.payer_phone.strip() if payload.payer_phone else None
    b.payment_reference = payload.payment_reference.strip().upper() if payload.payment_reference else None
    if payload.payment_evidence_path:
        b.payment_evidence_path = payload.payment_evidence_path
    b.payment_status = "PENDING_CONFIRMATION"
    b.updated_at = datetime.now(timezone.utc)

    if b.driver:
        await push_driver_notification(
            db=db,
            user_id=b.driver.id,
            kind="driver_payment_submitted",
            title=f"Payment Submitted · {b.booking_ref}",
            body=(
                f"{current_user.full_name} submitted {method} payment of TZS {b.total_amount_tzs:,}"
                + (f" from {b.payer_phone}" if b.payer_phone else "")
                + ". Verify your real statement or cash received before confirming."
            ),
            link=f"/driver/trips/{b.id}",
            booking_id=b.id,
            email_to=b.driver.email,
            email_badge="Confirm Payment",
        )

    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


@router.post("/{booking_id}/payment/evidence")
async def upload_driver_payment_evidence(
    booking_id: UUID,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Upload payment screenshot / receipt image for a Pro Driver booking (private storage)."""
    b = await _load_booking(db, booking_id)
    if current_user.id != b.customer_id:
        raise HTTPException(status_code=403, detail="Only the booking customer can upload payment proof")
    if b.payment_status == "CONFIRMED":
        raise HTTPException(status_code=409, detail="Payment is already confirmed")

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    ext = EVIDENCE_ALLOWED_TYPES.get(content_type)
    if not ext:
        raise HTTPException(status_code=400, detail="Only JPG, PNG, WEBP, or PDF files are accepted.")

    data = await file.read()
    if not data or len(data) > EVIDENCE_MAX_BYTES:
        raise HTTPException(status_code=400, detail="Payment proof file must be smaller than 5 MB.")
    if not _evidence_matches_magic(data, ext):
        raise HTTPException(status_code=400, detail="File contents do not match the declared image/PDF format.")

    PRIVATE_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    stored_name = f"drvpay_{b.id.hex[:8]}_{secrets.token_hex(8)}{ext}"
    (PRIVATE_EVIDENCE_DIR / stored_name).write_bytes(encrypt_file_bytes(data, aad=f"drvpay:{b.id}"))

    b.payment_evidence_path = stored_name
    b.updated_at = datetime.now(timezone.utc)

    if b.driver:
        await push_driver_notification(
            db=db,
            user_id=b.driver.id,
            kind="driver_payment_evidence",
            title=f"Payment Proof Uploaded · {b.booking_ref}",
            body=f"{current_user.full_name} uploaded a payment proof image for {b.booking_ref}. Open the trip to inspect and confirm receipt.",
            link=f"/driver/trips/{b.id}",
            booking_id=b.id,
        )

    await db.commit()
    return {
        "has_payment_evidence": True,
        "payment_evidence_path": stored_name,
        "payment_evidence_url": f"/api/driver-bookings/{b.id}/payment/evidence",
        "filename": (file.filename or stored_name)[:200],
        "size": len(data),
    }


@router.get("/{booking_id}/payment/evidence")
async def get_driver_payment_evidence(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Stream uploaded payment proof image strictly to the booking customer, assigned driver, or admin."""
    b = await _load_booking(db, booking_id)
    if not (current_user.is_admin or current_user.id in (b.customer_id, b.driver_id)):
        raise HTTPException(status_code=403, detail="Unauthorized access to payment evidence")
    if not b.payment_evidence_path:
        raise HTTPException(status_code=404, detail="No payment proof uploaded for this booking")

    safe_name = Path(b.payment_evidence_path).name
    fpath = PRIVATE_EVIDENCE_DIR / safe_name
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Payment proof file not found")

    raw = fpath.read_bytes()
    try:
        plain = decrypt_file_bytes(raw, aad=f"drvpay:{b.id}")
    except ValueError:
        raise HTTPException(status_code=500, detail="Payment proof integrity verification failed")

    ext = fpath.suffix.lower()
    mime = {
        ".jpg": "image/jpeg",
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


@router.post("/{booking_id}/payment/confirm")
async def confirm_driver_booking_payment(
    booking_id: UUID,
    payload: DriverPaymentConfirmRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if b.driver_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only the assigned driver or an admin can confirm receipt of payment")
    if b.payment_status == "CONFIRMED":
        raise HTTPException(status_code=409, detail="Payment is already confirmed")

    now = datetime.now(timezone.utc)
    b.payment_status = "CONFIRMED"
    b.payment_confirmed_at = now
    b.payment_confirmed_by_name = current_user.full_name
    b.receipt_number = b.receipt_number or f"RVTD-{now.strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    b.receipt_verification_token = b.receipt_verification_token or secrets.token_urlsafe(24)
    b.updated_at = now
    # Post idempotent Pro Driver marketplace commission & customer service fee to auditable ledger
    await post_driver_booking_commission(db, b, int(b.total_amount_tzs), current_user.id)

    for target, link in (
        (b.customer, f"/renter/driver-trips/{b.id}"),
        (b.driver, f"/driver/trips/{b.id}"),
    ):
        if target:
            await push_driver_notification(
                db=db,
                user_id=target.id,
                kind="driver_payment_confirmed",
                title=f"Payment Confirmed & Receipt #{b.receipt_number} · {b.booking_ref}",
                body=f"Payment of TZS {b.total_amount_tzs:,} ({b.payment_method}) was confirmed by {current_user.full_name}. Official receipt issued.",
                link=link,
                booking_id=b.id,
                email_to=target.email,
                email_badge="Receipt Issued",
                email_details=[
                    ("Receipt Number", b.receipt_number),
                    ("Booking Ref", b.booking_ref),
                    ("Amount Confirmed", f"TZS {b.total_amount_tzs:,}"),
                    ("Payment Method", b.payment_method),
                    ("Confirmed By", current_user.full_name),
                ],
            )

    await record_driver_audit(
        db,
        current_user,
        action="DRIVER_PAYMENT_CONFIRMED",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"Confirmed TZS {b.total_amount_tzs:,} ({b.payment_method}) on {b.booking_ref} -> receipt {b.receipt_number}",
        meta={"notes": payload.notes},
    )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


@router.post("/{booking_id}/payment/reject")
async def reject_driver_booking_payment(
    booking_id: UUID,
    payload: DriverPaymentRejectRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if b.driver_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only the assigned driver or admin can reject payment")
    if b.payment_status == "CONFIRMED":
        raise HTTPException(status_code=409, detail="Cannot reject an already confirmed payment")

    b.payment_status = "REJECTED"
    b.updated_at = datetime.now(timezone.utc)
    if b.customer:
        await push_driver_notification(
            db=db,
            user_id=b.customer.id,
            kind="driver_payment_rejected",
            title=f"Payment Verification Issue · {b.booking_ref}",
            body=f"Driver could not confirm your payment: {payload.reason.strip()}. Please check and resubmit.",
            link=f"/renter/driver-trips/{b.id}",
            booking_id=b.id,
            email_to=b.customer.email,
            email_badge="Payment Rejected",
        )
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)


# ==============================================================================
# 7. EMERGENCY SOS, INCIDENTS & MUTUAL REVIEWS
# ==============================================================================


@router.post("/{booking_id}/incidents", status_code=status.HTTP_201_CREATED)
async def report_driver_incident(
    booking_id: UUID,
    payload: DriverIncidentCreateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    is_customer = current_user.id == b.customer_id
    is_driver = b.driver_id is not None and current_user.id == b.driver_id
    if not (is_customer or is_driver or current_user.is_admin):
        raise HTTPException(status_code=403, detail="Unauthorized")

    severity = "CRITICAL" if payload.kind == "SOS_EMERGENCY" else payload.severity
    role = "customer" if is_customer else ("driver" if is_driver else "admin")

    inc = DriverIncident(
        booking_id=b.id,
        reporter_id=current_user.id,
        reporter_role=role,
        kind=payload.kind,
        severity=severity,
        description=payload.description.strip(),
        lat=payload.lat or b.last_driver_lat or b.pickup_lat,
        lng=payload.lng or b.last_driver_lng or b.pickup_lng,
        photos=payload.photos,
        status="OPEN",
    )
    db.add(inc)
    if payload.kind == "DELAY":
        b.delay_alert = True
    if payload.kind == "DISPUTE":
        b.status = "DISPUTED"
        b.dispute_reason = payload.description.strip()

    # Alert ALL Admins immediately for SOS & incidents
    admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
    for adm in admins:
        await push_driver_notification(
            db=db,
            user_id=adm.id,
            kind="driver_sos_emergency" if payload.kind == "SOS_EMERGENCY" else "driver_incident_reported",
            title=f"{'EMERGENCY SOS' if payload.kind == 'SOS_EMERGENCY' else 'Incident Report'} · {b.booking_ref}",
            body=f"[{severity}] Reported by {current_user.full_name} ({role}): {payload.description.strip()}",
            link="/admin?tab=drivers",
            booking_id=b.id,
            email_to=adm.email,
            email_badge="EMERGENCY SOS" if payload.kind == "SOS_EMERGENCY" else "Incident Alert",
        )

    await record_driver_audit(
        db,
        current_user,
        action=f"DRIVER_INCIDENT_{payload.kind}",
        entity_type="driver_booking",
        entity_id=b.id,
        summary=f"[{severity}] {payload.kind} on {b.booking_ref}: {payload.description.strip()}",
    )
    await db.commit()
    await db.refresh(inc)
    return {
        "id": str(inc.id),
        "kind": inc.kind,
        "severity": inc.severity,
        "status": inc.status,
        "description": inc.description,
    }


@router.post("/{booking_id}/review")
async def submit_driver_booking_review(
    booking_id: UUID,
    payload: DriverReviewRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    b = await _load_booking(db, booking_id)
    if b.status != "COMPLETED":
        raise HTTPException(status_code=400, detail="Reviews can be submitted after the trip is completed")

    if current_user.id == b.customer_id:
        b.customer_rating = payload.rating
        b.customer_review = payload.review.strip()
        # Update driver profile rolling average rating
        if b.driver_id:
            prof = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == b.driver_id))).scalar_one_or_none()
            if prof:
                rated_rows = (
                    await db.execute(
                        select(DriverBooking.customer_rating).where(
                            DriverBooking.driver_id == b.driver_id,
                            DriverBooking.customer_rating.is_not(None),
                        )
                    )
                ).scalars().all()
                vals = [r for r in rated_rows if r is not None]
                if b.customer_rating not in vals:
                    vals.append(payload.rating)
                prof.rating_avg = round(sum(vals) / max(1, len(vals)), 2)
    elif b.driver_id == current_user.id:
        b.driver_rating = payload.rating
        b.driver_review = payload.review.strip()
    else:
        raise HTTPException(status_code=403, detail="Unauthorized")

    b.updated_at = datetime.now(timezone.utc)
    await db.commit()
    reloaded = await _load_booking(db, b.id)
    return await _serialize_driver_booking(db, reloaded, current_user, include_trail=True)
