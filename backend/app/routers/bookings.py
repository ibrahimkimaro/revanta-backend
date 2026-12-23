from datetime import datetime, timedelta, timezone
import hashlib
import random
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user
from app.config import settings
from app.database import get_db
from app.models import Booking, BookingHold, BookingPayment, DigitalReceipt, Notification, User, Vehicle
from app.services.booking_engine import (
    assert_vehicle_available,
    calculate_booking_quote,
    create_booking_hold,
    lock_vehicle_for_booking,
)
from app.services.email_service import (
    fire_and_forget_email,
    schedule_email,
    send_booking_confirmation_email,
    send_email_async,
)
from app.services.agreement_pdf_service import build_signed_agreement_pdf
from app.services.payment_service import (
    ensure_booking_payment,
    normalize_payment_selection,
    record_payment_audit,
)
from app.services.storage_service import StorageError, storage_service
from app.services.tenant_service import get_authorized_business_ids, require_business_access
from app.schemas import (
    BookingCreate,
    BookingExtendRequest,
    BookingOut,
    BookingReviewRequest,
    BookingSignRequest,
    BookingStatusUpdate,
    DepositStatusUpdate,
    InspectionSubmitRequest,
    OwnerCustomAgreementRequest,
    OwnerCustomBillingRequest,
    TrafficFineCreate,
)

router = APIRouter(prefix="/api/bookings", tags=["bookings"])

ALLOWED_TRANSITIONS = {
    "REQUESTED": {"OWNER_APPROVED", "CANCELLED"},
    "OWNER_APPROVED": {"READY_FOR_HANDOVER", "CANCELLED"},
    "READY_FOR_HANDOVER": {"ACTIVE", "CANCELLED"},
    "ACTIVE": {"COMPLETED", "DISPUTED"},
    "DISPUTED": {"COMPLETED"},
}


def _mask_id_value(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if len(s) <= 4:
        return "*" * len(s)
    return f"{s[:3]}{'•' * max(3, len(s) - 6)}{s[-3:]}"


def _to_booking_out(
    b: Booking,
    current_user_id: UUID,
    receipt_verification_token: str | None = None,
) -> BookingOut:
    return BookingOut(
        id=b.id,
        booking_ref=b.booking_ref,
        vehicle_id=b.vehicle_id,
        renter_id=b.renter_id,
        owner_id=b.owner_id,
        start_date=b.start_date,
        end_date=b.end_date,
        pickup_city=b.pickup_city,
        dropoff_city=b.dropoff_city,
        rental_mode=b.rental_mode,
        intended_zone=b.intended_zone,
        cross_border_requested=b.cross_border_requested,
        selected_addons=b.selected_addons or [],
        base_amount_tzs=b.base_amount_tzs,
        addons_amount_tzs=b.addons_amount_tzs,
        one_way_fee_tzs=b.one_way_fee_tzs,
        deposit_tzs=b.deposit_tzs,
        total_amount_tzs=b.total_amount_tzs,
        payment_method=b.payment_method,
        corporate_lpo_ref=b.corporate_lpo_ref,
        status=b.status,
        handover_pin=b.handover_pin if b.renter_id == current_user_id else None,
        owner_signed_at=b.owner_signed_at,
        renter_signed_at=b.renter_signed_at,
        owner_signature_method=b.owner_signature_method,
        renter_signature_method=b.renter_signature_method,
        owner_signature_data=b.owner_signature_data,
        renter_signature_data=b.renter_signature_data,
        agreement_hash=b.agreement_hash,
        agreement_pdf_available=bool(b.agreement_pdf_key),
        custom_agreement_text=b.custom_agreement_text,
        invoice_items=b.invoice_items or [],
        late_fee_per_day_tzs=b.late_fee_per_day_tzs or 50000,
        fuel_policy=b.fuel_policy or "Return same fuel level",
        deposit_status=b.deposit_status or "HELD",
        handover_inspection=b.handover_inspection,
        return_inspection=b.return_inspection,
        fines=b.fines or [],
        co_driver_name=b.co_driver_name,
        co_driver_licence=b.co_driver_licence,
        paid_at=b.paid_at,
        payment_status=b.payment_status or "UNPAID",
        receipt_number=b.receipt_number,
        receipt_verification_token=receipt_verification_token,
        transaction_ref=b.transaction_ref,
        voucher_no=b.voucher_no,
        activated_at=b.activated_at,
        original_return_deadline=b.original_return_deadline,
        current_return_deadline=b.current_return_deadline,
        extension_history=b.extension_history or [],
        handover_confirmed_at=b.handover_confirmed_at,
        server_now=datetime.now(timezone.utc),
        rating=b.rating,
        review_text=b.review_text,
        notes=b.notes,
        created_at=b.created_at,
        vehicle_title=b.vehicle.title if b.vehicle else None,
        vehicle_slug=b.vehicle.slug if b.vehicle else None,
        vehicle_image=b.vehicle.image_url if b.vehicle else None,
        vehicle_plate=b.vehicle.plate_number if b.vehicle else None,
        vehicle_category=b.vehicle.category if b.vehicle else None,
        renter_name=b.renter.full_name if b.renter else None,
        owner_name=(b.owner.business_name or b.owner.full_name) if b.owner else None,
        renter_info=(
            {
                "id": str(b.renter.id),
                "full_name": b.renter.full_name,
                "email": b.renter.email,
                "phone": b.renter.phone,
                "avatar_url": b.renter.avatar_url,
                "city": b.renter.city,
                "verification_status": b.renter.verification_status,
                "driving_licence_no": b.renter.driving_licence_no,
                "nida_or_passport_masked": _mask_id_value(b.renter.nida_or_passport),
                "emergency_contact_name": b.renter.emergency_contact_name,
                "emergency_contact_phone": b.renter.emergency_contact_phone,
            }
            if b.renter
            else None
        ),
        owner_info=(
            {
                "id": str(b.owner.id),
                "full_name": b.owner.full_name,
                "business_name": b.owner.business_name,
                "email": b.owner.email,
                "phone": b.owner.phone,
                "avatar_url": b.owner.avatar_url,
                "city": b.owner.city,
                "verification_status": (
                    "VERIFIED"
                    if b.owner.owner_verification_status == "VERIFIED" or b.owner.verification_status == "VERIFIED"
                    else b.owner.owner_verification_status
                ),
                "tin_number": b.owner.tin_number,
            }
            if b.owner
            else None
        ),
        role="owner" if b.owner_id == current_user_id else "renter",
    )


async def _receipt_token_for(db: AsyncSession, booking_id: UUID) -> str | None:
    return (
        await db.execute(
            select(DigitalReceipt.verification_token).where(DigitalReceipt.booking_id == booking_id)
        )
    ).scalar_one_or_none()


async def _push_notification(
    db: AsyncSession,
    user_id: UUID,
    kind: str,
    title: str,
    body: str,
    link: str,
    booking_id: UUID | None = None,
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


def _generate_car_specific_agreement(
    vehicle: Vehicle,
    booking_ref: str,
    renter_name: str,
    owner_name: str,
    start_date,
    end_date,
    pickup_city: str,
    dropoff_city: str,
    rental_mode: str,
    intended_zone: str,
    cross_border: bool,
    deposit_tzs: int,
    total_tzs: int,
    selected_addons: list[dict],
) -> str:
    days = max(1, (end_date - start_date).days)
    addons_text = (
        ", ".join(a.get("name_en", "Add-on") for a in selected_addons)
        if selected_addons
        else "None selected"
    )
    custom_block = (
        f"\n8. VEHICLE-SPECIFIC OWNER CLAUSES:\n{vehicle.default_agreement_terms.strip()}\n"
        if vehicle.default_agreement_terms
        else ""
    )
    return (
        f"MyRydeLink VEHICLE-SPECIFIC RENTAL AGREEMENT ({booking_ref})\n"
        f"Governed by the Laws of the United Republic of Tanzania & Electronic Transactions Act\n\n"
        f"1. PARTIES & VEHICLE SPECIFICATION\n"
        f"   - Fleet Owner / Lessor: {owner_name}\n"
        f"   - Renter / Lessee: {renter_name}\n"
        f"   - Specific Vehicle: {vehicle.title} ({vehicle.year} {vehicle.make} {vehicle.model})\n"
        f"   - Registration Plate: {vehicle.plate_number} | Category: {vehicle.category} | Fuel: {vehicle.fuel_type}\n"
        f"   - Insurance Cover: {vehicle.insurance_type}\n\n"
        f"2. RENTAL SCHEDULE & SERVICE MODE\n"
        f"   - Rental Period: {start_date} to {end_date} ({days} day(s))\n"
        f"   - Pickup / Return Cities: {pickup_city} -> {dropoff_city}\n"
        f"   - Service Mode: {'Chauffeur-Driven' if rental_mode == 'chauffeur' else 'Self-Drive'}\n"
        f"   - Approved Trip Add-Ons: {addons_text}\n\n"
        f"3. PERMITTED OPERATING ZONE & CROSS-BORDER RULES\n"
        f"   - Permitted Zone: {intended_zone} (Vehicle limit: {vehicle.operating_zone})\n"
        f"   - Cross-Border Travel: {'APPROVED subject to COMESA Yellow Card & Owner Authorization Letter' if (cross_border and vehicle.cross_border_allowed) else 'STRICTLY PROHIBITED outside Tanzania'}\n\n"
        f"4. FINANCIAL TERMS & SECURITY DEPOSIT CUSTODY\n"
        f"   - Total Payable (incl. deposit): TZS {total_tzs:,}\n"
        f"   - Refundable Security Deposit: TZS {deposit_tzs:,} (held in segregated custody)\n"
        f"   - Late Return Penalty: TZS {(vehicle.default_late_fee_tzs or 50000):,} per overdue day\n\n"
        f"5. MILEAGE, FUEL & CANCELLATION POLICY\n"
        f"   - Daily Mileage Allowance: {vehicle.mileage_limit_km_per_day or 250} km/day\n"
        f"   - Fuel Policy: {vehicle.default_fuel_policy or 'Return same fuel level'}\n"
        f"   - Cancellation Policy: {vehicle.cancellation_policy or 'Free cancellation up to 24 hours before pickup'}\n\n"
        f"6. HANDOVER LOCK, INSPECTIONS & TRAFFIC FINES\n"
        f"   - Rental activates strictly upon dual electronic signature, payment settlement, initial inspection, and 6-digit Handover PIN verification.\n"
        f"   - Renter accepts full liability for Tanzania Police e-Fines or citations occurring within the active rental countdown window.\n\n"
        f"7. IMMUTABLE EXECUTION\n"
        f"   - Upon dual signature, this agreement is cryptographically hashed (SHA-256) and immutable."
        f"{custom_block}"
    )


async def _load_booking(db: AsyncSession, booking_id: UUID) -> Booking:
    booking = (
        await db.execute(
            select(Booking)
            .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
            .where(Booking.id == booking_id)
        )
    ).scalar_one_or_none()
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    return booking


@router.post("/quote")
async def get_booking_quote(
    payload: BookingCreate,
    db: AsyncSession = Depends(get_db),
):
    """Centralized multi-channel price & availability quote (Daily, Hourly, Per-KM / Moving)."""
    vehicle = (
        await db.execute(
            select(Vehicle)
            .options(selectinload(Vehicle.addons))
            .where(Vehicle.id == payload.vehicle_id)
        )
    ).scalar_one_or_none()
    if not vehicle or not vehicle.is_available:
        raise HTTPException(status_code=404, detail="Vehicle is unavailable")

    await assert_vehicle_available(db, vehicle.id, payload.start_date, payload.end_date)
    return calculate_booking_quote(
        vehicle,
        start_date=payload.start_date,
        end_date=payload.end_date,
        pricing_mode=payload.pricing_mode,
        estimated_hours=payload.estimated_hours,
        estimated_km=payload.estimated_km,
        rental_mode=payload.rental_mode,
        pickup_city=payload.pickup_city,
        dropoff_city=payload.dropoff_city,
        addon_ids=payload.addon_ids,
    )


@router.post("/holds", status_code=status.HTTP_201_CREATED)
async def create_temporary_hold(
    payload: BookingCreate,
    hold_minutes: int = Query(default=15, ge=5, le=60),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Atomically lock vehicle dates for 15 minutes during checkout to prevent double bookings."""
    hold = await create_booking_hold(
        db,
        vehicle_id=payload.vehicle_id,
        user_id=current_user.id,
        start_date=payload.start_date,
        end_date=payload.end_date,
        channel=payload.channel,
        hold_minutes=hold_minutes,
    )
    return {
        "hold_id": str(hold.id),
        "vehicle_id": str(hold.vehicle_id),
        "start_date": hold.start_date.isoformat(),
        "end_date": hold.end_date.isoformat(),
        "expires_at": hold.expires_at.isoformat(),
        "status": hold.status,
    }


@router.post("", response_model=BookingOut, status_code=status.HTTP_201_CREATED)
async def create_booking(
    payload: BookingCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.pricing_mode == "daily" and payload.end_date <= payload.start_date:
        raise HTTPException(status_code=400, detail="Return date must be after pickup date")
    if payload.end_date < payload.start_date:
        raise HTTPException(status_code=400, detail="Return date cannot be before pickup date")

    # PostgreSQL row-level lock (SELECT ... FOR UPDATE) prevents concurrent double bookings
    vehicle = await lock_vehicle_for_booking(db, payload.vehicle_id)
    if vehicle.owner_id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot rent your own vehicle.")

    # Centralized check across Confirmed Bookings, Blocked Dates & Temporary Holds
    await assert_vehicle_available(
        db,
        vehicle.id,
        payload.start_date,
        payload.end_date,
        exclude_hold_id=payload.hold_id,
        requester_user_id=current_user.id,
    )

    quote = calculate_booking_quote(
        vehicle,
        start_date=payload.start_date,
        end_date=payload.end_date,
        pricing_mode=payload.pricing_mode,
        estimated_hours=payload.estimated_hours,
        estimated_km=payload.estimated_km,
        rental_mode=payload.rental_mode,
        pickup_city=payload.pickup_city,
        dropoff_city=payload.dropoff_city,
        addon_ids=payload.addon_ids,
    )
    base_amount = quote["base_amount_tzs"]
    selected_addons = quote["selected_addons"]
    addons_amount = quote["addons_amount_tzs"]
    one_way_fee = quote["one_way_fee_tzs"]
    deposit = quote["deposit_tzs"]
    total = quote["total_amount_tzs"]

    if payload.hold_id:
        hold_row = (
            await db.execute(
                select(BookingHold).where(
                    BookingHold.id == payload.hold_id,
                    BookingHold.user_id == current_user.id,
                    BookingHold.status == "ACTIVE",
                )
            )
        ).scalar_one_or_none()
        if hold_row:
            hold_row.status = "CONVERTED"

    booking_ref = f"RVT-{secrets.token_hex(3).upper()}"
    owner_label = (vehicle.owner.business_name or vehicle.owner.full_name) if vehicle.owner else "MyRydeLink Fleet Owner"
    auto_agreement = _generate_car_specific_agreement(
        vehicle=vehicle,
        booking_ref=booking_ref,
        renter_name=current_user.full_name,
        owner_name=owner_label,
        start_date=payload.start_date,
        end_date=payload.end_date,
        pickup_city=payload.pickup_city,
        dropoff_city=payload.dropoff_city,
        rental_mode=payload.rental_mode,
        intended_zone=payload.intended_zone,
        cross_border=payload.cross_border_requested,
        deposit_tzs=deposit,
        total_tzs=total,
        selected_addons=selected_addons,
    )

    canonical_method, provider, display_method = normalize_payment_selection(
        payload.payment_method, payload.mobile_money_provider
    )

    booking = Booking(
        booking_ref=booking_ref,
        vehicle_id=vehicle.id,
        renter_id=current_user.id,
        owner_id=vehicle.owner_id,
        business_id=vehicle.business_id,
        channel=payload.channel,
        pricing_mode=quote["pricing_mode"],
        estimated_hours=payload.estimated_hours,
        estimated_km=payload.estimated_km,
        start_date=payload.start_date,
        end_date=payload.end_date,
        pickup_city=payload.pickup_city,
        dropoff_city=payload.dropoff_city,
        rental_mode=payload.rental_mode,
        intended_zone=payload.intended_zone,
        cross_border_requested=payload.cross_border_requested,
        selected_addons=selected_addons,
        base_amount_tzs=base_amount,
        addons_amount_tzs=addons_amount,
        one_way_fee_tzs=one_way_fee,
        deposit_tzs=deposit,
        total_amount_tzs=total,
        payment_method=display_method,
        corporate_lpo_ref=payload.corporate_lpo_ref,
        co_driver_name=payload.co_driver_name,
        co_driver_licence=payload.co_driver_licence,
        custom_agreement_text=auto_agreement,
        fuel_policy=vehicle.default_fuel_policy or "Return same fuel level",
        late_fee_per_day_tzs=vehicle.default_late_fee_tzs or 50000,
        status="REQUESTED",
        payment_status="UNPAID",
        handover_pin=f"{random.randint(100000, 999999)}",
        voucher_no=f"RVT{datetime.now(timezone.utc).strftime('%y%m%d')}{secrets.token_hex(3).upper()}",
        notes=payload.notes,
    )
    db.add(booking)
    await db.flush()

    # Load owner/vehicle relationships for snapshot payment initialization
    booking.owner = vehicle.owner
    booking.vehicle = vehicle
    booking.renter = current_user
    payment = await ensure_booking_payment(db, booking, commit=False)
    if canonical_method == "MOBILE_MONEY" and provider:
        payment.mobile_money_provider = provider
    elif canonical_method == "CASH":
        payment.payment_method = "CASH"
        payment.mobile_money_provider = None

    pay_note = (
        f"Cash payment expected directly to you (TZS {total:,})."
        if canonical_method == "CASH"
        else f"Direct {provider or 'Mobile Money'} payment expected (TZS {total:,})."
    )

    # Notify Vehicle Owner immediately (new booking + expected payment method)
    await _push_notification(
        db=db,
        user_id=vehicle.owner_id,
        kind="booking_request",
        title=f"New Car Request · {booking_ref}",
        body=f"{current_user.full_name} requested {vehicle.title} ({vehicle.plate_number}) from {payload.start_date} to {payload.end_date}. {pay_note}",
        link=f"/owner/bookings/{booking.id}",
        booking_id=booking.id,
    )
    # Notify Renter that direct payment instructions are available
    await _push_notification(
        db=db,
        user_id=current_user.id,
        kind="payment_instructions_available",
        title=f"Payment Instructions Ready · {booking_ref}",
        body=(
            f"Direct cash payment (TZS {total:,}) selected for {vehicle.title}."
            if canonical_method == "CASH"
            else f"View owner's registered {payment.owner_provider_snapshot or provider or 'Mobile Money'} payment details for {vehicle.title} (TZS {total:,})."
        ),
        link=f"/renter/trips/{booking.id}",
        booking_id=booking.id,
    )
    await db.commit()

    # Send real booking emails to Owner and Renter
    if vehicle.owner and vehicle.owner.email:
        fire_and_forget_email(
            to_email=vehicle.owner.email,
            subject=f"New Car Request · {booking_ref} ({vehicle.title})",
            headline=f"New Rental Request for {vehicle.title}",
            badge="New Request",
            body_lines=[
                f"{current_user.full_name} requested your {vehicle.title} ({vehicle.plate_number}).",
                pay_note,
            ],
            details=[
                ("Booking Ref", booking_ref),
                ("Renter", current_user.full_name),
                ("Dates", f"{payload.start_date} to {payload.end_date}"),
                ("Route", f"{payload.pickup_city} → {payload.dropoff_city}"),
                ("Total Payable", f"TZS {total:,}"),
                ("Payment Method", display_method),
            ],
            cta_label="Review Request in Owner Studio",
            cta_url=f"{settings.frontend_base_url}/owner/bookings/{booking.id}",
        )
    if current_user.email:
        schedule_email(
            send_booking_confirmation_email(
                to_email=current_user.email,
                full_name=current_user.full_name,
                booking_ref=booking_ref,
                vehicle_title=vehicle.title,
                dates=f"{payload.start_date} to {payload.end_date}",
                route=f"{payload.pickup_city} → {payload.dropoff_city}",
                total=total,
                payment_method=display_method,
                cta_url=f"{settings.frontend_base_url}/renter/trips/{booking.id}",
            )
        )

    refreshed = await _load_booking(db, booking.id)
    return _to_booking_out(refreshed, current_user.id)


@router.get("", response_model=list[BookingOut])
async def list_my_bookings(
    business_id: UUID | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if business_id:
        await require_business_access(db, current_user, business_id, "bookings:read")
        stmt = (
            select(Booking)
            .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
            .where(Booking.business_id == business_id)
            .order_by(Booking.created_at.desc())
        )
    else:
        auth_biz_ids = await get_authorized_business_ids(db, current_user, "bookings:read")
        filters = [Booking.renter_id == current_user.id, Booking.owner_id == current_user.id]
        if auth_biz_ids:
            filters.append(Booking.business_id.in_(auth_biz_ids))
        stmt = (
            select(Booking)
            .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
            .where(or_(*filters))
            .order_by(Booking.created_at.desc())
        )
    rows = (await db.execute(stmt)).scalars().all()
    receipts = (
        await db.execute(
            select(DigitalReceipt.booking_id, DigitalReceipt.verification_token).where(
                DigitalReceipt.booking_id.in_([b.id for b in rows])
            )
        )
    ).all() if rows else []
    token_map = {bid: tok for bid, tok in receipts}
    return [_to_booking_out(b, current_user.id, token_map.get(b.id)) for b in rows]


@router.get("/{booking_key}", response_model=BookingOut)
async def get_booking_detail(
    booking_key: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking: Booking | None = None
    try:
        parsed_id = UUID(booking_key)
        booking = (
            await db.execute(
                select(Booking)
                .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
                .where(Booking.id == parsed_id)
            )
        ).scalar_one_or_none()
    except ValueError:
        booking = (
            await db.execute(
                select(Booking)
                .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
                .where(Booking.booking_ref == booking_key.upper())
            )
        ).scalar_one_or_none()

    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if current_user.id not in (booking.owner_id, booking.renter_id) and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Unauthorized")
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(booking, current_user.id, rtok)


@router.patch("/{booking_id}/status", response_model=BookingOut)
async def update_booking_status(
    booking_id: UUID,
    payload: BookingStatusUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id):
        raise HTTPException(status_code=403, detail="Unauthorized")

    allowed = ALLOWED_TRANSITIONS.get(booking.status, set())
    if payload.status not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid transition from {booking.status} to {payload.status}",
        )

    if payload.status == "OWNER_APPROVED" and current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can approve booking")

    payment = await ensure_booking_payment(db, booking, commit=False)

    if payload.status == "READY_FOR_HANDOVER":
        if current_user.id != booking.owner_id:
            raise HTTPException(
                status_code=403,
                detail="Renters cannot confirm their own payment. Submit your payment reference for owner confirmation.",
            )
        if payment.payment_status not in ("OWNER_CONFIRMED", "VERIFIED"):
            raise HTTPException(
                status_code=400,
                detail="Confirm receipt of mobile money or cash in the Payments panel before marking ready for handover.",
            )

    if payload.status == "ACTIVE":
        if current_user.id != booking.owner_id:
            raise HTTPException(status_code=403, detail="Only owner can activate handover")
        # Section 7: ALL 5 prerequisites strictly enforced before starting countdown!
        if not booking.renter_signed_at or not booking.owner_signed_at or not booking.agreement_hash:
            raise HTTPException(
                status_code=400,
                detail="Rental activation requires both owner and renter to sign the same agreement version first.",
            )
        if payment.payment_status not in ("OWNER_CONFIRMED", "VERIFIED") or payment.amount_paid_tzs < payment.amount_due_tzs:
            raise HTTPException(
                status_code=400,
                detail="Rental activation requires full payment confirmation by the vehicle owner first.",
            )
        if not booking.handover_inspection:
            raise HTTPException(
                status_code=400,
                detail="Record the initial vehicle handover inspection before activating the rental countdown.",
            )
        if payload.handover_pin != booking.handover_pin:
            raise HTTPException(status_code=400, detail="Invalid 6-digit handover PIN")

        now = datetime.now(timezone.utc)
        booked_days = max(1, (booking.end_date - booking.start_date).days)
        deadline = now + timedelta(days=booked_days)
        booking.activated_at = now
        booking.handover_confirmed_at = now
        if not booking.original_return_deadline:
            booking.original_return_deadline = deadline
        booking.current_return_deadline = booking.current_return_deadline or deadline
        await record_payment_audit(
            db=db,
            actor=current_user,
            action="rental_activated",
            entity_type="booking",
            entity_id=booking.id,
            summary=(
                f"Authoritative rental countdown started for {booking.booking_ref}. "
                f"Original return deadline locked at {booking.original_return_deadline.isoformat()}."
            ),
            meta={
                "activated_at": now.isoformat(),
                "original_return_deadline": booking.original_return_deadline.isoformat(),
                "agreement_hash": booking.agreement_hash,
                "payment_status": payment.payment_status,
            },
        )

    if payload.status == "CANCELLED":
        if not payment.locked:
            payment.payment_status = "CANCELLED"
            payment.updated_at = datetime.now(timezone.utc)
            booking.payment_status = "CANCELLED"

    if payload.status == "COMPLETED" and not (booking.fines or []):
        booking.deposit_status = "REFUNDED"

    booking.status = payload.status
    booking.updated_at = datetime.now(timezone.utc)

    # Push live notification to the counterpart
    is_owner_actor = current_user.id == booking.owner_id
    target_uid = booking.renter_id if is_owner_actor else booking.owner_id
    target_link = f"/renter/trips/{booking.id}" if is_owner_actor else f"/owner/bookings/{booking.id}"
    car_name = booking.vehicle.title if booking.vehicle else "Vehicle"
    status_messages = {
        "OWNER_APPROVED": (f"Request Approved · {booking.booking_ref}", f"Owner approved your request for {car_name}. Review payment instructions & sign agreement."),
        "READY_FOR_HANDOVER": (f"Ready for Handover · {booking.booking_ref}", f"Payment confirmed for {car_name}. Complete signing & 6-digit PIN handover to start trip."),
        "ACTIVE": (f"Trip Activated · {booking.booking_ref}", f"Handover confirmed for {car_name}. Authoritative server return countdown is now running."),
        "COMPLETED": (f"Trip Completed · {booking.booking_ref}", f"Return confirmed for {car_name}. Receipt & deposit status updated."),
        "CANCELLED": (f"Booking Cancelled · {booking.booking_ref}", f"Booking for {car_name} was marked CANCELLED."),
        "DISPUTED": (f"Dispute Opened · {booking.booking_ref}", f"A dispute hold has been logged for {car_name}."),
    }
    if payload.status in status_messages:
        n_title, n_body = status_messages[payload.status]
        await _push_notification(db, target_uid, "booking_status", n_title, n_body, target_link, booking.id)

    await db.commit()

    # Send real status update email to counterpart
    if payload.status in status_messages:
        n_title, n_body = status_messages[payload.status]
        target_user = booking.renter if is_owner_actor else booking.owner
        if target_user and target_user.email:
            fire_and_forget_email(
                to_email=target_user.email,
                subject=n_title,
                headline=n_title,
                badge=payload.status.replace("_", " "),
                body_lines=[n_body],
                details=[
                    ("Booking Ref", booking.booking_ref),
                    ("Vehicle", car_name),
                    ("Status", payload.status.replace("_", " ")),
                ],
                cta_label="Open Trip & Agreement",
                cta_url=f"{settings.frontend_base_url}{target_link}",
            )

    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.patch("/{booking_id}/agreement", response_model=BookingOut)
async def update_owner_agreement(
    booking_id: UUID,
    payload: OwnerCustomAgreementRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can edit this agreement")

    booking.custom_agreement_text = payload.custom_agreement_text.strip()
    if payload.fuel_policy is not None:
        booking.fuel_policy = payload.fuel_policy.strip()
    if payload.late_fee_per_day_tzs is not None:
        booking.late_fee_per_day_tzs = payload.late_fee_per_day_tzs
    booking.owner_signed_at = None
    booking.renter_signed_at = None
    booking.agreement_hash = None
    booking.updated_at = datetime.now(timezone.utc)
    await _push_notification(
        db,
        booking.renter_id,
        "agreement_updated",
        f"Custom Agreement Ready · {booking.booking_ref}",
        f"Owner updated the car-specific rental agreement & terms for {booking.vehicle.title if booking.vehicle else 'your vehicle'}. Please review and sign.",
        f"/renter/trips/{booking.id}",
        booking.id,
    )
    await db.commit()
    # Agreement updates are delivered live via in-app notification (no intermediate email spam)
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/generate-agreement", response_model=BookingOut)
async def regenerate_car_agreement(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can generate this agreement")
    if not booking.vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    owner_label = (booking.owner.business_name or booking.owner.full_name) if booking.owner else "Owner"
    renter_label = booking.renter.full_name if booking.renter else "Renter"
    booking.custom_agreement_text = _generate_car_specific_agreement(
        vehicle=booking.vehicle,
        booking_ref=booking.booking_ref,
        renter_name=renter_label,
        owner_name=owner_label,
        start_date=booking.start_date,
        end_date=booking.end_date,
        pickup_city=booking.pickup_city,
        dropoff_city=booking.dropoff_city,
        rental_mode=booking.rental_mode,
        intended_zone=booking.intended_zone,
        cross_border=booking.cross_border_requested,
        deposit_tzs=booking.deposit_tzs,
        total_tzs=booking.total_amount_tzs,
        selected_addons=booking.selected_addons or [],
    )
    booking.fuel_policy = booking.vehicle.default_fuel_policy or booking.fuel_policy
    booking.late_fee_per_day_tzs = booking.vehicle.default_late_fee_tzs or booking.late_fee_per_day_tzs
    booking.owner_signed_at = None
    booking.renter_signed_at = None
    booking.agreement_hash = None
    booking.updated_at = datetime.now(timezone.utc)
    await _push_notification(
        db,
        booking.renter_id,
        "agreement_updated",
        f"Car-Specific Agreement Generated · {booking.booking_ref}",
        f"Owner generated the official rental agreement for {booking.vehicle.title} ({booking.vehicle.plate_number}).",
        f"/renter/trips/{booking.id}",
        booking.id,
    )
    await db.commit()
    # Agreement generation is delivered live via in-app notification (no intermediate email spam)
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.patch("/{booking_id}/billing", response_model=BookingOut)
async def update_owner_billing(
    booking_id: UUID,
    payload: OwnerCustomBillingRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can create/edit billing")

    if payload.base_amount_tzs is not None:
        booking.base_amount_tzs = payload.base_amount_tzs
    if payload.deposit_tzs is not None:
        booking.deposit_tzs = payload.deposit_tzs
    if payload.payment_method:
        booking.payment_method = payload.payment_method
    if payload.corporate_lpo_ref is not None:
        booking.corporate_lpo_ref = payload.corporate_lpo_ref.strip() or None

    items = [item.model_dump() for item in payload.invoice_items]
    booking.invoice_items = items
    extra_invoice_sum = sum(i["amount_tzs"] for i in items)
    booking.total_amount_tzs = (
        booking.base_amount_tzs
        + booking.addons_amount_tzs
        + booking.one_way_fee_tzs
        + booking.deposit_tzs
        + extra_invoice_sum
    )
    booking.updated_at = datetime.now(timezone.utc)
    await _push_notification(
        db,
        booking.renter_id,
        "billing_updated",
        f"Invoice Updated · {booking.booking_ref}",
        f"Owner updated billing for {booking.vehicle.title if booking.vehicle else 'Vehicle'} · New total: TZS {booking.total_amount_tzs:,}.",
        f"/renter/trips/{booking.id}",
        booking.id,
    )
    await db.commit()
    # Invoice updates are delivered live via in-app notification (no intermediate email spam)
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/sign-otp")
async def send_signing_otp(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id):
        raise HTTPException(status_code=403, detail="Unauthorized")

    code = f"{random.randint(100000, 999999)}"
    booking.signing_otp_code = code
    booking.signing_otp_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    await db.commit()

    car_name = booking.vehicle.title if booking.vehicle else "Vehicle Rental"
    email_sent, email_err = await send_email_async(
        to_email=current_user.email,
        subject=f"Your MyRydeLink Signing Code: {code} ({booking.booking_ref})",
        headline="Digital Agreement Verification Code",
        badge="OTP Security",
        body_lines=[
            f"Use the 6-digit code below to execute your legally binding digital signature on rental agreement {booking.booking_ref} for {car_name}.",
            "This code expires in 10 minutes. Never share this code with anyone.",
        ],
        highlight_code=code,
        highlight_label="6-Digit Signing OTP",
        details=[
            ("Booking Ref", booking.booking_ref),
            ("Vehicle", car_name),
            ("Signer", current_user.business_name or current_user.full_name),
        ],
    )

    return {
        "status": "sent",
        "sent_to": current_user.email,
        "email_sent": email_sent,
        "email_error": None if email_sent else email_err,
        "expires_in_sec": 600,
        # Expose fallback ONLY for synthetic @rovanta.tz seed accounts or if email delivery failed
        "demo_otp": None if email_sent else code,
    }


@router.post("/{booking_id}/sign", response_model=BookingOut)
async def sign_agreement(
    booking_id: UUID,
    payload: BookingSignRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not payload.consent_accepted:
        raise HTTPException(status_code=400, detail="Explicit contractual consent is required")
    booking = await _load_booking(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id):
        raise HTTPException(status_code=403, detail="Unauthorized")

    now = datetime.now(timezone.utc)
    if payload.method in ("otp", "otp_canvas"):
        if not payload.otp_code or payload.otp_code.strip() != (booking.signing_otp_code or ""):
            raise HTTPException(status_code=400, detail="Invalid 6-digit verification OTP code")
        if booking.signing_otp_expires_at and booking.signing_otp_expires_at < now:
            raise HTTPException(status_code=400, detail="Signing OTP has expired — please request a new code")
        booking.signing_otp_code = None
        booking.signing_otp_expires_at = None

    sig_data = payload.signature_data[:200_000] if payload.signature_data else None
    if current_user.id == booking.owner_id:
        booking.owner_signed_at = now
        booking.owner_signature_method = payload.method
        if sig_data:
            booking.owner_signature_data = sig_data
    if current_user.id == booking.renter_id:
        booking.renter_signed_at = now
        booking.renter_terms_accepted_at = now
        booking.renter_signature_method = payload.method
        if sig_data:
            booking.renter_signature_data = sig_data

    if booking.owner_signed_at and booking.renter_signed_at:
        raw = f"{booking.booking_ref}|{booking.vehicle_id}|{booking.start_date}|{booking.end_date}|{booking.total_amount_tzs}|{booking.custom_agreement_text or ''}|{booking.owner_signed_at.isoformat()}|{booking.renter_signed_at.isoformat()}|{booking.owner_signature_method}|{booking.renter_signature_method}"
        booking.agreement_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        agreement_key = f"private_agreements/{booking.id}.pdf"
        try:
            await storage_service.put(
                agreement_key,
                build_signed_agreement_pdf(booking),
                "application/pdf",
                "rental_agreement",
            )
        except StorageError as exc:
            await db.rollback()
            raise HTTPException(
                status_code=503,
                detail="Agreement storage is temporarily unavailable; the signature was not recorded. Please retry.",
            ) from exc
        booking.agreement_pdf_key = agreement_key

    booking.updated_at = now
    counterpart = booking.renter_id if current_user.id == booking.owner_id else booking.owner_id
    link = f"/renter/trips/{booking.id}" if current_user.id == booking.owner_id else f"/owner/bookings/{booking.id}"
    await _push_notification(
        db,
        counterpart,
        "agreement_signed",
        f"Agreement Signed · {booking.booking_ref}",
        f"{current_user.business_name or current_user.full_name} digitally signed the rental agreement for {booking.vehicle.title if booking.vehicle else 'Vehicle'}.",
        link,
        booking.id,
    )
    await db.commit()

    # Email counterpart (and both parties when dual-signed with SHA-256 hash)
    # Signature progress is delivered live via in-app notifications (no intermediate email spam)
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.get("/{booking_id}/agreement-file")
async def download_signed_agreement(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id) and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Unauthorized to access this rental agreement.")
    if not booking.agreement_pdf_key:
        raise HTTPException(status_code=404, detail="Signed agreement PDF is not available.")
    try:
        content = await storage_service.get(booking.agreement_pdf_key, "rental_agreement")
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Signed agreement PDF is missing from storage.") from exc
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Cache-Control": "private, no-store, max-age=0",
            "Content-Disposition": f'attachment; filename="rental-agreement-{booking.booking_ref}.pdf"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{booking_id}/extend", response_model=BookingOut)
async def extend_booking(
    booking_id: UUID,
    payload: BookingExtendRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Creates an extension amendment request requiring mutual approval.
    Never silently modifies or erases the original rental deadline.
    """
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.renter_id:
        raise HTTPException(status_code=403, detail="Only renter can request an extension amendment.")
    if booking.status not in ("READY_FOR_HANDOVER", "ACTIVE", "OWNER_APPROVED"):
        raise HTTPException(status_code=400, detail="Only upcoming or active rentals can be extended.")

    extra_cost = payload.extra_days * (booking.vehicle.daily_rate_tzs if booking.vehicle else 150000)
    base_deadline = booking.current_return_deadline or booking.original_return_deadline
    proposed_deadline = (base_deadline + timedelta(days=payload.extra_days)).isoformat() if base_deadline else None
    proposed_end_date = (booking.end_date + timedelta(days=payload.extra_days)).isoformat()
    ext_id = f"EXT-{secrets.token_hex(3).upper()}"
    now = datetime.now(timezone.utc)

    history = list(booking.extension_history or [])
    history.append(
        {
            "id": ext_id,
            "extra_days": payload.extra_days,
            "extra_cost_tzs": extra_cost,
            "original_return_deadline": booking.original_return_deadline.isoformat() if booking.original_return_deadline else None,
            "previous_end_date": booking.end_date.isoformat(),
            "proposed_end_date": proposed_end_date,
            "proposed_return_deadline": proposed_deadline,
            "status": "PENDING_OWNER_APPROVAL",
            "requested_by": current_user.full_name,
            "requested_at": now.isoformat(),
            "approved_by": None,
            "approved_at": None,
        }
    )
    booking.extension_history = history
    booking.updated_at = now

    await record_payment_audit(
        db=db,
        actor=current_user,
        action="extension_requested",
        entity_type="booking",
        entity_id=booking.id,
        summary=f"Renter requested +{payload.extra_days} day extension amendment ({ext_id}) on {booking.booking_ref}. Original deadline preserved.",
        meta={"extension_id": ext_id, "extra_days": payload.extra_days, "extra_cost_tzs": extra_cost},
    )
    await _push_notification(
        db,
        booking.owner_id,
        "booking_extension_requested",
        f"Extension Request +{payload.extra_days}d · {booking.booking_ref}",
        f"{current_user.full_name} requested +{payload.extra_days} day(s) (+TZS {extra_cost:,}). Mutual approval required.",
        f"/owner/bookings/{booking.id}",
        booking.id,
    )
    await db.commit()
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/extensions/{ext_id}/approve", response_model=BookingOut)
async def approve_booking_extension(
    booking_id: UUID,
    ext_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can approve an extension amendment.")

    history = list(booking.extension_history or [])
    target = next((item for item in history if item.get("id") == ext_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Extension amendment not found.")
    if target.get("status") != "PENDING_OWNER_APPROVAL":
        raise HTTPException(status_code=400, detail=f"Extension is already {target.get('status')}.")

    now = datetime.now(timezone.utc)
    extra_days = int(target["extra_days"])
    extra_cost = int(target["extra_cost_tzs"])

    # Preserve original_return_deadline forever; only update current_return_deadline & end_date
    booking.end_date = booking.end_date + timedelta(days=extra_days)
    if booking.current_return_deadline:
        booking.current_return_deadline = booking.current_return_deadline + timedelta(days=extra_days)
    elif booking.original_return_deadline:
        booking.current_return_deadline = booking.original_return_deadline + timedelta(days=extra_days)

    booking.base_amount_tzs += extra_cost
    booking.total_amount_tzs += extra_cost
    target["status"] = "APPROVED_MUTUAL"
    target["approved_by"] = current_user.business_name or current_user.full_name
    target["approved_at"] = now.isoformat()
    booking.extension_history = history
    booking.updated_at = now

    await record_payment_audit(
        db=db,
        actor=current_user,
        action="extension_approved",
        entity_type="booking",
        entity_id=booking.id,
        summary=(
            f"Owner mutually approved extension {ext_id} (+{extra_days}d) on {booking.booking_ref}. "
            f"Original deadline preserved."
        ),
        meta={
            "extension_id": ext_id,
            "original_return_deadline": booking.original_return_deadline.isoformat() if booking.original_return_deadline else None,
            "current_return_deadline": booking.current_return_deadline.isoformat() if booking.current_return_deadline else None,
        },
    )
    await _push_notification(
        db,
        booking.renter_id,
        "booking_extension_approved",
        f"Extension Approved +{extra_days}d · {booking.booking_ref}",
        f"Owner approved your +{extra_days} day extension amendment. Updated return date: {booking.end_date}.",
        f"/renter/trips/{booking.id}",
        booking.id,
    )
    await db.commit()
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/review", response_model=BookingOut)
async def review_booking(
    booking_id: UUID,
    payload: BookingReviewRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.renter_id:
        raise HTTPException(status_code=403, detail="Only renter can review this trip")
    if booking.status != "COMPLETED":
        raise HTTPException(status_code=400, detail="Reviews can be submitted after rental completion")

    booking.rating = payload.rating
    booking.review_text = payload.review_text.strip()
    if booking.vehicle:
        trips = booking.vehicle.trips_count or 1
        current_avg = float(booking.vehicle.rating_avg or 5.0)
        booking.vehicle.trips_count = trips + 1
        booking.vehicle.rating_avg = round((current_avg * trips + payload.rating) / (trips + 1), 2)

    await db.commit()
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/inspection", response_model=BookingOut)
async def submit_inspection(
    booking_id: UUID,
    payload: InspectionSubmitRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id):
        raise HTTPException(status_code=403, detail="Unauthorized")

    record = {
        "odometer_km": payload.odometer_km,
        "fuel_level": payload.fuel_level,
        "spare_tyre_ok": payload.spare_tyre_ok,
        "keys_handed": payload.keys_handed,
        "exterior_ok": payload.exterior_ok,
        "interior_ok": payload.interior_ok,
        "notes": payload.notes or "",
        "photos": payload.photos,
        "recorded_by": current_user.business_name or current_user.full_name,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    if payload.phase == "handover":
        booking.handover_inspection = record
    else:
        booking.return_inspection = record
        if booking.vehicle and payload.odometer_km > (booking.vehicle.odometer_km or 0):
            booking.vehicle.odometer_km = payload.odometer_km

    booking.updated_at = datetime.now(timezone.utc)
    await db.commit()
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.post("/{booking_id}/fines", response_model=BookingOut)
async def log_traffic_fine(
    booking_id: UUID,
    payload: TrafficFineCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can log traffic fines")

    fines = list(booking.fines or [])
    fines.append(
        {
            "id": secrets.token_hex(4).upper(),
            "reference": payload.reference.strip().upper(),
            "reason": payload.reason.strip(),
            "amount_tzs": payload.amount_tzs,
            "infraction_date": payload.infraction_date or datetime.now(timezone.utc).date().isoformat(),
            "logged_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    booking.fines = fines
    booking.deposit_status = "PARTIALLY_DEDUCTED"
    booking.updated_at = datetime.now(timezone.utc)
    await db.commit()
    if booking.renter and booking.renter.email:
        fire_and_forget_email(
            to_email=booking.renter.email,
            subject=f"Traffic Fine Logged · {booking.booking_ref}",
            headline="Traffic Citation Recorded on Trip",
            badge="Notice",
            body_lines=[
                f"A traffic citation ({payload.reference.strip().upper()}) of TZS {payload.amount_tzs:,} was logged on {booking.booking_ref}.",
                f"Reason: {payload.reason.strip()}",
            ],
            cta_label="View Trip Details",
            cta_url=f"{settings.frontend_base_url}/renter/trips/{booking.id}",
        )
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)


@router.patch("/{booking_id}/deposit", response_model=BookingOut)
async def update_deposit_status(
    booking_id: UUID,
    payload: DepositStatusUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only vehicle owner can update deposit status")

    booking.deposit_status = payload.deposit_status
    booking.updated_at = datetime.now(timezone.utc)
    await db.commit()
    refreshed = await _load_booking(db, booking.id)
    rtok = await _receipt_token_for(db, booking.id)
    return _to_booking_out(refreshed, current_user.id, rtok)
