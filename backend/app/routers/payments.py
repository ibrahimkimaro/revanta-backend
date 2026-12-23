from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user
from app.config import settings
from app.database import get_db
from app.services.email_service import fire_and_forget_email
from app.services.agreement_pdf_service import build_payment_receipt_pdf
from app.services.monetization_service import post_vehicle_booking_commission, reverse_booking_commission
from app.models import (
    Booking,
    BookingPayment,
    DigitalReceipt,
    OwnerPaymentProfile,
    PaymentAdjustment,
    PaymentSubmission,
    User,
)
from app.schemas import (
    BookingPaymentDetailOut,
    DigitalReceiptOut,
    OwnerPaymentProfileOut,
    OwnerPaymentProfileUpsert,
    PaymentAdjustmentCreate,
    PaymentAdjustmentOut,
    PaymentConfirmRequest,
    PaymentRejectRequest,
    PaymentSubmissionCreate,
    PaymentSubmissionOut,
    PublicReceiptVerifyOut,
)
from app.services.payment_service import (
    RECEIPT_STATEMENT,
    enforce_payment_rate_limit,
    ensure_booking_payment,
    ensure_digital_receipt,
    get_payment_adapter,
    mask_account_number,
    mask_person_name,
    mask_tx_ref,
    normalize_tx_reference,
    normalize_tz_phone,
    push_payment_notification,
    record_payment_audit,
)
from app.services.storage_service import storage_service

router = APIRouter(prefix="/api/payments", tags=["payments"])

def _profile_to_out(p: OwnerPaymentProfile) -> OwnerPaymentProfileOut:
    return OwnerPaymentProfileOut(
        id=p.id,
        owner_id=p.owner_id,
        account_holder_name=p.account_holder_name,
        mobile_money_provider=p.mobile_money_provider,
        mobile_money_number=p.mobile_money_number,
        bank_name=p.bank_name,
        bank_account_name=p.bank_account_name,
        bank_account_number_masked=mask_account_number(p.bank_account_number),
        has_bank_account=bool(p.bank_account_number),
        default_payment_method=p.default_payment_method,
        verification_status=p.verification_status,
        updated_at=p.updated_at,
    )


def _receipt_to_out(r: DigitalReceipt) -> DigitalReceiptOut:
    return DigitalReceiptOut(
        id=r.id,
        receipt_number=r.receipt_number,
        verification_token=r.verification_token,
        booking_ref=r.booking_ref,
        vehicle_summary=r.vehicle_summary,
        owner_name=r.owner_name,
        renter_name=r.renter_name,
        amount_received_tzs=r.amount_received_tzs,
        currency=r.currency,
        payment_method=r.payment_method,
        mobile_money_provider=r.mobile_money_provider,
        transaction_reference=r.transaction_reference,
        confirmed_at=r.confirmed_at,
        confirmed_by_name=r.confirmed_by_name,
        statement=r.statement,
        pdf_available=bool(r.receipt_pdf_key),
        generated_at=r.generated_at,
    )


async def _load_booking_full(db: AsyncSession, booking_id: UUID) -> Booking:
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


async def _build_payment_detail(
    db: AsyncSession,
    booking: Booking,
    payment: BookingPayment,
) -> BookingPaymentDetailOut:
    submissions = (
        await db.execute(
            select(PaymentSubmission)
            .where(PaymentSubmission.payment_id == payment.id)
            .order_by(desc(PaymentSubmission.created_at))
        )
    ).scalars().all()
    adjustments = (
        await db.execute(
            select(PaymentAdjustment)
            .where(PaymentAdjustment.payment_id == payment.id)
            .order_by(desc(PaymentAdjustment.created_at))
        )
    ).scalars().all()
    receipt = (
        await db.execute(
            select(DigitalReceipt).where(DigitalReceipt.payment_id == payment.id)
        )
    ).scalar_one_or_none()

    adapter = get_payment_adapter(payment.payment_method)
    instructions = adapter.build_instructions(payment)

    return BookingPaymentDetailOut(
        id=payment.id,
        booking_id=booking.id,
        booking_ref=booking.booking_ref,
        booking_status=booking.status,
        vehicle_title=booking.vehicle.title if booking.vehicle else None,
        vehicle_plate=booking.vehicle.plate_number if booking.vehicle else None,
        renter_id=booking.renter_id,
        renter_name=booking.renter.full_name if booking.renter else None,
        owner_id=booking.owner_id,
        owner_name=(booking.owner.business_name or booking.owner.full_name) if booking.owner else None,
        payment_method=payment.payment_method,
        mobile_money_provider=payment.mobile_money_provider,
        owner_account_name=payment.owner_account_name_snapshot,
        owner_mobile_number=payment.owner_mobile_number_snapshot,
        owner_provider=payment.owner_provider_snapshot,
        amount_due_tzs=payment.amount_due_tzs,
        amount_paid_tzs=payment.amount_paid_tzs,
        remaining_tzs=max(0, payment.amount_due_tzs - payment.amount_paid_tzs),
        currency=payment.currency,
        payment_status=payment.payment_status,
        verification_source=payment.verification_source,
        confirmed_at=payment.confirmed_at,
        confirmed_by_name=payment.confirmed_by_name,
        rejection_reason=payment.rejection_reason,
        dispute_reason=payment.dispute_reason,
        locked=payment.locked,
        instructions=instructions,
        submissions=[
            PaymentSubmissionOut(
                id=s.id,
                payment_id=s.payment_id,
                booking_id=s.booking_id,
                payment_method=s.payment_method,
                mobile_money_provider=s.mobile_money_provider,
                transaction_reference=s.transaction_reference,
                amount_tzs=s.amount_tzs,
                payer_phone=s.payer_phone,
                has_evidence=bool(s.evidence_path),
                evidence_filename=s.evidence_filename,
                evidence_mime=s.evidence_mime,
                evidence_size=s.evidence_size,
                notes=s.notes,
                status=s.status,
                reviewed_at=s.reviewed_at,
                review_notes=s.review_notes,
                created_at=s.created_at,
            )
            for s in submissions
        ],
        adjustments=[
            PaymentAdjustmentOut(
                id=a.id,
                kind=a.kind,
                amount_tzs=a.amount_tzs,
                reason=a.reason,
                reference=a.reference,
                created_by_name=a.created_by_name,
                created_at=a.created_at,
            )
            for a in adjustments
        ],
        receipt=_receipt_to_out(receipt) if receipt else None,
        created_at=payment.created_at,
        updated_at=payment.updated_at,
    )


# =============================================================================
# 1. OWNER PAYMENT PROFILE (Section 3)
# =============================================================================


@router.get("/profile/me", response_model=OwnerPaymentProfileOut | None)
async def get_my_payment_profile(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.account_type != "business" and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only vehicle owners have a payment profile.")
    profile = (
        await db.execute(
            select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == current_user.id)
        )
    ).scalar_one_or_none()
    return _profile_to_out(profile) if profile else None


@router.put("/profile/me", response_model=OwnerPaymentProfileOut)
async def upsert_my_payment_profile(
    payload: OwnerPaymentProfileUpsert,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.account_type != "business" and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only vehicle owners can manage a payment profile.")

    await enforce_payment_rate_limit(current_user.id, "profile_update", max_calls=10, window_seconds=300)
    clean_phone = normalize_tz_phone(payload.mobile_money_number)
    now = datetime.now(timezone.utc)

    profile = (
        await db.execute(
            select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == current_user.id)
        )
    ).scalar_one_or_none()

    if profile:
        before_meta = {
            "provider": profile.mobile_money_provider,
            "mobile_number_masked": mask_account_number(profile.mobile_money_number),
            "default_method": profile.default_payment_method,
        }
        profile.account_holder_name = payload.account_holder_name.strip()
        profile.mobile_money_provider = payload.mobile_money_provider
        profile.mobile_money_number = clean_phone
        profile.bank_name = payload.bank_name.strip() if payload.bank_name else None
        profile.bank_account_name = payload.bank_account_name.strip() if payload.bank_account_name else None
        if payload.bank_account_number is not None:
            stripped_bank = payload.bank_account_number.strip()
            # Keep existing bank account number if UI sent back masked placeholder
            if stripped_bank and not stripped_bank.startswith("*"):
                profile.bank_account_number = stripped_bank
            elif not stripped_bank:
                profile.bank_account_number = None
        profile.default_payment_method = payload.default_payment_method
        profile.updated_at = now
        action = "owner_payment_profile_updated"
        summary = (
            f"Updated owner payment profile ({profile.mobile_money_provider} · "
            f"{mask_account_number(profile.mobile_money_number)}). Existing confirmed bookings unaffected."
        )
    else:
        before_meta = None
        profile = OwnerPaymentProfile(
            owner_id=current_user.id,
            account_holder_name=payload.account_holder_name.strip(),
            mobile_money_provider=payload.mobile_money_provider,
            mobile_money_number=clean_phone,
            bank_name=payload.bank_name.strip() if payload.bank_name else None,
            bank_account_name=payload.bank_account_name.strip() if payload.bank_account_name else None,
            bank_account_number=payload.bank_account_number.strip() if payload.bank_account_number else None,
            default_payment_method=payload.default_payment_method,
            verification_status="VERIFIED" if current_user.verification_status == "VERIFIED" else "PENDING_REVIEW",
            updated_at=now,
        )
        db.add(profile)
        await db.flush()
        action = "owner_payment_profile_created"
        summary = (
            f"Registered owner payment profile ({profile.mobile_money_provider} · "
            f"{mask_account_number(profile.mobile_money_number)})."
        )

    await record_payment_audit(
        db=db,
        actor=current_user,
        action=action,
        entity_type="owner_payment_profile",
        entity_id=profile.id,
        summary=summary,
        meta={
            "before": before_meta,
            "after": {
                "provider": profile.mobile_money_provider,
                "mobile_number_masked": mask_account_number(profile.mobile_money_number),
                "default_method": profile.default_payment_method,
                "has_bank_account": bool(profile.bank_account_number),
            },
        },
    )
    await db.commit()
    await db.refresh(profile)
    return _profile_to_out(profile)


@router.get("/owner/{owner_id}/public")
async def get_owner_public_payment_info(
    owner_id: UUID,
    db: AsyncSession = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    profile = (
        await db.execute(
            select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == owner_id)
        )
    ).scalar_one_or_none()
    owner = (await db.execute(select(User).where(User.id == owner_id))).scalar_one_or_none()
    if not owner:
        raise HTTPException(status_code=404, detail="Owner not found")

    if not profile:
        return {
            "configured": False,
            "account_holder_name": owner.business_name or owner.full_name,
            "mobile_money_provider": "M-Pesa",
            "mobile_money_number_masked": mask_account_number(owner.phone),
            "default_payment_method": "MOBILE_MONEY",
            "verification_status": owner.verification_status,
        }

    return {
        "configured": True,
        "account_holder_name": profile.account_holder_name,
        "mobile_money_provider": profile.mobile_money_provider,
        "mobile_money_number_masked": mask_account_number(profile.mobile_money_number),
        "default_payment_method": profile.default_payment_method,
        "verification_status": profile.verification_status,
    }


# =============================================================================
# 2. OWNER PAYMENTS DASHBOARD (Section 5)
# =============================================================================


@router.get("/owner/dashboard")
async def owner_payments_dashboard(
    status_filter: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.account_type != "business" and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Owner account required.")

    owner_bookings = (
        await db.execute(
            select(Booking)
            .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
            .where(Booking.owner_id == current_user.id)
            .order_by(desc(Booking.created_at))
        )
    ).scalars().all()

    items: list[BookingPaymentDetailOut] = []
    counts = {
        "all": 0,
        "pending": 0,
        "unpaid_cash": 0,
        "confirmed": 0,
        "partial": 0,
        "rejected": 0,
        "refunded": 0,
        "disputed": 0,
    }
    total_confirmed_tzs = 0
    total_pending_tzs = 0

    for b in owner_bookings:
        payment = await ensure_booking_payment(db, b, commit=False)
        detail = await _build_payment_detail(db, b, payment)
        counts["all"] += 1
        st = detail.payment_status
        if st == "PENDING_OWNER_CONFIRMATION":
            counts["pending"] += 1
            total_pending_tzs += detail.remaining_tzs
        elif st == "UNPAID" and detail.payment_method == "CASH" and b.status not in ("CANCELLED", "COMPLETED"):
            counts["unpaid_cash"] += 1
            total_pending_tzs += detail.remaining_tzs
        elif st in ("OWNER_CONFIRMED", "VERIFIED"):
            counts["confirmed"] += 1
            total_confirmed_tzs += detail.amount_paid_tzs
        elif st == "PARTIALLY_PAID":
            counts["partial"] += 1
            total_confirmed_tzs += detail.amount_paid_tzs
            total_pending_tzs += detail.remaining_tzs
        elif st == "REJECTED":
            counts["rejected"] += 1
        elif st == "REFUNDED":
            counts["refunded"] += 1
        elif st == "DISPUTED":
            counts["disputed"] += 1

        if not status_filter or status_filter == "all":
            items.append(detail)
        elif status_filter == "pending" and (
            st == "PENDING_OWNER_CONFIRMATION"
            or (st == "UNPAID" and detail.payment_method == "CASH" and b.status not in ("CANCELLED", "COMPLETED"))
        ):
            items.append(detail)
        elif status_filter == "confirmed" and st in ("OWNER_CONFIRMED", "VERIFIED"):
            items.append(detail)
        elif status_filter == "partial" and st == "PARTIALLY_PAID":
            items.append(detail)
        elif status_filter == "rejected" and st == "REJECTED":
            items.append(detail)
        elif status_filter == "refunds" and st in ("REFUNDED", "DISPUTED"):
            items.append(detail)
        elif st == status_filter:
            items.append(detail)

    await db.commit()

    profile = (
        await db.execute(
            select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == current_user.id)
        )
    ).scalar_one_or_none()

    return {
        "counts": counts,
        "total_confirmed_tzs": total_confirmed_tzs,
        "total_pending_tzs": total_pending_tzs,
        "profile": _profile_to_out(profile) if profile else None,
        "payments": items,
    }


# =============================================================================
# 3. BOOKING PAYMENT DETAIL, SUBMISSION, CONFIRMATION, REJECTION & ADJUSTMENTS
# =============================================================================


@router.get("/bookings/{booking_id}", response_model=BookingPaymentDetailOut)
async def get_booking_payment(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking_full(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id) and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Unauthorized to view payment for this booking.")

    payment = await ensure_booking_payment(db, booking, commit=True)
    return await _build_payment_detail(db, booking, payment)


@router.post("/bookings/{booking_id}/submit", response_model=BookingPaymentDetailOut)
async def submit_mobile_money_payment(
    booking_id: UUID,
    payload: PaymentSubmissionCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Renter submits an external mobile money transaction reference (and optional
    evidence). Sets status to PENDING_OWNER_CONFIRMATION — NEVER marks as paid.
    """
    await enforce_payment_rate_limit(current_user.id, "submit_payment", max_calls=10, window_seconds=120)
    booking = await _load_booking_full(db, booking_id)
    if current_user.id != booking.renter_id:
        raise HTTPException(status_code=403, detail="Only the renter of this booking can submit payment proof.")
    if booking.status == "CANCELLED":
        raise HTTPException(status_code=400, detail="Cannot submit payment for a cancelled booking.")

    payment = await ensure_booking_payment(db, booking, commit=False)
    if payment.payment_method != "MOBILE_MONEY":
        raise HTTPException(
            status_code=400,
            detail="This booking uses Cash payment. The owner confirms physical cash receipt directly.",
        )
    if payment.payment_status in ("OWNER_CONFIRMED", "VERIFIED", "REFUNDED", "CANCELLED"):
        raise HTTPException(
            status_code=400,
            detail=f"Payment is already {payment.payment_status} and cannot accept new submissions.",
        )

    # Prevent duplicate pending submissions while one is awaiting owner review
    pending_exists = (
        await db.execute(
            select(func.count(PaymentSubmission.id)).where(
                PaymentSubmission.payment_id == payment.id,
                PaymentSubmission.status == "PENDING_OWNER_CONFIRMATION",
            )
        )
    ).scalar_one() or 0
    if pending_exists > 0:
        raise HTTPException(
            status_code=409,
            detail="A payment submission is already awaiting owner confirmation. Wait for owner review before resubmitting.",
        )

    clean_payer_phone = normalize_tz_phone(payload.payer_phone)
    tx_ref: str | None = None
    if payload.transaction_reference and payload.transaction_reference.strip():
        tx_ref = normalize_tx_reference(payload.transaction_reference)

        # Unique transaction reference check when optionally provided
        dup_ref = (
            await db.execute(
                select(PaymentSubmission).where(
                    PaymentSubmission.mobile_money_provider == payload.mobile_money_provider,
                    PaymentSubmission.transaction_reference == tx_ref,
                    PaymentSubmission.status != "REJECTED",
                )
            )
        ).scalar_one_or_none()
        if dup_ref:
            raise HTTPException(
                status_code=409,
                detail=f"Transaction reference {tx_ref} for {payload.mobile_money_provider} has already been submitted.",
            )

    # Validate optional uploaded evidence belongs to private evidence dir (prevent path traversal)
    safe_evidence_path = None
    if payload.evidence_path:
        fname = Path(payload.evidence_path).name
        if not fname.startswith(f"ev_{current_user.id.hex[:8]}_"):
            raise HTTPException(status_code=400, detail="Uploaded payment evidence does not belong to this account.")
        try:
            await storage_service.get(f"private_evidence/{fname}", "payment_evidence")
        except FileNotFoundError:
            raise HTTPException(status_code=400, detail="Uploaded payment evidence file could not be found.")
        safe_evidence_path = fname

    now = datetime.now(timezone.utc)
    submission = PaymentSubmission(
        payment_id=payment.id,
        booking_id=booking.id,
        submitted_by_id=current_user.id,
        payment_method="MOBILE_MONEY",
        mobile_money_provider=payload.mobile_money_provider,
        transaction_reference=tx_ref,
        amount_tzs=payload.amount_tzs,
        payer_phone=clean_payer_phone,
        evidence_path=safe_evidence_path,
        evidence_filename=payload.evidence_filename[:200] if payload.evidence_filename else None,
        evidence_mime=payload.evidence_mime[:100] if payload.evidence_mime else None,
        evidence_size=payload.evidence_size,
        notes=payload.notes.strip() if payload.notes else None,
        status="PENDING_OWNER_CONFIRMATION",
        created_at=now,
    )
    db.add(submission)

    payment.mobile_money_provider = payload.mobile_money_provider
    payment.payment_status = "PENDING_OWNER_CONFIRMATION"
    payment.rejection_reason = None
    payment.updated_at = now
    booking.payment_status = "PENDING_OWNER_CONFIRMATION"
    booking.updated_at = now

    car_name = booking.vehicle.title if booking.vehicle else "Vehicle"
    evidence_note = " with payment evidence attached" if safe_evidence_path else ""
    ref_segment = f" (Ref {tx_ref})" if tx_ref else ""

    # Notify Owner (mobile money submitted from payer phone + evidence if uploaded)
    await push_payment_notification(
        db=db,
        user_id=booking.owner_id,
        kind="payment_awaiting_confirmation",
        title=f"Payment Awaiting Confirmation · {booking.booking_ref}",
        body=(
            f"{current_user.full_name} sent {payload.mobile_money_provider} payment from {clean_payer_phone}{ref_segment} "
            f"(TZS {payload.amount_tzs:,}) for {car_name}{evidence_note}. Check your mobile money statement before confirming."
        ),
        link=f"/owner/bookings/{booking.id}",
        booking_id=booking.id,
    )
    if safe_evidence_path:
        await push_payment_notification(
            db=db,
            user_id=booking.owner_id,
            kind="payment_evidence_uploaded",
            title=f"Payment Evidence Uploaded · {booking.booking_ref}",
            body=f"Supporting screenshot/receipt ({payload.evidence_filename or 'file'}) uploaded by {current_user.full_name} ({clean_payer_phone}).",
            link=f"/owner/bookings/{booking.id}",
            booking_id=booking.id,
        )

    # Notify Renter that submission succeeded
    await push_payment_notification(
        db=db,
        user_id=booking.renter_id,
        kind="payment_submitted",
        title=f"Payment Submitted · {booking.booking_ref}",
        body=f"Your {payload.mobile_money_provider} payment from {clean_payer_phone} (TZS {payload.amount_tzs:,}) is pending owner verification.",
        link=f"/renter/trips/{booking.id}",
        booking_id=booking.id,
    )

    await record_payment_audit(
        db=db,
        actor=current_user,
        action="payment_submitted",
        entity_type="payment",
        entity_id=payment.id,
        summary=(
            f"Renter submitted {payload.mobile_money_provider} payment from {clean_payer_phone}{ref_segment} "
            f"(TZS {payload.amount_tzs:,}) for booking {booking.booking_ref}."
        ),
        meta={
            "booking_id": str(booking.id),
            "booking_ref": booking.booking_ref,
            "provider": payload.mobile_money_provider,
            "payer_phone": clean_payer_phone,
            "transaction_reference": tx_ref,
            "amount_tzs": payload.amount_tzs,
            "has_evidence": bool(safe_evidence_path),
        },
    )

    await db.commit()

    # Send transactional emails via Resend
    if booking.owner and booking.owner.email:
        fire_and_forget_email(
            to_email=booking.owner.email,
            subject=f"Payment Awaiting Confirmation · {booking.booking_ref}",
            headline="Renter Submitted Direct Mobile Money Payment",
            badge="Action Required",
            body_lines=[
                f"{current_user.full_name} reported sending TZS {payload.amount_tzs:,} via {payload.mobile_money_provider} from {clean_payer_phone} for {car_name}.",
                "Please check your actual mobile money statement before confirming receipt in MyRydeLink.",
            ],
            details=[
                ("Booking Ref", booking.booking_ref),
                ("Renter", current_user.full_name),
                ("Payer Mobile Number", clean_payer_phone),
                ("Provider", payload.mobile_money_provider),
                ("Amount Reported", f"TZS {payload.amount_tzs:,}"),
            ],
            cta_label="Review & Confirm Payment",
            cta_url=f"{settings.frontend_base_url}/owner/bookings/{booking.id}",
        )
    # Renter receives instant in-app status update; official receipt email is sent once Owner confirms

    return await _build_payment_detail(db, booking, payment)


@router.post("/bookings/{booking_id}/confirm", response_model=BookingPaymentDetailOut)
async def confirm_payment_received(
    booking_id: UUID,
    payload: PaymentConfirmRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    ONLY the vehicle owner of this booking can confirm that mobile money or
    physical cash was actually received.
    Does NOT automatically activate the rental countdown.
    """
    await enforce_payment_rate_limit(current_user.id, "confirm_payment", max_calls=20, window_seconds=120)
    booking = await _load_booking_full(db, booking_id)

    # Strict server-side authorization: renter NEVER allowed, other owners NEVER allowed
    if current_user.id != booking.owner_id:
        raise HTTPException(
            status_code=403,
            detail="Only the vehicle owner of this booking can confirm payment receipt.",
        )
    if booking.status == "CANCELLED":
        raise HTTPException(status_code=400, detail="Cannot confirm payment on a cancelled booking.")

    payment = await ensure_booking_payment(db, booking, commit=False)
    if payment.locked and payment.payment_status in ("OWNER_CONFIRMED", "VERIFIED"):
        raise HTTPException(
            status_code=409,
            detail="This payment is already confirmed and immutable. Record an adjustment or refund if needed.",
        )
    if payment.payment_status in ("REFUNDED", "CANCELLED"):
        raise HTTPException(status_code=400, detail=f"Cannot confirm payment in status {payment.payment_status}.")

    now = datetime.now(timezone.utc)
    confirmer_name = current_user.business_name or current_user.full_name
    tx_ref: str | None = None
    target_submission: PaymentSubmission | None = None

    if payment.payment_method == "MOBILE_MONEY":
        if payload.submission_id:
            target_submission = (
                await db.execute(
                    select(PaymentSubmission).where(
                        PaymentSubmission.id == payload.submission_id,
                        PaymentSubmission.payment_id == payment.id,
                    )
                )
            ).scalar_one_or_none()
        else:
            target_submission = (
                await db.execute(
                    select(PaymentSubmission)
                    .where(
                        PaymentSubmission.payment_id == payment.id,
                        PaymentSubmission.status == "PENDING_OWNER_CONFIRMATION",
                    )
                    .order_by(desc(PaymentSubmission.created_at))
                )
            ).scalars().first()

        if not target_submission:
            raise HTTPException(
                status_code=400,
                detail="No pending mobile money submission found to confirm.",
            )
        if target_submission.status != "PENDING_OWNER_CONFIRMATION":
            raise HTTPException(
                status_code=409,
                detail=f"Submission is already {target_submission.status}.",
            )
        tx_ref = target_submission.transaction_reference
    else:
        # Cash payment: create an immutable confirmation record of cash physically received
        target_submission = PaymentSubmission(
            payment_id=payment.id,
            booking_id=booking.id,
            submitted_by_id=current_user.id,
            payment_method="CASH",
            mobile_money_provider=None,
            transaction_reference=None,
            amount_tzs=payload.amount_received_tzs,
            notes=payload.notes.strip() if payload.notes else "Physical cash received by vehicle owner",
            status="CONFIRMED",
            reviewed_by_id=current_user.id,
            reviewed_at=now,
            review_notes=payload.notes.strip() if payload.notes else "Confirmed in person",
            created_at=now,
        )
        db.add(target_submission)

    adapter = get_payment_adapter(payment.payment_method)
    next_status, new_total_paid = adapter.validate_manual_confirmation(
        amount_due_tzs=payment.amount_due_tzs,
        already_paid_tzs=payment.amount_paid_tzs,
        amount_received_tzs=payload.amount_received_tzs,
        allow_partial=payload.allow_partial,
        adjustment_reason=payload.adjustment_reason,
    )

    if target_submission and target_submission.status == "PENDING_OWNER_CONFIRMATION":
        target_submission.status = "CONFIRMED"
        target_submission.reviewed_by_id = current_user.id
        target_submission.reviewed_at = now
        target_submission.review_notes = (
            payload.notes.strip() if payload.notes else "Confirmed by owner after checking receipt"
        )

    payment.amount_paid_tzs = new_total_paid
    payment.payment_status = next_status
    payment.rejection_reason = None
    payment.confirmed_at = now
    payment.confirmed_by_id = current_user.id
    payment.confirmed_by_name = confirmer_name
    payment.updated_at = now
    booking.payment_status = next_status
    booking.updated_at = now

    if next_status == "PARTIALLY_PAID":
        db.add(
            PaymentAdjustment(
                payment_id=payment.id,
                booking_id=booking.id,
                kind="PARTIAL_PAYMENT",
                amount_tzs=payload.amount_received_tzs,
                reason=payload.notes or payload.adjustment_reason or "Partial payment confirmed by owner",
                reference=tx_ref,
                created_by_id=current_user.id,
                created_by_name=confirmer_name,
                created_at=now,
            )
        )
    elif new_total_paid > payment.amount_due_tzs and payload.adjustment_reason:
        db.add(
            PaymentAdjustment(
                payment_id=payment.id,
                booking_id=booking.id,
                kind="ADJUSTMENT",
                amount_tzs=new_total_paid - payment.amount_due_tzs,
                reason=payload.adjustment_reason.strip(),
                reference=tx_ref,
                created_by_id=current_user.id,
                created_by_name=confirmer_name,
                created_at=now,
            )
        )

    car_name = booking.vehicle.title if booking.vehicle else "Vehicle"
    generated_receipt: DigitalReceipt | None = None

    if next_status == "OWNER_CONFIRMED":
        payment.locked = True
        # Move OWNER_APPROVED booking to READY_FOR_HANDOVER — NEVER activates countdown!
        if booking.status == "OWNER_APPROVED":
            booking.status = "READY_FOR_HANDOVER"
        generated_receipt = await ensure_digital_receipt(db, booking, payment, tx_ref)
        # Post idempotent marketplace commission & customer service fee to auditable financial ledger
        await post_vehicle_booking_commission(db, booking, int(payment.amount_paid_tzs), current_user.id)

        await push_payment_notification(
            db=db,
            user_id=booking.renter_id,
            kind="payment_confirmed",
            title=f"Payment Confirmed by Owner · {booking.booking_ref}",
            body=(
                f"{confirmer_name} confirmed receipt of TZS {payment.amount_paid_tzs:,} "
                f"({payment.mobile_money_provider or 'Cash'}) for {car_name}. Receipt #{generated_receipt.receipt_number} is ready."
            ),
            link=f"/renter/trips/{booking.id}",
            booking_id=booking.id,
        )
        await push_payment_notification(
            db=db,
            user_id=booking.renter_id,
            kind="receipt_generated",
            title=f"Digital Receipt Ready · {generated_receipt.receipt_number}",
            body=f"{RECEIPT_STATEMENT} Booking {booking.booking_ref}.",
            link=f"/renter/trips/{booking.id}",
            booking_id=booking.id,
        )
        await push_payment_notification(
            db=db,
            user_id=booking.owner_id,
            kind="payment_confirmation_completed",
            title=f"Receipt Issued · {generated_receipt.receipt_number}",
            body=f"Confirmed TZS {payment.amount_paid_tzs:,} for {booking.booking_ref}. Rental starts only after signing & handover PIN.",
            link=f"/owner/bookings/{booking.id}",
            booking_id=booking.id,
        )
    else:
        remaining = max(0, payment.amount_due_tzs - payment.amount_paid_tzs)
        await push_payment_notification(
            db=db,
            user_id=booking.renter_id,
            kind="partial_payment_recorded",
            title=f"Partial Payment Recorded · {booking.booking_ref}",
            body=(
                f"{confirmer_name} confirmed TZS {payload.amount_received_tzs:,} for {car_name}. "
                f"Remaining balance: TZS {remaining:,}."
            ),
            link=f"/renter/trips/{booking.id}",
            booking_id=booking.id,
        )

    await record_payment_audit(
        db=db,
        actor=current_user,
        action="payment_confirmed" if next_status == "OWNER_CONFIRMED" else "partial_payment_confirmed",
        entity_type="payment",
        entity_id=payment.id,
        summary=(
            f"Owner confirmed TZS {payload.amount_received_tzs:,} ({payment.payment_method}"
            f"{'/' + payment.mobile_money_provider if payment.mobile_money_provider else ''}) "
            f"for {booking.booking_ref} -> {next_status}."
        ),
        meta={
            "booking_id": str(booking.id),
            "booking_ref": booking.booking_ref,
            "amount_received_tzs": payload.amount_received_tzs,
            "total_paid_tzs": new_total_paid,
            "amount_due_tzs": payment.amount_due_tzs,
            "transaction_reference": tx_ref,
            "receipt_number": generated_receipt.receipt_number if generated_receipt else None,
        },
    )

    await db.commit()

    # Send confirmation / digital receipt emails via Resend
    if next_status == "OWNER_CONFIRMED" and generated_receipt:
        verify_url = f"{settings.frontend_base_url}/verify/receipt/{generated_receipt.verification_token}"
        receipt_details = [
            ("Receipt Number", generated_receipt.receipt_number),
            ("Booking Reference", booking.booking_ref),
            ("Vehicle", generated_receipt.vehicle_summary),
            ("Amount Confirmed", f"TZS {payment.amount_paid_tzs:,}"),
            ("Payment Method", payment.mobile_money_provider or "Cash (Direct to Owner)"),
            ("Confirmed By", confirmer_name),
        ]
        if target_submission and target_submission.payer_phone:
            receipt_details.append(("Payer Mobile Number", target_submission.payer_phone))
        if tx_ref:
            receipt_details.append(("Transaction Ref", tx_ref))

        for recipient_email, portal_path in (
            (booking.renter.email if booking.renter else None, f"/renter/trips/{booking.id}"),
            (booking.owner.email if booking.owner else None, f"/owner/bookings/{booking.id}"),
        ):
            if recipient_email:
                fire_and_forget_email(
                    to_email=recipient_email,
                    subject=f"Official Digital Receipt #{generated_receipt.receipt_number} · {booking.booking_ref}",
                    headline="Payment Confirmed & Digital Receipt Issued",
                    badge="Confirmed",
                    body_lines=[
                        RECEIPT_STATEMENT,
                        f"Your verifiable receipt for {car_name} is ready. Remember: the rental countdown starts only after both parties sign the agreement and confirm physical handover with the 6-digit PIN.",
                    ],
                    details=receipt_details,
                    cta_label="Verify Official Receipt",
                    cta_url=verify_url,
                    footer_note=f"Open booking in MyRydeLink: {settings.frontend_base_url}{portal_path}",
                )
    elif next_status == "PARTIALLY_PAID" and booking.renter and booking.renter.email:
        remaining = max(0, payment.amount_due_tzs - payment.amount_paid_tzs)
        fire_and_forget_email(
            to_email=booking.renter.email,
            subject=f"Partial Payment Confirmed · {booking.booking_ref}",
            headline="Partial Payment Recorded by Owner",
            badge="Partial Payment",
            body_lines=[
                f"{confirmer_name} confirmed receiving TZS {payload.amount_received_tzs:,} for {car_name}.",
                f"Remaining balance due: TZS {remaining:,}.",
            ],
            details=[
                ("Booking Ref", booking.booking_ref),
                ("Confirmed So Far", f"TZS {payment.amount_paid_tzs:,}"),
                ("Remaining Balance", f"TZS {remaining:,}"),
            ],
            cta_label="Complete Remaining Payment",
            cta_url=f"{settings.frontend_base_url}/renter/trips/{booking.id}",
        )

    return await _build_payment_detail(db, booking, payment)


@router.post("/bookings/{booking_id}/reject", response_model=BookingPaymentDetailOut)
async def reject_payment_submission(
    booking_id: UUID,
    payload: PaymentRejectRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await enforce_payment_rate_limit(current_user.id, "reject_payment", max_calls=20, window_seconds=120)
    booking = await _load_booking_full(db, booking_id)
    if current_user.id != booking.owner_id:
        raise HTTPException(status_code=403, detail="Only the vehicle owner can reject a payment submission.")

    payment = await ensure_booking_payment(db, booking, commit=False)
    if payment.locked:
        raise HTTPException(status_code=409, detail="Cannot reject a payment that has already been confirmed.")

    if payload.submission_id:
        submission = (
            await db.execute(
                select(PaymentSubmission).where(
                    PaymentSubmission.id == payload.submission_id,
                    PaymentSubmission.payment_id == payment.id,
                )
            )
        ).scalar_one_or_none()
    else:
        submission = (
            await db.execute(
                select(PaymentSubmission)
                .where(
                    PaymentSubmission.payment_id == payment.id,
                    PaymentSubmission.status == "PENDING_OWNER_CONFIRMATION",
                )
                .order_by(desc(PaymentSubmission.created_at))
            )
        ).scalars().first()

    if not submission or submission.status != "PENDING_OWNER_CONFIRMATION":
        raise HTTPException(status_code=400, detail="No pending payment submission to reject.")

    now = datetime.now(timezone.utc)
    submission.status = "REJECTED"
    submission.reviewed_by_id = current_user.id
    submission.reviewed_at = now
    submission.review_notes = payload.reason.strip()

    payment.payment_status = "PARTIALLY_PAID" if payment.amount_paid_tzs > 0 else "REJECTED"
    payment.rejection_reason = payload.reason.strip()
    payment.updated_at = now
    booking.payment_status = payment.payment_status
    booking.updated_at = now

    await push_payment_notification(
        db=db,
        user_id=booking.renter_id,
        kind="payment_rejected",
        title=f"Payment Rejected · {booking.booking_ref}",
        body=f"Owner rejected mobile money payment ({submission.payer_phone or submission.transaction_reference or 'submission'}): {payload.reason.strip()}. Please verify and resubmit.",
        link=f"/renter/trips/{booking.id}",
        booking_id=booking.id,
    )

    await record_payment_audit(
        db=db,
        actor=current_user,
        action="payment_rejected",
        entity_type="payment",
        entity_id=payment.id,
        summary=f"Owner rejected submission ({submission.payer_phone or submission.transaction_reference}) for {booking.booking_ref}: {payload.reason.strip()}",
        meta={
            "booking_id": str(booking.id),
            "submission_id": str(submission.id),
            "payer_phone": submission.payer_phone,
            "transaction_reference": submission.transaction_reference,
            "reason": payload.reason.strip(),
        },
    )

    await db.commit()

    if booking.renter and booking.renter.email:
        fire_and_forget_email(
            to_email=booking.renter.email,
            subject=f"Payment Submission Rejected · {booking.booking_ref}",
            headline="Owner Could Not Confirm Your Payment",
            badge="Action Required",
            body_lines=[
                f"The vehicle owner rejected your submitted mobile money payment for {booking.vehicle.title if booking.vehicle else 'your booking'}.",
                f"Reason provided: {payload.reason.strip()}",
                "Please double-check your mobile money transfer and submit again.",
            ],
            details=[
                ("Booking Ref", booking.booking_ref),
                ("Submitted Number", submission.payer_phone or "—"),
                ("Amount", f"TZS {submission.amount_tzs:,}"),
            ],
            cta_label="Resubmit Payment Details",
            cta_url=f"{settings.frontend_base_url}/renter/trips/{booking.id}",
        )

    return await _build_payment_detail(db, booking, payment)


@router.post("/bookings/{booking_id}/adjustments", response_model=BookingPaymentDetailOut)
async def create_payment_adjustment(
    booking_id: UUID,
    payload: PaymentAdjustmentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Immutable correction / refund / dispute ledger linked to the original payment.
    Confirmed payment records are never deleted or silently overwritten.
    """
    await enforce_payment_rate_limit(current_user.id, "payment_adjustment", max_calls=15, window_seconds=120)
    booking = await _load_booking_full(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id) and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Unauthorized.")

    if payload.kind in ("REFUND", "REVERSAL", "ADJUSTMENT") and current_user.id != booking.owner_id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only the vehicle owner can record a refund, reversal, or adjustment.")

    payment = await ensure_booking_payment(db, booking, commit=False)
    now = datetime.now(timezone.utc)
    actor_name = current_user.business_name or current_user.full_name

    adj = PaymentAdjustment(
        payment_id=payment.id,
        booking_id=booking.id,
        kind=payload.kind,
        amount_tzs=payload.amount_tzs,
        reason=payload.reason.strip(),
        reference=payload.reference.strip().upper() if payload.reference else None,
        created_by_id=current_user.id,
        created_by_name=actor_name,
        created_at=now,
    )
    db.add(adj)

    if payload.kind == "REFUND":
        payment.payment_status = "REFUNDED"
        booking.payment_status = "REFUNDED"
        booking.deposit_status = "REFUNDED"
        await push_payment_notification(
            db=db,
            user_id=booking.renter_id,
            kind="refund_updated",
            title=f"Payment Refund Recorded · {booking.booking_ref}",
            body=f"{actor_name} recorded a refund of TZS {payload.amount_tzs:,}: {payload.reason.strip()}",
            link=f"/renter/trips/{booking.id}",
            booking_id=booking.id,
        )
    elif payload.kind == "DISPUTE":
        payment.payment_status = "DISPUTED"
        payment.dispute_reason = payload.reason.strip()
        booking.payment_status = "DISPUTED"
        booking.dispute_reason = payload.reason.strip()
        target_uid = booking.owner_id if current_user.id == booking.renter_id else booking.renter_id
        target_link = f"/owner/bookings/{booking.id}" if target_uid == booking.owner_id else f"/renter/trips/{booking.id}"
        await push_payment_notification(
            db=db,
            user_id=target_uid,
            kind="payment_dispute_opened",
            title=f"Payment Dispute Opened · {booking.booking_ref}",
            body=f"{actor_name} opened a payment dispute: {payload.reason.strip()}",
            link=target_link,
            booking_id=booking.id,
        )

    payment.updated_at = now
    booking.updated_at = now

    await record_payment_audit(
        db=db,
        actor=current_user,
        action=f"payment_{payload.kind.lower()}",
        entity_type="payment",
        entity_id=payment.id,
        summary=f"{actor_name} recorded {payload.kind} (TZS {payload.amount_tzs:,}) on {booking.booking_ref}: {payload.reason.strip()}",
        meta={
            "booking_id": str(booking.id),
            "kind": payload.kind,
            "amount_tzs": payload.amount_tzs,
            "reference": payload.reference,
        },
    )

    if payload.kind == "REFUND":
        await reverse_booking_commission(
            db=db,
            service_type="vehicle_rental",
            booking_id=booking.id,
            booking_ref=booking.booking_ref,
            provider_user_id=booking.owner_id,
            reason=payload.reason.strip(),
            actor_id=current_user.id,
        )

    await db.commit()

    if payload.kind == "REFUND" and booking.renter and booking.renter.email:
        fire_and_forget_email(
            to_email=booking.renter.email,
            subject=f"Payment Refund Recorded · {booking.booking_ref}",
            headline="Refund Recorded on Your Booking",
            badge="Refund",
            body_lines=[
                f"{actor_name} recorded a refund of TZS {payload.amount_tzs:,} for booking {booking.booking_ref}.",
                f"Reason: {payload.reason.strip()}",
            ],
            cta_label="View Booking Ledger",
            cta_url=f"{settings.frontend_base_url}/renter/trips/{booking.id}",
        )
    elif payload.kind == "DISPUTE":
        target_user = booking.owner if current_user.id == booking.renter_id else booking.renter
        target_path = f"/owner/bookings/{booking.id}" if target_user and target_user.id == booking.owner_id else f"/renter/trips/{booking.id}"
        if target_user and target_user.email:
            fire_and_forget_email(
                to_email=target_user.email,
                subject=f"Payment Dispute Opened · {booking.booking_ref}",
                headline="Payment Dispute Flagged",
                badge="Dispute",
                body_lines=[
                    f"{actor_name} opened a payment dispute on booking {booking.booking_ref}.",
                    f"Details: {payload.reason.strip()}",
                ],
                cta_label="Review Booking",
                cta_url=f"{settings.frontend_base_url}{target_path}",
            )

    return await _build_payment_detail(db, booking, payment)


# =============================================================================
# 4. AUTHORIZED PAYMENT EVIDENCE DOWNLOAD & PUBLIC QR RECEIPT VERIFICATION
# =============================================================================


@router.get("/evidence/{submission_id}")
async def get_payment_evidence_file(
    submission_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sub = (
        await db.execute(select(PaymentSubmission).where(PaymentSubmission.id == submission_id))
    ).scalar_one_or_none()
    if not sub or not sub.evidence_path:
        raise HTTPException(status_code=404, detail="Payment evidence not found.")

    booking = await _load_booking_full(db, sub.booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id) and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Unauthorized to access this payment evidence.")

    stored_name = Path(sub.evidence_path).name
    try:
        content = await storage_service.get(
            f"private_evidence/{stored_name}",
            "payment_evidence",
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Evidence file missing from storage.")

    filename = (sub.evidence_filename or stored_name).replace('"', "").replace("\r", "").replace("\n", "")
    return Response(
        content=content,
        media_type=sub.evidence_mime or "application/octet-stream",
        headers={
            "Cache-Control": "private, no-store, max-age=0",
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/receipts/{booking_id}/file")
async def download_payment_receipt_pdf(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    booking = await _load_booking_full(db, booking_id)
    if current_user.id not in (booking.owner_id, booking.renter_id):
        raise HTTPException(status_code=403, detail="Only the renter or vehicle owner can access this receipt.")
    receipt = (
        await db.execute(select(DigitalReceipt).where(DigitalReceipt.booking_id == booking.id))
    ).scalar_one_or_none()
    if not receipt:
        raise HTTPException(status_code=404, detail="Payment receipt not found.")
    if not receipt.receipt_pdf_key:
        receipt_key = f"private_receipts/{receipt.id}.pdf"
        await storage_service.put(
            receipt_key,
            build_payment_receipt_pdf(booking, receipt),
            "application/pdf",
            "payment_receipt",
        )
        receipt.receipt_pdf_key = receipt_key
        await db.commit()
    try:
        content = await storage_service.get(receipt.receipt_pdf_key, "payment_receipt")
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Payment receipt file is missing from storage.") from exc
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Cache-Control": "private, no-store, max-age=0",
            "Content-Disposition": f'attachment; filename="payment-receipt-{receipt.receipt_number}.pdf"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/receipts/verify/{verification_token}", response_model=PublicReceiptVerifyOut)
async def verify_public_receipt(
    verification_token: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Public non-sensitive verification endpoint for QR codes on MyRydeLink receipts.
    Exposes only safe receipt verification metadata — never exposes phone numbers,
    emails, bank accounts, or full identity documents.
    """
    receipt = (
        await db.execute(
            select(DigitalReceipt)
            .options(selectinload(DigitalReceipt.payment))
            .where(DigitalReceipt.verification_token == verification_token.strip())
        )
    ).scalar_one_or_none()
    if not receipt:
        raise HTTPException(status_code=404, detail="Receipt verification token not found.")

    pay_status = receipt.payment.payment_status if receipt.payment else "OWNER_CONFIRMED"
    verif_status = (
        "REFUNDED"
        if pay_status == "REFUNDED"
        else "DISPUTED"
        if pay_status == "DISPUTED"
        else "CONFIRMED"
    )

    return PublicReceiptVerifyOut(
        valid=verif_status == "CONFIRMED",
        status=verif_status,
        receipt_number=receipt.receipt_number,
        booking_ref=receipt.booking_ref,
        vehicle_summary=receipt.vehicle_summary,
        owner_name=receipt.owner_name,
        renter_masked_name=mask_person_name(receipt.renter_name),
        amount_received_tzs=receipt.amount_received_tzs,
        currency=receipt.currency,
        payment_method=receipt.payment_method,
        mobile_money_provider=receipt.mobile_money_provider,
        transaction_reference_masked=mask_tx_ref(receipt.transaction_reference),
        confirmed_at=receipt.confirmed_at,
        confirmed_by_name=receipt.confirmed_by_name,
        statement=receipt.statement,
        generated_at=receipt.generated_at,
    )
