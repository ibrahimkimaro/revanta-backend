from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime, timezone
import re
import secrets
import time
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import redis_client
from app.models import (
    AuditLog,
    Booking,
    BookingPayment,
    DigitalReceipt,
    Notification,
    OwnerPaymentProfile,
    User,
)
from app.services.agreement_pdf_service import build_payment_receipt_pdf
from app.services.storage_service import storage_service

MOBILE_MONEY_PROVIDERS = ("M-Pesa", "Airtel Money", "Mixx by Yas", "HaloPesa")
PAYMENT_METHODS = ("MOBILE_MONEY", "CASH")
PAYMENT_STATUSES = (
    "UNPAID",
    "PENDING_OWNER_CONFIRMATION",
    "OWNER_CONFIRMED",
    "REJECTED",
    "VERIFIED",
    "PARTIALLY_PAID",
    "REFUNDED",
    "DISPUTED",
    "CANCELLED",
)
RECEIPT_STATEMENT = "Payment received and confirmed by the vehicle owner through MyRydeLink."

# In-memory fallback rate limiter buckets if Redis is temporarily unavailable
_MEM_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)


def normalize_payment_selection(
    payment_method: str | None,
    mobile_money_provider: str | None = None,
) -> tuple[str, str | None, str]:
    """
    Normalize input into (canonical_method, mobile_money_provider, display_method).
    Supports both canonical ('MOBILE_MONEY'/'CASH') and provider names ('M-Pesa', etc.).
    """
    raw_method = (payment_method or "MOBILE_MONEY").strip()
    raw_lower = raw_method.lower()

    if raw_lower in ("cash", "cash_direct", "direct cash"):
        return "CASH", None, "Cash"

    # Direct provider name passed in payment_method (legacy booking UI compatibility)
    provider_map = {
        "m-pesa": "M-Pesa",
        "mpesa": "M-Pesa",
        "airtel money": "Airtel Money",
        "airtel": "Airtel Money",
        "mixx by yas": "Mixx by Yas",
        "tigo pesa": "Mixx by Yas",
        "yas": "Mixx by Yas",
        "halopesa": "HaloPesa",
        "halo pesa": "HaloPesa",
    }
    if raw_lower in provider_map:
        prov = provider_map[raw_lower]
        return "MOBILE_MONEY", prov, prov

    if raw_lower in ("mobile_money", "mobile money"):
        prov_key = (mobile_money_provider or "M-Pesa").strip().lower()
        prov = provider_map.get(prov_key, mobile_money_provider or "M-Pesa")
        if prov not in MOBILE_MONEY_PROVIDERS:
            prov = "M-Pesa"
        return "MOBILE_MONEY", prov, prov

    # Fallback for any legacy corporate/bank values on old bookings
    return "MOBILE_MONEY", mobile_money_provider or "M-Pesa", raw_method


def normalize_tx_reference(ref: str) -> str:
    cleaned = re.sub(r"\s+", "", (ref or "").strip()).upper()
    if len(cleaned) < 4 or len(cleaned) > 80:
        raise HTTPException(
            status_code=400,
            detail="Transaction reference must be between 4 and 80 characters.",
        )
    if not re.match(r"^[A-Z0-9._\-/]+$", cleaned):
        raise HTTPException(
            status_code=400,
            detail="Transaction reference contains invalid characters.",
        )
    return cleaned


def normalize_tz_phone(phone: str) -> str:
    cleaned = re.sub(r"[\s\-()]+", "", (phone or "").strip())
    if len(cleaned) < 9 or len(cleaned) > 20 or not re.match(r"^\+?[0-9]+$", cleaned):
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid registered mobile money phone number (e.g. +255 754 123 456).",
        )
    return cleaned


def mask_account_number(value: str | None) -> str | None:
    if not value:
        return None
    clean = value.strip()
    if len(clean) <= 4:
        return "*" * len(clean)
    return f"{'*' * (len(clean) - 4)}{clean[-4:]}"


def mask_person_name(full_name: str | None) -> str:
    if not full_name:
        return "Verified Renter"
    parts = [p for p in full_name.strip().split() if p]
    masked = []
    for p in parts[:3]:
        if len(p) <= 1:
            masked.append(p)
        else:
            masked.append(p[0].upper() + "*" * min(4, len(p) - 1))
    return " ".join(masked)


def mask_tx_ref(ref: str | None) -> str | None:
    if not ref:
        return None
    if len(ref) <= 4:
        return ref
    return f"{ref[:2]}{'*' * max(2, len(ref) - 6)}{ref[-4:]}"


async def enforce_payment_rate_limit(
    user_id: UUID,
    action: str,
    max_calls: int = 12,
    window_seconds: int = 60,
) -> None:
    key = f"rovanta:pay_rl:{action}:{user_id}"
    try:
        count = await redis_client.incr(key)
        if count == 1:
            await redis_client.expire(key, window_seconds)
        if count > max_calls:
            raise HTTPException(
                status_code=429,
                detail="Too many payment requests in a short period. Please wait a moment and try again.",
            )
        return
    except HTTPException:
        raise
    except Exception:
        # Fallback to local process bucket if Redis is unreachable
        now = time.monotonic()
        bucket = [t for t in _MEM_RATE_BUCKETS[key] if now - t < window_seconds]
        if len(bucket) >= max_calls:
            raise HTTPException(
                status_code=429,
                detail="Too many payment requests in a short period. Please wait a moment and try again.",
            )
        bucket.append(now)
        _MEM_RATE_BUCKETS[key] = bucket


async def record_payment_audit(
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


async def push_payment_notification(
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


# =============================================================================
# Future-Ready Provider-Independent Payment Adapter Architecture (Section 11)
# =============================================================================


class PaymentProviderAdapter(ABC):
    """
    Provider-independent contract separating manual direct payments from
    future automated gateway integrations (collections, webhooks, payouts).
    """

    verification_source: str = "MANUAL_OWNER"
    supports_automated_verification: bool = False

    @abstractmethod
    def build_instructions(self, payment: BookingPayment) -> dict:
        raise NotImplementedError

    def validate_manual_confirmation(
        self,
        amount_due_tzs: int,
        already_paid_tzs: int,
        amount_received_tzs: int,
        allow_partial: bool,
        adjustment_reason: str | None,
    ) -> tuple[str, int]:
        """
        Enforces strict amount reconciliation: an owner may never confirm a
        mismatched amount without explicitly recording a partial payment or
        approved adjustment reason.
        Returns (next_payment_status, new_total_paid).
        """
        if amount_received_tzs <= 0:
            raise HTTPException(status_code=400, detail="Confirmed amount must be greater than 0 TZS.")

        new_total = already_paid_tzs + amount_received_tzs
        if new_total < amount_due_tzs:
            if not allow_partial:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Amount received (TZS {amount_received_tzs:,}) is less than remaining balance "
                        f"(TZS {amount_due_tzs - already_paid_tzs:,}). Explicitly record a partial payment with notes."
                    ),
                )
            return "PARTIALLY_PAID", new_total

        if new_total > amount_due_tzs and not (adjustment_reason and adjustment_reason.strip()):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Total confirmed (TZS {new_total:,}) exceeds required amount (TZS {amount_due_tzs:,}). "
                    "Provide an explicit adjustment reason to record an overpayment/adjustment."
                ),
            )

        return "OWNER_CONFIRMED", new_total


class DirectMobileMoneyAdapter(PaymentProviderAdapter):
    verification_source = "MANUAL_OWNER"
    supports_automated_verification = False

    def build_instructions(self, payment: BookingPayment) -> dict:
        provider = payment.owner_provider_snapshot or payment.mobile_money_provider or "M-Pesa"
        return {
            "mode": "DIRECT_MOBILE_MONEY",
            "title": f"Pay directly to vehicle owner via {provider}",
            "provider": provider,
            "account_name": payment.owner_account_name_snapshot or "Vehicle Owner",
            "mobile_number": payment.owner_mobile_number_snapshot,
            "amount_due_tzs": payment.amount_due_tzs,
            "remaining_tzs": max(0, payment.amount_due_tzs - payment.amount_paid_tzs),
            "currency": payment.currency,
            "disclaimer": (
                "MyRydeLink does not collect or hold funds. Transfer directly to the vehicle owner's "
                "registered mobile money number outside MyRydeLink, then enter your sending phone number below."
            ),
            "steps": [
                f"Open your {provider} app or USSD menu on your phone.",
                f"Send TZS {max(0, payment.amount_due_tzs - payment.amount_paid_tzs):,} to "
                f"{payment.owner_mobile_number_snapshot or 'the owner number'} "
                f"({payment.owner_account_name_snapshot or 'Vehicle Owner'}).",
                "Enter the mobile money phone number you paid from below (optional screenshot if desired).",
                "The vehicle owner will verify the transfer on their mobile money statement and confirm receipt in MyRydeLink.",
            ],
        }


class DirectCashAdapter(PaymentProviderAdapter):
    verification_source = "MANUAL_OWNER"
    supports_automated_verification = False

    def build_instructions(self, payment: BookingPayment) -> dict:
        return {
            "mode": "DIRECT_CASH",
            "title": "Pay cash directly to the vehicle owner",
            "provider": None,
            "account_name": payment.owner_account_name_snapshot or "Vehicle Owner",
            "mobile_number": None,
            "amount_due_tzs": payment.amount_due_tzs,
            "remaining_tzs": max(0, payment.amount_due_tzs - payment.amount_paid_tzs),
            "currency": payment.currency,
            "disclaimer": (
                "Cash is paid directly to the vehicle owner. Only the vehicle owner can confirm "
                "physical cash receipt in MyRydeLink to issue your digital receipt."
            ),
            "steps": [
                f"Prepare exact cash amount: TZS {max(0, payment.amount_due_tzs - payment.amount_paid_tzs):,}.",
                "Hand cash directly to the verified vehicle owner during pickup/settlement.",
                "Wait for the owner to confirm physical cash receipt inside MyRydeLink.",
                "Your verifiable MyRydeLink digital receipt will appear immediately after confirmation.",
            ],
        }


class FutureGatewayAdapter(PaymentProviderAdapter):
    """
    Placeholder interface for future licensed gateway integrations (e.g. Selcom,
    AzamPay, Pesapal, Flutterwave) supporting webhooks, auto-verification, and refunds.
    Not active in Phase 1.
    """

    verification_source = "GATEWAY_WEBHOOK"
    supports_automated_verification = True

    def build_instructions(self, payment: BookingPayment) -> dict:
        raise HTTPException(
            status_code=501,
            detail="Automated payment gateway collections are not enabled in this phase.",
        )


def get_payment_adapter(payment_method: str) -> PaymentProviderAdapter:
    if payment_method == "CASH":
        return DirectCashAdapter()
    return DirectMobileMoneyAdapter()


async def get_owner_payment_profile(
    db: AsyncSession, owner_id: UUID
) -> OwnerPaymentProfile | None:
    return (
        await db.execute(
            select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == owner_id)
        )
    ).scalar_one_or_none()


async def ensure_booking_payment(
    db: AsyncSession,
    booking: Booking,
    commit: bool = False,
) -> BookingPayment:
    """
    Retrieve or create a BookingPayment record for a booking, taking an immutable
    snapshot of the owner's registered payment profile at creation time.
    """
    existing = (
        await db.execute(
            select(BookingPayment).where(BookingPayment.booking_id == booking.id)
        )
    ).scalar_one_or_none()
    if existing:
        # Keep amount_due synchronized while unpaid/unlocked (e.g. if owner edited invoice before confirmation)
        if not existing.locked and existing.amount_due_tzs != booking.total_amount_tzs:
            existing.amount_due_tzs = booking.total_amount_tzs
            existing.updated_at = datetime.now(timezone.utc)
            if commit:
                await db.commit()
        return existing

    canonical_method, provider, _display = normalize_payment_selection(booking.payment_method)
    owner_profile = await get_owner_payment_profile(db, booking.owner_id)
    owner_user = booking.owner

    snapshot_name = (
        owner_profile.account_holder_name
        if owner_profile
        else ((owner_user.business_name or owner_user.full_name) if owner_user else "Vehicle Owner")
    )
    snapshot_number = (
        owner_profile.mobile_money_number
        if owner_profile
        else (owner_user.phone if owner_user else None)
    )
    snapshot_provider = (
        owner_profile.mobile_money_provider
        if owner_profile and canonical_method == "MOBILE_MONEY"
        else provider
    )

    # Preserve status of already-settled legacy bookings without losing historical state
    initial_status = booking.payment_status or "UNPAID"
    initial_paid = 0
    initial_locked = False
    confirmed_at = None
    confirmed_by_id = None
    confirmed_by_name = None

    if initial_status == "UNPAID" and booking.paid_at and booking.status in ("READY_FOR_HANDOVER", "ACTIVE", "COMPLETED"):
        initial_status = "OWNER_CONFIRMED"
        initial_paid = booking.total_amount_tzs
        initial_locked = True
        confirmed_at = booking.paid_at
        confirmed_by_id = booking.owner_id
        confirmed_by_name = snapshot_name
    elif booking.status == "CANCELLED":
        initial_status = "CANCELLED"

    payment = BookingPayment(
        booking_id=booking.id,
        owner_id=booking.owner_id,
        renter_id=booking.renter_id,
        payment_method=canonical_method,
        mobile_money_provider=provider or snapshot_provider if canonical_method == "MOBILE_MONEY" else None,
        owner_account_name_snapshot=snapshot_name,
        owner_mobile_number_snapshot=snapshot_number if canonical_method == "MOBILE_MONEY" else None,
        owner_provider_snapshot=snapshot_provider if canonical_method == "MOBILE_MONEY" else None,
        amount_due_tzs=booking.total_amount_tzs,
        amount_paid_tzs=initial_paid,
        currency="TZS",
        payment_status=initial_status,
        verification_source="MANUAL_OWNER",
        confirmed_at=confirmed_at,
        confirmed_by_id=confirmed_by_id,
        confirmed_by_name=confirmed_by_name,
        locked=initial_locked,
    )
    db.add(payment)
    booking.payment_status = initial_status
    await db.flush()

    if initial_status in ("OWNER_CONFIRMED", "VERIFIED"):
        await ensure_digital_receipt(db, booking, payment, booking.transaction_ref)

    if commit:
        await db.commit()
    return payment


async def ensure_digital_receipt(
    db: AsyncSession,
    booking: Booking,
    payment: BookingPayment,
    transaction_reference: str | None = None,
) -> DigitalReceipt:
    """
    Generate (or return existing) verifiable digital receipt for an owner-confirmed
    payment. Enforces one unique receipt per payment to prevent duplicate generation.
    """
    existing = (
        await db.execute(
            select(DigitalReceipt).where(DigitalReceipt.payment_id == payment.id)
        )
    ).scalar_one_or_none()
    if existing:
        if not existing.receipt_pdf_key:
            receipt_key = f"private_receipts/{existing.id}.pdf"
            await storage_service.put(
                receipt_key,
                build_payment_receipt_pdf(booking, existing),
                "application/pdf",
                "payment_receipt",
            )
            existing.receipt_pdf_key = receipt_key
        return existing

    now = datetime.now(timezone.utc)
    receipt_no = f"RVT-RCP-{now.strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    verif_token = secrets.token_urlsafe(24)

    vehicle_summary = (
        f"{booking.vehicle.title} ({booking.vehicle.plate_number})"
        if booking.vehicle
        else "Verified Vehicle Rental"
    )
    owner_name = (
        (booking.owner.business_name or booking.owner.full_name)
        if booking.owner
        else (payment.owner_account_name_snapshot or "Vehicle Owner")
    )
    renter_name = booking.renter.full_name if booking.renter else "Verified Renter"

    receipt = DigitalReceipt(
        payment_id=payment.id,
        booking_id=booking.id,
        receipt_number=receipt_no,
        verification_token=verif_token,
        booking_ref=booking.booking_ref,
        vehicle_summary=vehicle_summary[:240],
        owner_name=owner_name[:160],
        renter_name=renter_name[:160],
        amount_received_tzs=payment.amount_paid_tzs,
        currency=payment.currency,
        payment_method=payment.payment_method,
        mobile_money_provider=payment.mobile_money_provider if payment.payment_method == "MOBILE_MONEY" else None,
        transaction_reference=transaction_reference,
        confirmed_at=payment.confirmed_at or now,
        confirmed_by_name=payment.confirmed_by_name or owner_name,
        statement=RECEIPT_STATEMENT,
        generated_at=now,
    )
    db.add(receipt)

    # Mirror canonical receipt metadata onto booking for backwards-compatible views
    booking.receipt_number = receipt_no
    if transaction_reference:
        booking.transaction_ref = transaction_reference
    booking.paid_at = payment.confirmed_at or now
    await db.flush()
    receipt_key = f"private_receipts/{receipt.id}.pdf"
    await storage_service.put(
        receipt_key,
        build_payment_receipt_pdf(booking, receipt),
        "application/pdf",
        "payment_receipt",
    )
    receipt.receipt_pdf_key = receipt_key
    return receipt
