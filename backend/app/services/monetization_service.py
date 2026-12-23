from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Booking,
    CommissionRule,
    CommissionSettlement,
    DriverBooking,
    FinancialLedgerEntry,
    PlatformSetting,
    SubscriptionInvoice,
    SubscriptionPlan,
    User,
    UserSubscription,
)

DEFAULT_ROVANTA_COLLECTION_INFO = {
    "lipa_namba": "5589021",
    "mpesa_number": "+255 754 000 900",
    "airtel_number": "+255 688 000 900",
    "account_name": "MyRydeLink MOBILITY TANZANIA LTD",
    "bank_name": "CRDB Bank Tanzania",
    "bank_account": "0150 8821 4400",
    "instructions": (
        "Pay your MyRydeLink commission balance or subscription via M-Pesa Lipa Namba / Mobile Money, "
        "then enter your sending mobile number below for instant verification."
    ),
}


async def get_rovanta_collection_info(db: AsyncSession) -> dict:
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "rovanta_collection_account"))
    ).scalar_one_or_none()
    if row and isinstance(row.value, dict):
        return {**DEFAULT_ROVANTA_COLLECTION_INFO, **row.value}
    return dict(DEFAULT_ROVANTA_COLLECTION_INFO)


async def ensure_default_monetization_data(db: AsyncSession) -> None:
    """Idempotently seed configurable commission rules, subscription plans, and MyRydeLink payout instructions."""
    # 1. Commission rules
    default_rules = [
        {
            "service_type": "vehicle_rental",
            "label": "Vehicle Rental Marketplace",
            "customer_service_fee_pct": 3.0,
            "customer_service_fee_fixed_tzs": 0,
            "customer_service_fee_min_tzs": 2000,
            "customer_service_fee_max_tzs": 150000,
            "provider_commission_pct": 8.0,
            "provider_commission_fixed_tzs": 0,
            "provider_commission_min_tzs": 5000,
            "provider_commission_max_tzs": 500000,
            "cancellation_fee_tzs": 15000,
        },
        {
            "service_type": "driver_service",
            "label": "Professional Driver Hiring",
            "customer_service_fee_pct": 3.0,
            "customer_service_fee_fixed_tzs": 0,
            "customer_service_fee_min_tzs": 1500,
            "customer_service_fee_max_tzs": 100000,
            "provider_commission_pct": 12.0,
            "provider_commission_fixed_tzs": 0,
            "provider_commission_min_tzs": 3000,
            "provider_commission_max_tzs": 300000,
            "cancellation_fee_tzs": 10000,
        },
    ]
    for r in default_rules:
        exists = (
            await db.execute(select(CommissionRule).where(CommissionRule.service_type == r["service_type"]))
        ).scalar_one_or_none()
        if not exists:
            db.add(CommissionRule(**r))

    # 2. Optional Subscription Plans (Basic marketplace always free; never waives commissions or KYC!)
    default_plans = [
        {
            "code": "driver_free",
            "name": "Driver Basic",
            "target_role": "driver",
            "description": "Full access to accept professional driver bookings with zero monthly commitment.",
            "monthly_price_tzs": 0,
            "annual_price_tzs": 0,
            "grace_period_days": 5,
            "is_default_free": True,
            "sort_order": 1,
            "features": {
                "priority_dispatch": False,
                "featured_profile": False,
                "advanced_earnings_analytics": False,
                "priority_support": False,
                "highlights": [
                    "Receive verified customer hire requests",
                    "Digital pre/post handover checklists & OTP security",
                    "Standard marketplace search ranking",
                    "Direct Mobile Money & Cash settlement",
                ],
            },
        },
        {
            "code": "driver_pro",
            "name": "Driver Pro",
            "target_role": "driver",
            "description": "Stand out to high-value corporate & executive customers with priority placement.",
            "monthly_price_tzs": 20000,
            "annual_price_tzs": 200000,
            "grace_period_days": 7,
            "is_default_free": False,
            "sort_order": 2,
            "features": {
                "priority_dispatch": True,
                "featured_profile": True,
                "advanced_earnings_analytics": True,
                "priority_support": True,
                "highlights": [
                    "Top-ranked Featured Pro Driver badge in discovery",
                    "Priority matching for corporate & airport trips",
                    "Detailed monthly earnings & tax-ready reports",
                    "Dedicated MyRydeLink Support Agent assistance",
                ],
            },
        },
        {
            "code": "owner_free",
            "name": "Owner Starter",
            "target_role": "individual_owner",
            "description": "List your personal vehicle on MyRydeLink for free and pay only per completed booking.",
            "monthly_price_tzs": 0,
            "annual_price_tzs": 0,
            "grace_period_days": 5,
            "is_default_free": True,
            "sort_order": 3,
            "features": {
                "max_vehicles": 2,
                "featured_listings": 0,
                "custom_agreements": True,
                "analytics_pro": False,
                "priority_support": False,
                "highlights": [
                    "List up to 2 vehicles (car, bike, boat, truck, etc.)",
                    "Digital SHA-256 agreements & official QR receipts",
                    "Direct Mobile Money & Cash payment confirmation",
                    "Standard search placement",
                ],
            },
        },
        {
            "code": "owner_pro",
            "name": "Owner Pro",
            "target_role": "individual_owner",
            "description": "Boost bookings and manage up to 8 vehicles with featured placement and smart analytics.",
            "monthly_price_tzs": 35000,
            "annual_price_tzs": 350000,
            "grace_period_days": 7,
            "is_default_free": False,
            "sort_order": 4,
            "features": {
                "max_vehicles": 8,
                "featured_listings": 2,
                "custom_agreements": True,
                "analytics_pro": True,
                "priority_support": True,
                "highlights": [
                    "List up to 8 vehicles across all categories",
                    "2 Featured Spotlight listings in Explore",
                    "Utilization, revenue & booking analytics",
                    "Priority verification & support queue",
                ],
            },
        },
        {
            "code": "fleet_growth",
            "name": "Fleet Business",
            "target_role": "fleet_owner",
            "description": "Built for car rental agencies, safari operators, and commercial transport fleets.",
            "monthly_price_tzs": 95000,
            "annual_price_tzs": 950000,
            "grace_period_days": 10,
            "is_default_free": False,
            "sort_order": 5,
            "features": {
                "max_vehicles": 30,
                "featured_listings": 6,
                "corporate_lpo_invoicing": True,
                "analytics_pro": True,
                "priority_support": True,
                "highlights": [
                    "Up to 30 active fleet vehicles",
                    "6 Featured Spotlight listings & agency storefront",
                    "Corporate LPO & TRA-ready custom invoicing",
                    "Dedicated MyRydeLink Account & Support Manager",
                ],
            },
        },
        {
            "code": "fleet_enterprise",
            "name": "Fleet Enterprise",
            "target_role": "fleet_owner",
            "description": "Unlimited vehicles, multi-city fleet governance, and priority B2B corporate demand.",
            "monthly_price_tzs": 220000,
            "annual_price_tzs": 2200000,
            "grace_period_days": 14,
            "is_default_free": False,
            "sort_order": 6,
            "features": {
                "max_vehicles": 9999,
                "featured_listings": 20,
                "corporate_lpo_invoicing": True,
                "analytics_pro": True,
                "priority_support": True,
                "highlights": [
                    "Unlimited vehicles (cars, trucks, boats, jets, machinery)",
                    "20 Featured Spotlight slots across Tanzania",
                    "Executive financial & fleet audit exports",
                    "24/7 Priority SLA & dedicated compliance officer",
                ],
            },
        },
    ]
    for p in default_plans:
        exists = (
            await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.code == p["code"]))
        ).scalar_one_or_none()
        if not exists:
            db.add(SubscriptionPlan(**p))

    # 3. MyRydeLink collection instructions setting
    col = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "rovanta_collection_account"))
    ).scalar_one_or_none()
    if not col:
        db.add(PlatformSetting(key="rovanta_collection_account", value=DEFAULT_ROVANTA_COLLECTION_INFO))

    await db.commit()


async def get_commission_rule(db: AsyncSession, service_type: str) -> CommissionRule:
    rule = (
        await db.execute(select(CommissionRule).where(CommissionRule.service_type == service_type))
    ).scalar_one_or_none()
    if rule:
        return rule
    await ensure_default_monetization_data(db)
    rule = (
        await db.execute(select(CommissionRule).where(CommissionRule.service_type == service_type))
    ).scalar_one()
    return rule


def _clamp_fee(raw: int, min_tzs: int, max_tzs: int) -> int:
    val = max(0, raw)
    if min_tzs > 0:
        val = max(min_tzs, val)
    if max_tzs > 0:
        val = min(max_tzs, val)
    return val


def calculate_transaction_fees(rule: CommissionRule, gross_amount_tzs: int) -> dict:
    """Backend-authoritative integer TZS fee & commission calculation."""
    gross = max(0, int(gross_amount_tzs))
    if gross == 0 or not rule.is_active:
        return {
            "gross_amount_tzs": gross,
            "customer_service_fee_tzs": 0,
            "provider_commission_tzs": 0,
            "provider_net_tzs": gross,
            "customer_total_tzs": gross,
            "provider_commission_pct": rule.provider_commission_pct,
            "customer_service_fee_pct": rule.customer_service_fee_pct,
        }

    raw_cust = int(round(gross * (rule.customer_service_fee_pct / 100.0))) + int(rule.customer_service_fee_fixed_tzs or 0)
    cust_fee = _clamp_fee(raw_cust, int(rule.customer_service_fee_min_tzs or 0), int(rule.customer_service_fee_max_tzs or 0))

    raw_prov = int(round(gross * (rule.provider_commission_pct / 100.0))) + int(rule.provider_commission_fixed_tzs or 0)
    prov_comm = _clamp_fee(raw_prov, int(rule.provider_commission_min_tzs or 0), int(rule.provider_commission_max_tzs or 0))
    prov_comm = min(prov_comm, gross)  # Never exceed gross booking amount

    return {
        "gross_amount_tzs": gross,
        "customer_service_fee_tzs": cust_fee,
        "provider_commission_tzs": prov_comm,
        "provider_net_tzs": max(0, gross - prov_comm),
        "customer_total_tzs": gross + cust_fee,
        "provider_commission_pct": float(rule.provider_commission_pct),
        "customer_service_fee_pct": float(rule.customer_service_fee_pct),
    }


async def post_vehicle_booking_commission(
    db: AsyncSession,
    booking: Booking,
    confirmed_amount_tzs: int,
    actor_id: UUID | None = None,
) -> FinancialLedgerEntry | None:
    """
    CRITICAL BUSINESS RULE:
    Only called once a vehicle rental payment is CONFIRMED (never on mere booking request).
    Idempotent via unique idempotency_key so duplicates are impossible.
    Subscriptions NEVER waive transaction commissions.
    """
    idem_owner = f"comm:vehicle_rental:owner:{booking.id}"
    existing = (
        await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_owner))
    ).scalar_one_or_none()
    if existing:
        return existing

    rule = await get_commission_rule(db, "vehicle_rental")
    calc = calculate_transaction_fees(rule, confirmed_amount_tzs)

    owner_entry = FinancialLedgerEntry(
        idempotency_key=idem_owner,
        entry_type="OWNER_COMMISSION",
        service_type="vehicle_rental",
        direction="DEBIT_USER",
        user_id=booking.owner_id,
        booking_id=booking.id,
        booking_ref=booking.booking_ref,
        gross_amount_tzs=calc["gross_amount_tzs"],
        fee_amount_tzs=calc["provider_commission_tzs"],
        net_amount_tzs=calc["provider_net_tzs"],
        commission_rate_pct=calc["provider_commission_pct"],
        currency="TZS",
        status="POSTED",
        notes=f"Platform commission ({calc['provider_commission_pct']}%) on confirmed vehicle rental {booking.booking_ref}",
        meta={"customer_service_fee_tzs": calc["customer_service_fee_tzs"]},
        created_by_id=actor_id,
    )
    db.add(owner_entry)

    if calc["customer_service_fee_tzs"] > 0:
        idem_cust = f"fee:vehicle_rental:customer:{booking.id}"
        cust_exists = (
            await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_cust))
        ).scalar_one_or_none()
        if not cust_exists:
            db.add(
                FinancialLedgerEntry(
                    idempotency_key=idem_cust,
                    entry_type="CUSTOMER_SERVICE_FEE",
                    service_type="vehicle_rental",
                    direction="PLATFORM_REVENUE",
                    user_id=booking.renter_id,
                    booking_id=booking.id,
                    booking_ref=booking.booking_ref,
                    gross_amount_tzs=calc["gross_amount_tzs"],
                    fee_amount_tzs=calc["customer_service_fee_tzs"],
                    net_amount_tzs=calc["customer_service_fee_tzs"],
                    commission_rate_pct=calc["customer_service_fee_pct"],
                    currency="TZS",
                    status="POSTED",
                    notes=f"Customer service fee ({calc['customer_service_fee_pct']}%) on vehicle rental {booking.booking_ref}",
                    created_by_id=actor_id,
                )
            )

    return owner_entry


async def post_driver_booking_commission(
    db: AsyncSession,
    booking: DriverBooking,
    confirmed_amount_tzs: int,
    actor_id: UUID | None = None,
) -> FinancialLedgerEntry | None:
    """
    CRITICAL BUSINESS RULE:
    Only called once a professional driver trip payment is CONFIRMED.
    Idempotent via unique idempotency_key.
    """
    if not booking.driver_id:
        return None

    idem_drv = f"comm:driver_service:driver:{booking.id}"
    existing = (
        await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_drv))
    ).scalar_one_or_none()
    if existing:
        return existing

    rule = await get_commission_rule(db, "driver_service")
    calc = calculate_transaction_fees(rule, confirmed_amount_tzs)

    # Sync authoritative backend commission onto DriverBooking too
    booking.platform_commission_tzs = calc["provider_commission_tzs"]
    booking.driver_earnings_tzs = calc["provider_net_tzs"]

    drv_entry = FinancialLedgerEntry(
        idempotency_key=idem_drv,
        entry_type="DRIVER_COMMISSION",
        service_type="driver_service",
        direction="DEBIT_USER",
        user_id=booking.driver_id,
        driver_booking_id=booking.id,
        booking_ref=booking.booking_ref,
        gross_amount_tzs=calc["gross_amount_tzs"],
        fee_amount_tzs=calc["provider_commission_tzs"],
        net_amount_tzs=calc["provider_net_tzs"],
        commission_rate_pct=calc["provider_commission_pct"],
        currency="TZS",
        status="POSTED",
        notes=f"Driver marketplace commission ({calc['provider_commission_pct']}%) on confirmed trip {booking.booking_ref}",
        meta={"customer_service_fee_tzs": calc["customer_service_fee_tzs"]},
        created_by_id=actor_id,
    )
    db.add(drv_entry)

    if calc["customer_service_fee_tzs"] > 0:
        idem_cust = f"fee:driver_service:customer:{booking.id}"
        cust_exists = (
            await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_cust))
        ).scalar_one_or_none()
        if not cust_exists:
            db.add(
                FinancialLedgerEntry(
                    idempotency_key=idem_cust,
                    entry_type="CUSTOMER_SERVICE_FEE",
                    service_type="driver_service",
                    direction="PLATFORM_REVENUE",
                    user_id=booking.customer_id,
                    driver_booking_id=booking.id,
                    booking_ref=booking.booking_ref,
                    gross_amount_tzs=calc["gross_amount_tzs"],
                    fee_amount_tzs=calc["customer_service_fee_tzs"],
                    net_amount_tzs=calc["customer_service_fee_tzs"],
                    commission_rate_pct=calc["customer_service_fee_pct"],
                    currency="TZS",
                    status="POSTED",
                    notes=f"Customer service fee ({calc['customer_service_fee_pct']}%) on driver trip {booking.booking_ref}",
                    created_by_id=actor_id,
                )
            )

    return drv_entry


async def reverse_booking_commission(
    db: AsyncSession,
    service_type: str,
    booking_id: UUID,
    booking_ref: str,
    provider_user_id: UUID,
    reason: str,
    actor_id: UUID | None = None,
) -> FinancialLedgerEntry | None:
    """Reverses a previously posted provider commission when a booking is refunded or reversed."""
    role_key = "owner" if service_type == "vehicle_rental" else "driver"
    orig_key = f"comm:{service_type}:{role_key}:{booking_id}"
    orig = (
        await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == orig_key))
    ).scalar_one_or_none()
    if not orig:
        return None

    rev_key = f"rev:{service_type}:{booking_id}"
    already = (
        await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == rev_key))
    ).scalar_one_or_none()
    if already:
        return already

    orig.status = "REVERSED"
    rev = FinancialLedgerEntry(
        idempotency_key=rev_key,
        entry_type="REFUND_REVERSAL",
        service_type=service_type,
        direction="CREDIT_USER",
        user_id=provider_user_id,
        booking_id=booking_id if service_type == "vehicle_rental" else None,
        driver_booking_id=booking_id if service_type == "driver_service" else None,
        booking_ref=booking_ref,
        gross_amount_tzs=orig.gross_amount_tzs,
        fee_amount_tzs=orig.fee_amount_tzs,
        net_amount_tzs=orig.fee_amount_tzs,
        commission_rate_pct=orig.commission_rate_pct,
        currency="TZS",
        status="POSTED",
        notes=f"Commission reversal for {booking_ref}: {reason}",
        created_by_id=actor_id,
    )
    db.add(rev)
    return rev


async def compute_user_financial_summary(db: AsyncSession, user_id: UUID) -> dict:
    """Computes an Owner or Pro Driver's exact gross revenue, commission owed (debt), settled amount, and net earnings."""
    entries = (
        await db.execute(
            select(FinancialLedgerEntry)
            .where(FinancialLedgerEntry.user_id == user_id)
            .order_by(desc(FinancialLedgerEntry.created_at))
        )
    ).scalars().all()

    total_gross = 0
    total_commission_charged = 0
    total_settled_or_reversed = 0

    for e in entries:
        if e.direction == "DEBIT_USER" and e.entry_type in ("OWNER_COMMISSION", "DRIVER_COMMISSION", "CANCELLATION_FEE", "ADMIN_ADJUSTMENT"):
            total_gross += int(e.gross_amount_tzs or 0)
            total_commission_charged += int(e.fee_amount_tzs or 0)
        elif e.direction == "CREDIT_USER" and e.entry_type in ("SETTLEMENT_PAYMENT", "REFUND_REVERSAL", "ADMIN_ADJUSTMENT"):
            total_settled_or_reversed += int(e.fee_amount_tzs or 0)

    outstanding_debt = max(0, total_commission_charged - total_settled_or_reversed)

    pending_settlements = (
        await db.execute(
            select(func.coalesce(func.sum(CommissionSettlement.amount_tzs), 0)).where(
                CommissionSettlement.user_id == user_id,
                CommissionSettlement.status == "PENDING_VERIFICATION",
            )
        )
    ).scalar_one()

    return {
        "total_gross_earnings_tzs": total_gross,
        "total_commission_charged_tzs": total_commission_charged,
        "total_commission_settled_tzs": total_settled_or_reversed,
        "outstanding_debt_tzs": outstanding_debt,
        "pending_settlement_tzs": int(pending_settlements or 0),
        "net_take_home_tzs": max(0, total_gross - total_commission_charged),
        "ledger_count": len(entries),
        "entries": entries,
    }


def make_invoice_number() -> str:
    return f"INV-SUB-{secrets.token_hex(3).upper()}"


def make_settlement_ref() -> str:
    return f"SET-{secrets.token_hex(3).upper()}"


def compute_subscription_expiry(billing_cycle: str, grace_days: int) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    days = 365 if billing_cycle == "annual" else 30
    exp = now + timedelta(days=days)
    grace = exp + timedelta(days=max(1, grace_days))
    return exp, grace


async def get_user_effective_entitlements(
    db: AsyncSession,
    user: User,
    role_hint: str = "owner",
) -> dict:
    """
    Returns the user's active SaaS plan & live feature entitlements.
    Enforces expiration & grace period automatically, falling back to the free basic marketplace plan.
    NOTE: Plans NEVER bypass KYC/identity verification and NEVER waive transaction commissions.
    """
    await ensure_default_monetization_data(db)
    now = datetime.now(timezone.utc)
    sub = (
        await db.execute(
            select(UserSubscription)
            .where(
                UserSubscription.user_id == user.id,
                UserSubscription.status.in_(["ACTIVE", "GRACE_PERIOD"]),
            )
            .order_by(desc(UserSubscription.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()

    plan: SubscriptionPlan | None = None
    active_status = "FREE_BASIC"
    if sub:
        # Enforce expiration / grace period live
        if sub.expires_at and now > sub.expires_at:
            if sub.grace_ends_at and now <= sub.grace_ends_at:
                sub.status = "GRACE_PERIOD"
                active_status = "GRACE_PERIOD"
            else:
                sub.status = "EXPIRED"
                sub = None
        if sub:
            plan = (
                await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.id == sub.plan_id))
            ).scalar_one_or_none()
            active_status = sub.status

    if not plan:
        fallback_code = "driver_free" if role_hint == "driver" else "owner_free"
        plan = (
            await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.code == fallback_code))
        ).scalar_one_or_none()

    feats = dict(plan.features or {}) if plan else {}
    return {
        "plan_code": plan.code if plan else ("driver_free" if role_hint == "driver" else "owner_free"),
        "plan_name": plan.name if plan else "Free Basic",
        "status": active_status,
        "max_vehicles": int(feats.get("max_vehicles", 2 if role_hint != "driver" else 0)),
        "featured_listings": int(feats.get("featured_listings", 0)),
        "priority_dispatch": bool(feats.get("priority_dispatch", False)),
        "featured_profile": bool(feats.get("featured_profile", False)),
        "corporate_lpo_invoicing": bool(feats.get("corporate_lpo_invoicing", False)),
        "analytics_pro": bool(feats.get("analytics_pro", False)),
        "priority_support": bool(feats.get("priority_support", False)),
        "features": feats,
    }
