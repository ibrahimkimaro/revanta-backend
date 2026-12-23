from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user
from app.database import get_db
from app.models import (
    CommissionRule,
    CommissionSettlement,
    FinancialLedgerEntry,
    Notification,
    SubscriptionInvoice,
    SubscriptionPlan,
    User,
    UserSubscription,
)
from app.routers.admin import record_audit, require_admin
from app.security import sanitize_text
from app.services.monetization_service import (
    calculate_transaction_fees,
    compute_subscription_expiry,
    compute_user_financial_summary,
    ensure_default_monetization_data,
    get_commission_rule,
    get_rovanta_collection_info,
    get_user_effective_entitlements,
    make_invoice_number,
    make_settlement_ref,
)

router = APIRouter(prefix="/api/monetization", tags=["monetization"])


# ==============================================================================
# REQUEST SCHEMAS
# ==============================================================================


class SubscriptionCheckoutRequest(BaseModel):
    plan_code: str = Field(min_length=2, max_length=60)
    billing_cycle: str = Field(default="monthly", pattern="^(monthly|annual)$")
    payment_method: str = Field(default="M-Pesa", max_length=40)
    payer_phone: str | None = Field(default=None, max_length=40)
    payment_reference: str | None = Field(default=None, max_length=120)


class SettlementSubmitRequest(BaseModel):
    role_scope: str = Field(default="owner", pattern="^(owner|driver)$")
    amount_tzs: int = Field(ge=500, le=500_000_000)
    payment_method: str = Field(default="M-Pesa", max_length=40)
    payer_phone: str = Field(min_length=6, max_length=40)
    payment_reference: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=400)


class CommissionRuleUpdateRequest(BaseModel):
    customer_service_fee_pct: float = Field(ge=0.0, le=40.0)
    customer_service_fee_fixed_tzs: int = Field(default=0, ge=0, le=5_000_000)
    customer_service_fee_min_tzs: int = Field(default=0, ge=0, le=5_000_000)
    customer_service_fee_max_tzs: int = Field(default=250000, ge=0, le=50_000_000)
    provider_commission_pct: float = Field(ge=0.0, le=50.0)
    provider_commission_fixed_tzs: int = Field(default=0, ge=0, le=5_000_000)
    provider_commission_min_tzs: int = Field(default=0, ge=0, le=5_000_000)
    provider_commission_max_tzs: int = Field(default=500000, ge=0, le=50_000_000)
    cancellation_fee_tzs: int = Field(default=0, ge=0, le=5_000_000)
    is_active: bool = True


class SubscriptionPlanUpsertRequest(BaseModel):
    code: str | None = Field(default=None, min_length=2, max_length=60)
    name: str = Field(min_length=2, max_length=120)
    target_role: str = Field(pattern="^(driver|individual_owner|fleet_owner)$")
    description: str = Field(default="", max_length=600)
    monthly_price_tzs: int = Field(ge=0, le=50_000_000)
    annual_price_tzs: int = Field(ge=0, le=500_000_000)
    grace_period_days: int = Field(default=5, ge=0, le=60)
    features: dict = Field(default_factory=dict)
    is_default_free: bool = False
    is_active: bool = True


class VerifyDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(APPROVE|REJECT)$")
    notes: str | None = Field(default=None, max_length=500)


class AdminLedgerAdjustmentRequest(BaseModel):
    user_id: UUID
    direction: str = Field(pattern="^(DEBIT_USER|CREDIT_USER)$")
    amount_tzs: int = Field(ge=100, le=500_000_000)
    service_type: str = Field(default="vehicle_rental", pattern="^(vehicle_rental|driver_service|subscription|settlement)$")
    notes: str = Field(min_length=4, max_length=500)


# ==============================================================================
# SERIALIZERS
# ==============================================================================


def _ser_rule(r: CommissionRule) -> dict:
    return {
        "id": str(r.id),
        "service_type": r.service_type,
        "label": r.label,
        "customer_service_fee_pct": r.customer_service_fee_pct,
        "customer_service_fee_fixed_tzs": r.customer_service_fee_fixed_tzs,
        "customer_service_fee_min_tzs": r.customer_service_fee_min_tzs,
        "customer_service_fee_max_tzs": r.customer_service_fee_max_tzs,
        "provider_commission_pct": r.provider_commission_pct,
        "provider_commission_fixed_tzs": r.provider_commission_fixed_tzs,
        "provider_commission_min_tzs": r.provider_commission_min_tzs,
        "provider_commission_max_tzs": r.provider_commission_max_tzs,
        "cancellation_fee_tzs": r.cancellation_fee_tzs,
        "currency": r.currency,
        "is_active": r.is_active,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


def _ser_plan(p: SubscriptionPlan) -> dict:
    return {
        "id": str(p.id),
        "code": p.code,
        "name": p.name,
        "target_role": p.target_role,
        "description": p.description,
        "monthly_price_tzs": p.monthly_price_tzs,
        "annual_price_tzs": p.annual_price_tzs,
        "grace_period_days": p.grace_period_days,
        "features": p.features or {},
        "is_default_free": p.is_default_free,
        "is_active": p.is_active,
        "sort_order": p.sort_order,
    }


def _ser_ledger(e: FinancialLedgerEntry) -> dict:
    return {
        "id": str(e.id),
        "idempotency_key": e.idempotency_key,
        "entry_type": e.entry_type,
        "service_type": e.service_type,
        "direction": e.direction,
        "user_id": str(e.user_id),
        "user_name": e.user.full_name if e.user else None,
        "booking_ref": e.booking_ref,
        "gross_amount_tzs": e.gross_amount_tzs,
        "fee_amount_tzs": e.fee_amount_tzs,
        "net_amount_tzs": e.net_amount_tzs,
        "commission_rate_pct": e.commission_rate_pct,
        "currency": e.currency,
        "status": e.status,
        "notes": e.notes,
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


def _ser_invoice(inv: SubscriptionInvoice) -> dict:
    return {
        "id": str(inv.id),
        "invoice_number": inv.invoice_number,
        "subscription_id": str(inv.subscription_id),
        "user_id": str(inv.user_id),
        "user_name": inv.user.full_name if inv.user else None,
        "user_email": inv.user.email if inv.user else None,
        "plan_code": inv.plan_code,
        "plan_name": inv.plan_name,
        "billing_cycle": inv.billing_cycle,
        "amount_tzs": inv.amount_tzs,
        "payment_method": inv.payment_method,
        "payer_phone": inv.payer_phone,
        "payment_reference": inv.payment_reference,
        "status": inv.status,
        "verified_at": inv.verified_at.isoformat() if inv.verified_at else None,
        "paid_at": inv.paid_at.isoformat() if inv.paid_at else None,
        "notes": inv.notes,
        "created_at": inv.created_at.isoformat() if inv.created_at else None,
    }


def _ser_settlement(s: CommissionSettlement) -> dict:
    return {
        "id": str(s.id),
        "settlement_ref": s.settlement_ref,
        "user_id": str(s.user_id),
        "user_name": s.user.full_name if s.user else None,
        "user_email": s.user.email if s.user else None,
        "role_scope": s.role_scope,
        "amount_tzs": s.amount_tzs,
        "payment_method": s.payment_method,
        "payer_phone": s.payer_phone,
        "payment_reference": s.payment_reference,
        "status": s.status,
        "verified_at": s.verified_at.isoformat() if s.verified_at else None,
        "notes": s.notes,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


# ==============================================================================
# PUBLIC / PROVIDER ENDPOINTS (OWNER & PRO DRIVER BILLING, DEBT & PLANS)
# ==============================================================================


@router.get("/plans")
async def list_public_plans(
    target_role: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    await ensure_default_monetization_data(db)
    stmt = select(SubscriptionPlan).where(SubscriptionPlan.is_active.is_(True)).order_by(SubscriptionPlan.sort_order.asc())
    if target_role:
        stmt = stmt.where(SubscriptionPlan.target_role == target_role)
    plans = (await db.execute(stmt)).scalars().all()
    rules = (await db.execute(select(CommissionRule))).scalars().all()
    return {
        "plans": [_ser_plan(p) for p in plans],
        "commission_rules": [_ser_rule(r) for r in rules],
    }


@router.get("/estimate-fees")
async def estimate_service_fees(
    service_type: str = Query(pattern="^(vehicle_rental|driver_service)$"),
    gross_amount_tzs: int = Query(ge=0, le=1_000_000_000),
    db: AsyncSession = Depends(get_db),
):
    rule = await get_commission_rule(db, service_type)
    return calculate_transaction_fees(rule, gross_amount_tzs)


@router.get("/me/overview")
async def my_monetization_overview(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Complete Owner / Pro Driver financial hub: Debt owed to MyRydeLink, commission history, settlements, plans & invoices."""
    await ensure_default_monetization_data(db)
    fin = await compute_user_financial_summary(db, current_user.id)
    collection_info = await get_rovanta_collection_info(db)

    # Check active / latest subscription + refresh grace/expiry status cleanly
    now = datetime.now(timezone.utc)
    sub = (
        await db.execute(
            select(UserSubscription)
            .options(selectinload(UserSubscription.plan))
            .where(UserSubscription.user_id == current_user.id)
            .order_by(desc(UserSubscription.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()

    if sub and sub.status == "ACTIVE" and sub.expires_at and now > sub.expires_at:
        if sub.grace_ends_at and now <= sub.grace_ends_at:
            sub.status = "GRACE_PERIOD"
        else:
            sub.status = "EXPIRED"
        await db.commit()

    invoices = (
        await db.execute(
            select(SubscriptionInvoice)
            .options(selectinload(SubscriptionInvoice.user))
            .where(SubscriptionInvoice.user_id == current_user.id)
            .order_by(desc(SubscriptionInvoice.created_at))
            .limit(40)
        )
    ).scalars().all()

    settlements = (
        await db.execute(
            select(CommissionSettlement)
            .options(selectinload(CommissionSettlement.user))
            .where(CommissionSettlement.user_id == current_user.id)
            .order_by(desc(CommissionSettlement.created_at))
            .limit(40)
        )
    ).scalars().all()

    plans = (
        await db.execute(
            select(SubscriptionPlan)
            .where(SubscriptionPlan.is_active.is_(True))
            .order_by(SubscriptionPlan.sort_order.asc())
        )
    ).scalars().all()
    rules = (await db.execute(select(CommissionRule))).scalars().all()

    # Load user's ledger entries with user relationship already known
    ledger_list = [
        {
            "id": str(e.id),
            "entry_type": e.entry_type,
            "service_type": e.service_type,
            "direction": e.direction,
            "booking_ref": e.booking_ref,
            "gross_amount_tzs": e.gross_amount_tzs,
            "fee_amount_tzs": e.fee_amount_tzs,
            "net_amount_tzs": e.net_amount_tzs,
            "commission_rate_pct": e.commission_rate_pct,
            "status": e.status,
            "notes": e.notes,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in fin["entries"][:80]
    ]

    entitlements = await get_user_effective_entitlements(
        db, current_user, "driver" if current_user.account_type == "driver" else "owner"
    )

    return {
        "effective_entitlements": entitlements,
        "balance": {
            "total_gross_earnings_tzs": fin["total_gross_earnings_tzs"],
            "total_commission_charged_tzs": fin["total_commission_charged_tzs"],
            "total_commission_settled_tzs": fin["total_commission_settled_tzs"],
            "outstanding_debt_tzs": fin["outstanding_debt_tzs"],
            "pending_settlement_tzs": fin["pending_settlement_tzs"],
            "net_take_home_tzs": fin["net_take_home_tzs"],
        },
        "rovanta_payment_instructions": collection_info,
        "commission_rules": [_ser_rule(r) for r in rules],
        "active_subscription": (
            {
                "id": str(sub.id),
                "plan_code": sub.plan.code if sub.plan else None,
                "plan_name": sub.plan.name if sub.plan else None,
                "target_role": sub.plan.target_role if sub.plan else None,
                "billing_cycle": sub.billing_cycle,
                "status": sub.status,
                "price_tzs": sub.price_tzs,
                "features": sub.plan.features if sub.plan else {},
                "started_at": sub.started_at.isoformat() if sub.started_at else None,
                "expires_at": sub.expires_at.isoformat() if sub.expires_at else None,
                "grace_ends_at": sub.grace_ends_at.isoformat() if sub.grace_ends_at else None,
                "auto_renew": sub.auto_renew,
            }
            if sub
            else None
        ),
        "plans": [_ser_plan(p) for p in plans],
        "invoices": [_ser_invoice(i) for i in invoices],
        "settlements": [_ser_settlement(s) for s in settlements],
        "ledger": ledger_list,
    }


@router.post("/subscriptions/checkout")
async def checkout_subscription(
    payload: SubscriptionCheckoutRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Subscribe, upgrade, or downgrade to an optional plan. Never waives transaction commissions or KYC."""
    plan = (
        await db.execute(
            select(SubscriptionPlan).where(
                SubscriptionPlan.code == payload.plan_code.strip(),
                SubscriptionPlan.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if not plan:
        raise HTTPException(status_code=404, detail="Subscription plan not found")

    price = plan.annual_price_tzs if payload.billing_cycle == "annual" else plan.monthly_price_tzs
    now = datetime.now(timezone.utc)

    # Free basic marketplace tier activates immediately with zero invoice payment
    if price == 0 or plan.is_default_free:
        sub = UserSubscription(
            user_id=current_user.id,
            plan_id=plan.id,
            billing_cycle="free",
            status="ACTIVE",
            price_tzs=0,
            started_at=now,
            expires_at=None,
            grace_ends_at=None,
            auto_renew=False,
        )
        db.add(sub)
        await db.commit()
        return {"status": "ACTIVE", "plan_code": plan.code, "message": f"Switched to {plan.name} (Free Basic Marketplace)."}

    if not (payload.payer_phone and payload.payer_phone.strip()):
        raise HTTPException(status_code=400, detail="Enter the mobile phone number used to send your subscription payment.")

    exp, grace = compute_subscription_expiry(payload.billing_cycle, plan.grace_period_days)
    sub = UserSubscription(
        user_id=current_user.id,
        plan_id=plan.id,
        billing_cycle=payload.billing_cycle,
        status="PENDING_PAYMENT",
        price_tzs=price,
        started_at=now,
        expires_at=exp,
        grace_ends_at=grace,
        auto_renew=True,
    )
    db.add(sub)
    await db.flush()

    inv = SubscriptionInvoice(
        invoice_number=make_invoice_number(),
        subscription_id=sub.id,
        user_id=current_user.id,
        plan_code=plan.code,
        plan_name=plan.name,
        billing_cycle=payload.billing_cycle,
        amount_tzs=price,
        payment_method=sanitize_text(payload.payment_method, max_len=40) or "M-Pesa",
        payer_phone=sanitize_text(payload.payer_phone, max_len=40),
        payment_reference=sanitize_text(payload.payment_reference, max_len=120) if payload.payment_reference else None,
        status="PENDING_VERIFICATION",
    )
    db.add(inv)
    db.add(
        Notification(
            user_id=current_user.id,
            kind="subscription_pending",
            title=f"Subscription Invoice {inv.invoice_number} Submitted",
            body=f"Your {plan.name} ({payload.billing_cycle}) payment of TZS {price:,} is awaiting MyRydeLink verification.",
            link="/owner?tab=plans" if current_user.account_type == "business" else "/driver?tab=earnings",
        )
    )
    await db.commit()
    return {
        "status": "PENDING_PAYMENT",
        "invoice_number": inv.invoice_number,
        "amount_tzs": price,
        "message": f"Invoice {inv.invoice_number} created! An administrator will verify your payment shortly.",
    }


@router.post("/subscriptions/cancel")
async def cancel_subscription(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sub = (
        await db.execute(
            select(UserSubscription)
            .where(UserSubscription.user_id == current_user.id, UserSubscription.status.in_(["ACTIVE", "GRACE_PERIOD", "PENDING_PAYMENT"]))
            .order_by(desc(UserSubscription.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()
    if not sub:
        raise HTTPException(status_code=404, detail="No active subscription found")
    sub.status = "CANCELLED"
    sub.auto_renew = False
    sub.cancelled_at = datetime.now(timezone.utc)
    await db.commit()
    return {"status": "CANCELLED", "message": "Subscription cancelled. You keep full access to the free basic marketplace."}


@router.post("/settlements")
async def submit_commission_settlement(
    payload: SettlementSubmitRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Owner or Pro Driver submits a payment to clear their MyRydeLink commission debt."""
    fin = await compute_user_financial_summary(db, current_user.id)
    if fin["outstanding_debt_tzs"] <= 0:
        raise HTTPException(status_code=400, detail="You currently have TZS 0 outstanding commission balance.")

    s = CommissionSettlement(
        settlement_ref=make_settlement_ref(),
        user_id=current_user.id,
        role_scope=payload.role_scope,
        amount_tzs=payload.amount_tzs,
        payment_method=sanitize_text(payload.payment_method, max_len=40) or "M-Pesa",
        payer_phone=sanitize_text(payload.payer_phone, max_len=40),
        payment_reference=sanitize_text(payload.payment_reference, max_len=120) if payload.payment_reference else None,
        status="PENDING_VERIFICATION",
        notes=sanitize_text(payload.notes, max_len=400) if payload.notes else None,
    )
    db.add(s)
    db.add(
        Notification(
            user_id=current_user.id,
            kind="settlement_submitted",
            title=f"Commission Payment Submitted · {s.settlement_ref}",
            body=f"We received your TZS {s.amount_tzs:,} commission settlement notice via {s.payment_method}. Balance will update upon confirmation.",
            link="/owner?tab=plans" if payload.role_scope == "owner" else "/driver?tab=earnings",
        )
    )
    await db.commit()
    return {
        "id": str(s.id),
        "settlement_ref": s.settlement_ref,
        "status": s.status,
        "amount_tzs": s.amount_tzs,
        "message": f"Settlement {s.settlement_ref} submitted for verification.",
    }


# ==============================================================================
# FINANCIAL ADMINISTRATION ENDPOINTS (ADMIN ONLY)
# ==============================================================================


@router.get("/admin/overview")
async def admin_financial_overview(
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    await ensure_default_monetization_data(db)
    rules = (await db.execute(select(CommissionRule).order_by(CommissionRule.service_type))).scalars().all()
    plans = (await db.execute(select(SubscriptionPlan).order_by(SubscriptionPlan.sort_order))).scalars().all()
    ledger = (
        await db.execute(
            select(FinancialLedgerEntry)
            .options(selectinload(FinancialLedgerEntry.user))
            .order_by(desc(FinancialLedgerEntry.created_at))
            .limit(150)
        )
    ).scalars().all()
    invoices = (
        await db.execute(
            select(SubscriptionInvoice)
            .options(selectinload(SubscriptionInvoice.user))
            .order_by(desc(SubscriptionInvoice.created_at))
            .limit(80)
        )
    ).scalars().all()
    settlements = (
        await db.execute(
            select(CommissionSettlement)
            .options(selectinload(CommissionSettlement.user))
            .order_by(desc(CommissionSettlement.created_at))
            .limit(80)
        )
    ).scalars().all()

    # Aggregate Platform Revenue & Provider Debt Receivables (Owner & Driver Payables)
    owner_comm_rev = 0
    driver_comm_rev = 0
    cust_fee_rev = 0
    sub_rev = 0
    reversals_total = 0
    settled_total = 0

    provider_balances: dict[str, dict] = {}
    for e in ledger:
        uid = str(e.user_id)
        if e.entry_type == "OWNER_COMMISSION" and e.status != "REVERSED":
            owner_comm_rev += e.fee_amount_tzs
        elif e.entry_type == "DRIVER_COMMISSION" and e.status != "REVERSED":
            driver_comm_rev += e.fee_amount_tzs
        elif e.entry_type == "CUSTOMER_SERVICE_FEE" and e.status != "REVERSED":
            cust_fee_rev += e.fee_amount_tzs
        elif e.entry_type == "SUBSCRIPTION_PAYMENT":
            sub_rev += e.fee_amount_tzs
        elif e.entry_type == "REFUND_REVERSAL":
            reversals_total += e.fee_amount_tzs
        elif e.entry_type == "SETTLEMENT_PAYMENT":
            settled_total += e.fee_amount_tzs

        if e.direction in ("DEBIT_USER", "CREDIT_USER") and e.user:
            if uid not in provider_balances:
                provider_balances[uid] = {
                    "user_id": uid,
                    "full_name": e.user.business_name or e.user.full_name,
                    "email": e.user.email,
                    "phone": e.user.phone,
                    "role": "driver" if e.service_type == "driver_service" or e.user.account_type == "driver" else "owner",
                    "gross_volume_tzs": 0,
                    "commission_charged_tzs": 0,
                    "commission_paid_tzs": 0,
                    "outstanding_debt_tzs": 0,
                }
            if e.direction == "DEBIT_USER":
                provider_balances[uid]["gross_volume_tzs"] += e.gross_amount_tzs
                provider_balances[uid]["commission_charged_tzs"] += e.fee_amount_tzs
            elif e.direction == "CREDIT_USER":
                provider_balances[uid]["commission_paid_tzs"] += e.fee_amount_tzs

    owner_payables = []
    driver_payables = []
    total_outstanding_receivables = 0
    for pb in provider_balances.values():
        pb["outstanding_debt_tzs"] = max(0, pb["commission_charged_tzs"] - pb["commission_paid_tzs"])
        total_outstanding_receivables += pb["outstanding_debt_tzs"]
        if pb["role"] == "driver":
            driver_payables.append(pb)
        else:
            owner_payables.append(pb)

    owner_payables.sort(key=lambda x: x["outstanding_debt_tzs"], reverse=True)
    driver_payables.sort(key=lambda x: x["outstanding_debt_tzs"], reverse=True)

    total_platform_revenue = owner_comm_rev + driver_comm_rev + cust_fee_rev + sub_rev

    return {
        "kpis": {
            "total_platform_revenue_tzs": total_platform_revenue,
            "vehicle_commission_revenue_tzs": owner_comm_rev,
            "driver_commission_revenue_tzs": driver_comm_rev,
            "customer_service_fee_revenue_tzs": cust_fee_rev,
            "subscription_revenue_tzs": sub_rev,
            "total_settled_collected_tzs": settled_total,
            "total_outstanding_receivables_tzs": total_outstanding_receivables,
            "total_reversals_tzs": reversals_total,
            "pending_invoices_count": sum(1 for i in invoices if i.status == "PENDING_VERIFICATION"),
            "pending_settlements_count": sum(1 for s in settlements if s.status == "PENDING_VERIFICATION"),
        },
        "rules": [_ser_rule(r) for r in rules],
        "plans": [_ser_plan(p) for p in plans],
        "owner_payables": owner_payables,
        "driver_payables": driver_payables,
        "invoices": [_ser_invoice(i) for i in invoices],
        "settlements": [_ser_settlement(s) for s in settlements],
        "ledger": [_ser_ledger(e) for e in ledger],
    }


@router.patch("/admin/rules/{service_type}")
async def admin_update_commission_rule(
    service_type: str,
    payload: CommissionRuleUpdateRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    if service_type not in ("vehicle_rental", "driver_service"):
        raise HTTPException(status_code=400, detail="Invalid service_type")
    rule = await get_commission_rule(db, service_type)
    rule.customer_service_fee_pct = payload.customer_service_fee_pct
    rule.customer_service_fee_fixed_tzs = payload.customer_service_fee_fixed_tzs
    rule.customer_service_fee_min_tzs = payload.customer_service_fee_min_tzs
    rule.customer_service_fee_max_tzs = payload.customer_service_fee_max_tzs
    rule.provider_commission_pct = payload.provider_commission_pct
    rule.provider_commission_fixed_tzs = payload.provider_commission_fixed_tzs
    rule.provider_commission_min_tzs = payload.provider_commission_min_tzs
    rule.provider_commission_max_tzs = payload.provider_commission_max_tzs
    rule.cancellation_fee_tzs = payload.cancellation_fee_tzs
    rule.is_active = payload.is_active
    rule.updated_by_id = admin_user.id
    rule.updated_at = datetime.now(timezone.utc)

    await record_audit(
        db,
        admin_user,
        action="COMMISSION_RULE_UPDATED",
        entity_type="monetization",
        entity_id=str(rule.id),
        summary=f"Updated {service_type} rule: provider {rule.provider_commission_pct}%, customer fee {rule.customer_service_fee_pct}%",
    )
    await db.commit()
    return _ser_rule(rule)


@router.post("/admin/plans", status_code=201)
async def admin_create_subscription_plan(
    payload: SubscriptionPlanUpsertRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    import re
    raw_code = (payload.code or re.sub(r"[^a-z0-9]+", "_", payload.name.lower()).strip("_"))[:50]
    if not raw_code:
        raise HTTPException(status_code=400, detail="Valid plan code or name required")
    exists = (
        await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.code == raw_code))
    ).scalar_one_or_none()
    if exists:
        raise HTTPException(status_code=409, detail=f"Plan code '{raw_code}' already exists")

    plan = SubscriptionPlan(
        code=raw_code,
        name=sanitize_text(payload.name, max_len=120) or payload.name,
        target_role=payload.target_role,
        description=sanitize_text(payload.description, max_len=600) or "",
        monthly_price_tzs=payload.monthly_price_tzs,
        annual_price_tzs=payload.annual_price_tzs,
        grace_period_days=payload.grace_period_days,
        features=payload.features or {},
        is_default_free=payload.is_default_free,
        is_active=payload.is_active,
        sort_order=10,
    )
    db.add(plan)
    await db.flush()
    await record_audit(
        db,
        admin_user,
        action="SUBSCRIPTION_PLAN_CREATED",
        entity_type="subscription_plan",
        entity_id=str(plan.id),
        summary=f"Created plan {plan.name} ({plan.code}): TZS {plan.monthly_price_tzs:,}/mo",
    )
    await db.commit()
    return _ser_plan(plan)


@router.delete("/admin/plans/{plan_id}")
async def admin_delete_subscription_plan(
    plan_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    plan = (await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.id == plan_id))).scalar_one_or_none()
    if not plan:
        raise HTTPException(status_code=404, detail="Subscription plan not found")
    if plan.is_default_free:
        raise HTTPException(status_code=400, detail="Default free basic marketplace plans cannot be deleted")
    # Soft-deactivate if any subscriptions reference it, otherwise hard-delete
    in_use = (
        await db.execute(select(UserSubscription).where(UserSubscription.plan_id == plan.id).limit(1))
    ).scalar_one_or_none()
    if in_use:
        plan.is_active = False
        plan.updated_at = datetime.now(timezone.utc)
        msg = f"Plan '{plan.name}' deactivated (existing subscriber records preserved)."
    else:
        await db.delete(plan)
        msg = f"Plan '{plan.name}' deleted."
    await record_audit(
        db,
        admin_user,
        action="SUBSCRIPTION_PLAN_DELETED",
        entity_type="subscription_plan",
        entity_id=str(plan_id),
        summary=msg,
    )
    await db.commit()
    return {"status": "ok", "message": msg}


@router.patch("/admin/plans/{plan_id}")
async def admin_update_subscription_plan(
    plan_id: UUID,
    payload: SubscriptionPlanUpsertRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    plan = (await db.execute(select(SubscriptionPlan).where(SubscriptionPlan.id == plan_id))).scalar_one_or_none()
    if not plan:
        raise HTTPException(status_code=404, detail="Subscription plan not found")
    plan.name = sanitize_text(payload.name, max_len=120) or plan.name
    plan.target_role = payload.target_role
    plan.description = sanitize_text(payload.description, max_len=600) or ""
    plan.monthly_price_tzs = payload.monthly_price_tzs
    plan.annual_price_tzs = payload.annual_price_tzs
    plan.grace_period_days = payload.grace_period_days
    if payload.features:
        plan.features = payload.features
    plan.is_default_free = payload.is_default_free
    plan.is_active = payload.is_active
    plan.updated_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        admin_user,
        action="SUBSCRIPTION_PLAN_UPDATED",
        entity_type="subscription_plan",
        entity_id=str(plan.id),
        summary=f"Updated plan {plan.name}: TZS {plan.monthly_price_tzs:,}/mo, TZS {plan.annual_price_tzs:,}/yr",
    )
    await db.commit()
    return _ser_plan(plan)


@router.post("/admin/invoices/{invoice_id}/verify")
async def admin_verify_subscription_invoice(
    invoice_id: UUID,
    payload: VerifyDecisionRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    inv = (
        await db.execute(
            select(SubscriptionInvoice)
            .options(selectinload(SubscriptionInvoice.subscription).selectinload(UserSubscription.plan), selectinload(SubscriptionInvoice.user))
            .where(SubscriptionInvoice.id == invoice_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")
    if inv.status == "PAID":
        raise HTTPException(status_code=409, detail="Invoice is already marked PAID (duplicate processing prevented)")

    now = datetime.now(timezone.utc)
    inv.verified_by_id = admin_user.id
    inv.verified_at = now
    if payload.notes:
        inv.notes = sanitize_text(payload.notes, max_len=500)

    if payload.decision == "APPROVE":
        inv.status = "PAID"
        inv.paid_at = now
        if inv.subscription:
            grace_days = inv.subscription.plan.grace_period_days if inv.subscription.plan else 5
            exp, grace = compute_subscription_expiry(inv.billing_cycle, grace_days)
            inv.subscription.status = "ACTIVE"
            inv.subscription.started_at = now
            inv.subscription.expires_at = exp
            inv.subscription.grace_ends_at = grace
            inv.subscription.updated_at = now

        idem_key = f"sub:invoice:{inv.id}"
        exists = (
            await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_key))
        ).scalar_one_or_none()
        if not exists:
            db.add(
                FinancialLedgerEntry(
                    idempotency_key=idem_key,
                    entry_type="SUBSCRIPTION_PAYMENT",
                    service_type="subscription",
                    direction="PLATFORM_REVENUE",
                    user_id=inv.user_id,
                    subscription_invoice_id=inv.id,
                    booking_ref=inv.invoice_number,
                    gross_amount_tzs=inv.amount_tzs,
                    fee_amount_tzs=inv.amount_tzs,
                    net_amount_tzs=inv.amount_tzs,
                    currency="TZS",
                    status="SETTLED",
                    notes=f"Subscription verified: {inv.plan_name} ({inv.billing_cycle})",
                    created_by_id=admin_user.id,
                )
            )
        db.add(
            Notification(
                user_id=inv.user_id,
                kind="subscription_active",
                title=f"Subscription Activated · {inv.plan_name}",
                body=f"Payment for invoice {inv.invoice_number} (TZS {inv.amount_tzs:,}) is verified. Your {inv.plan_name} features are now live!",
                link="/owner?tab=plans",
            )
        )
    else:
        inv.status = "REJECTED"
        if inv.subscription:
            inv.subscription.status = "CANCELLED"
            inv.subscription.updated_at = now
        db.add(
            Notification(
                user_id=inv.user_id,
                kind="subscription_rejected",
                title=f"Subscription Payment Rejected · {inv.invoice_number}",
                body=inv.notes or "We could not verify your subscription payment. Please double-check and resubmit.",
                link="/owner?tab=plans",
            )
        )

    await record_audit(
        db,
        admin_user,
        action=f"SUBSCRIPTION_INVOICE_{payload.decision}",
        entity_type="subscription_invoice",
        entity_id=str(inv.id),
        summary=f"{payload.decision} invoice {inv.invoice_number} (TZS {inv.amount_tzs:,})",
    )
    await db.commit()
    return _ser_invoice(inv)


@router.post("/admin/settlements/{settlement_id}/verify")
async def admin_verify_commission_settlement(
    settlement_id: UUID,
    payload: VerifyDecisionRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    s = (
        await db.execute(
            select(CommissionSettlement)
            .options(selectinload(CommissionSettlement.user))
            .where(CommissionSettlement.id == settlement_id)
        )
    ).scalar_one_or_none()
    if not s:
        raise HTTPException(status_code=404, detail="Settlement not found")
    if s.status == "CONFIRMED":
        raise HTTPException(status_code=409, detail="Settlement already confirmed (duplicate processing prevented)")

    now = datetime.now(timezone.utc)
    s.verified_by_id = admin_user.id
    s.verified_at = now
    if payload.notes:
        s.notes = sanitize_text(payload.notes, max_len=500)

    if payload.decision == "APPROVE":
        s.status = "CONFIRMED"
        idem_key = f"settlement:{s.id}"
        exists = (
            await db.execute(select(FinancialLedgerEntry).where(FinancialLedgerEntry.idempotency_key == idem_key))
        ).scalar_one_or_none()
        if not exists:
            db.add(
                FinancialLedgerEntry(
                    idempotency_key=idem_key,
                    entry_type="SETTLEMENT_PAYMENT",
                    service_type="settlement",
                    direction="CREDIT_USER",
                    user_id=s.user_id,
                    settlement_id=s.id,
                    booking_ref=s.settlement_ref,
                    gross_amount_tzs=s.amount_tzs,
                    fee_amount_tzs=s.amount_tzs,
                    net_amount_tzs=s.amount_tzs,
                    currency="TZS",
                    status="SETTLED",
                    notes=f"Verified {s.role_scope} commission settlement {s.settlement_ref} via {s.payment_method}",
                    created_by_id=admin_user.id,
                )
            )
        db.add(
            Notification(
                user_id=s.user_id,
                kind="settlement_confirmed",
                title=f"Commission Payment Confirmed · {s.settlement_ref}",
                body=f"Your TZS {s.amount_tzs:,} commission payment has been confirmed and credited to your MyRydeLink balance.",
                link="/owner?tab=plans" if s.role_scope == "owner" else "/driver?tab=earnings",
            )
        )
    else:
        s.status = "REJECTED"
        db.add(
            Notification(
                user_id=s.user_id,
                kind="settlement_rejected",
                title=f"Commission Payment Rejected · {s.settlement_ref}",
                body=s.notes or "We could not verify this commission settlement. Please check your transaction and resubmit.",
                link="/owner?tab=plans" if s.role_scope == "owner" else "/driver?tab=earnings",
            )
        )

    await record_audit(
        db,
        admin_user,
        action=f"COMMISSION_SETTLEMENT_{payload.decision}",
        entity_type="commission_settlement",
        entity_id=str(s.id),
        summary=f"{payload.decision} settlement {s.settlement_ref} (TZS {s.amount_tzs:,})",
    )
    await db.commit()
    return _ser_settlement(s)


@router.post("/admin/ledger/adjustment")
async def admin_create_ledger_adjustment(
    payload: AdminLedgerAdjustmentRequest,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    target = (await db.execute(select(User).where(User.id == payload.user_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")

    entry = FinancialLedgerEntry(
        idempotency_key=f"adj:{admin_user.id}:{int(datetime.now(timezone.utc).timestamp())}:{target.id}",
        entry_type="ADMIN_ADJUSTMENT",
        service_type=payload.service_type,
        direction=payload.direction,
        user_id=target.id,
        gross_amount_tzs=payload.amount_tzs,
        fee_amount_tzs=payload.amount_tzs,
        net_amount_tzs=payload.amount_tzs,
        currency="TZS",
        status="POSTED",
        notes=sanitize_text(payload.notes, max_len=500),
        created_by_id=admin_user.id,
    )
    db.add(entry)
    await record_audit(
        db,
        admin_user,
        action="LEDGER_ADJUSTMENT",
        entity_type="financial_ledger",
        entity_id=str(entry.id),
        summary=f"Admin adjustment {payload.direction} TZS {payload.amount_tzs:,} for {target.full_name}",
    )
    await db.commit()
    return _ser_ledger(entry)


@router.get("/admin/reports/financial")
async def admin_financial_report(
    period: str = Query(default="monthly", pattern="^(monthly|annual)$"),
    export_format: str = Query(default="json", pattern="^(json|csv)$"),
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Generates Monthly or Annual Platform Financial Report (JSON or CSV)."""
    entries = (
        await db.execute(
            select(FinancialLedgerEntry)
            .options(selectinload(FinancialLedgerEntry.user))
            .order_by(desc(FinancialLedgerEntry.created_at))
        )
    ).scalars().all()

    buckets: dict[str, dict] = {}
    for e in entries:
        if not e.created_at:
            continue
        key = e.created_at.strftime("%Y") if period == "annual" else e.created_at.strftime("%Y-%m")
        if key not in buckets:
            buckets[key] = {
                "period": key,
                "vehicle_commissions_tzs": 0,
                "driver_commissions_tzs": 0,
                "customer_service_fees_tzs": 0,
                "subscription_revenue_tzs": 0,
                "settlements_collected_tzs": 0,
                "reversals_tzs": 0,
                "total_revenue_tzs": 0,
            }
        b = buckets[key]
        if e.entry_type == "OWNER_COMMISSION" and e.status != "REVERSED":
            b["vehicle_commissions_tzs"] += e.fee_amount_tzs
        elif e.entry_type == "DRIVER_COMMISSION" and e.status != "REVERSED":
            b["driver_commissions_tzs"] += e.fee_amount_tzs
        elif e.entry_type == "CUSTOMER_SERVICE_FEE" and e.status != "REVERSED":
            b["customer_service_fees_tzs"] += e.fee_amount_tzs
        elif e.entry_type == "SUBSCRIPTION_PAYMENT":
            b["subscription_revenue_tzs"] += e.fee_amount_tzs
        elif e.entry_type == "SETTLEMENT_PAYMENT":
            b["settlements_collected_tzs"] += e.fee_amount_tzs
        elif e.entry_type == "REFUND_REVERSAL":
            b["reversals_tzs"] += e.fee_amount_tzs
        b["total_revenue_tzs"] = (
            b["vehicle_commissions_tzs"]
            + b["driver_commissions_tzs"]
            + b["customer_service_fees_tzs"]
            + b["subscription_revenue_tzs"]
        )

    rows = sorted(buckets.values(), key=lambda r: r["period"], reverse=True)

    if export_format == "csv":
        buf = io.StringIO()
        cols = [
            "period",
            "vehicle_commissions_tzs",
            "driver_commissions_tzs",
            "customer_service_fees_tzs",
            "subscription_revenue_tzs",
            "settlements_collected_tzs",
            "reversals_tzs",
            "total_revenue_tzs",
        ]
        writer = csv.DictWriter(buf, fieldnames=cols)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return PlainTextResponse(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="rovanta-financial-{period}.csv"'},
        )

    return {"period": period, "generated_at": datetime.now(timezone.utc).isoformat(), "rows": rows}
