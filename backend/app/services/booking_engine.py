"""Centralized Multi-Channel Booking Engine — Availability, Holds, Pricing & PostgreSQL Locking."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import and_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Booking, BookingHold, Vehicle, VehicleBlockedDate

CONFIRMED_BOOKING_STATUSES = ("OWNER_APPROVED", "READY_FOR_HANDOVER", "ACTIVE")
DEFAULT_HOLD_MINUTES = 15


async def lock_vehicle_for_booking(db: AsyncSession, vehicle_id: UUID) -> Vehicle:
    """
    Acquire a PostgreSQL row-level lock (`SELECT ... FOR UPDATE`) on the target Vehicle
    inside the current transaction so concurrent reservation requests serialize safely
    and can never create overlapping double bookings.
    """
    locked = (
        await db.execute(
            select(Vehicle)
            .where(Vehicle.id == vehicle_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if not locked or not locked.is_available:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vehicle is unavailable")

    # Hydrate owner & addons now that the row lock is held
    hydrated = (
        await db.execute(
            select(Vehicle)
            .options(selectinload(Vehicle.addons), selectinload(Vehicle.owner))
            .where(Vehicle.id == vehicle_id)
        )
    ).scalar_one()
    return hydrated


async def expire_stale_holds(db: AsyncSession, vehicle_id: UUID | None = None) -> int:
    """Mark expired ACTIVE booking holds as EXPIRED so their dates immediately reopen."""
    now = datetime.now(timezone.utc)
    cond = [BookingHold.status == "ACTIVE", BookingHold.expires_at <= now]
    if vehicle_id is not None:
        cond.append(BookingHold.vehicle_id == vehicle_id)
    res = await db.execute(update(BookingHold).where(and_(*cond)).values(status="EXPIRED"))
    return int(res.rowcount or 0)


async def assert_vehicle_available(
    db: AsyncSession,
    vehicle_id: UUID,
    start_date: date,
    end_date: date,
    *,
    exclude_hold_id: UUID | None = None,
    requester_user_id: UUID | None = None,
) -> None:
    """
    Central availability guard across ALL channels (Marketplace, White-Label Web, Mobile, Widget, API).
    Checks:
      1. Confirmed/Active Bookings
      2. Owner/Business Blocked Dates
      3. Non-expired Temporary Booking Holds
    """
    if end_date < start_date:
        raise HTTPException(status_code=400, detail="Return date must be on or after pickup date.")

    await expire_stale_holds(db, vehicle_id)

    # 1. Check overlapping confirmed/active bookings
    confirmed = (
        await db.execute(
            select(Booking)
            .where(
                Booking.vehicle_id == vehicle_id,
                Booking.status.in_(CONFIRMED_BOOKING_STATUSES),
                Booking.start_date <= end_date,
                Booking.end_date >= start_date,
            )
            .order_by(Booking.end_date.desc())
        )
    ).scalars().all()
    if confirmed:
        latest_end = max(
            (
                b.current_return_deadline.date()
                if b.current_return_deadline and b.current_return_deadline.date() > b.end_date
                else b.end_date
            )
            for b in confirmed
        )
        next_free = latest_end + timedelta(days=1)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"This vehicle is already booked through {latest_end.isoformat()}. "
                f"Next available date: {next_free.isoformat()}."
            ),
        )

    # 2. Check owner/business blocked dates (maintenance / private use)
    blocked = (
        await db.execute(
            select(VehicleBlockedDate)
            .where(
                VehicleBlockedDate.vehicle_id == vehicle_id,
                VehicleBlockedDate.start_date <= end_date,
                VehicleBlockedDate.end_date >= start_date,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if blocked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Vehicle is unavailable from {blocked.start_date.isoformat()} to "
                f"{blocked.end_date.isoformat()} ({blocked.reason})."
            ),
        )

    # 3. Check active temporary holds by other users
    now = datetime.now(timezone.utc)
    hold_stmt = select(BookingHold).where(
        BookingHold.vehicle_id == vehicle_id,
        BookingHold.status == "ACTIVE",
        BookingHold.expires_at > now,
        BookingHold.start_date <= end_date,
        BookingHold.end_date >= start_date,
    )
    if exclude_hold_id:
        hold_stmt = hold_stmt.where(BookingHold.id != exclude_hold_id)
    active_hold = (await db.execute(hold_stmt.limit(1))).scalar_one_or_none()
    if active_hold and active_hold.user_id != requester_user_id:
        mins_left = max(1, int((active_hold.expires_at - now).total_seconds() // 60) + 1)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Another customer currently holds these dates for ~{mins_left} minute(s). Please retry shortly.",
        )


def calculate_booking_quote(
    vehicle: Vehicle,
    *,
    start_date: date,
    end_date: date,
    pricing_mode: str = "daily",
    estimated_hours: int | None = None,
    estimated_km: float | None = None,
    rental_mode: str = "self_drive",
    pickup_city: str = "Dar es Salaam",
    dropoff_city: str = "Dar es Salaam",
    addon_ids: list[UUID] | None = None,
) -> dict:
    """
    Single centralized pricing calculator supporting:
      - Daily / Weekly pricing
      - Hourly pricing (with min_hours enforcement)
      - Per-KM / Moving pricing (base_trip_fee + per_km_rate * km)
    """
    mode = (pricing_mode or "daily").lower()
    days = max(1, (end_date - start_date).days)
    base_amount = 0
    unit_summary = ""

    if mode == "hourly":
        if not vehicle.hourly_rate_tzs or vehicle.hourly_rate_tzs <= 0:
            raise HTTPException(status_code=400, detail="This vehicle does not offer hourly pricing.")
        billable_hours = max(vehicle.min_hours or 2, int(estimated_hours or vehicle.min_hours or 2))
        base_amount = billable_hours * int(vehicle.hourly_rate_tzs)
        unit_summary = f"{billable_hours} hr(s) × TZS {int(vehicle.hourly_rate_tzs):,}/hr"
    elif mode == "per_km":
        if not vehicle.per_km_rate_tzs or vehicle.per_km_rate_tzs <= 0:
            raise HTTPException(status_code=400, detail="This vehicle does not offer per-KM / moving pricing.")
        km = max(1.0, float(estimated_km or 10.0))
        base_fee = int(vehicle.base_trip_fee_tzs or 0)
        base_amount = base_fee + int(round(km * int(vehicle.per_km_rate_tzs)))
        unit_summary = (
            f"Base TZS {base_fee:,} + {km:.1f} km × TZS {int(vehicle.per_km_rate_tzs):,}/km"
            if base_fee > 0
            else f"{km:.1f} km × TZS {int(vehicle.per_km_rate_tzs):,}/km"
        )
    else:
        mode = "daily"
        base_amount = days * int(vehicle.daily_rate_tzs)
        if days >= 7 and vehicle.weekly_rate_tzs:
            weeks, rem = divmod(days, 7)
            base_amount = weeks * int(vehicle.weekly_rate_tzs) + rem * int(vehicle.daily_rate_tzs)
        unit_summary = f"{days} day(s) × TZS {int(vehicle.daily_rate_tzs):,}/day"

    if rental_mode == "chauffeur" and vehicle.rental_mode != "chauffeur":
        base_amount += days * int(vehicle.chauffeur_daily_tzs or 0)

    addon_map = {a.id: a for a in (vehicle.addons or [])}
    selected_addons: list[dict] = []
    addons_amount = 0
    for aid in addon_ids or []:
        addon = addon_map.get(aid)
        if addon:
            cost = addon.price_tzs * days if addon.pricing_type == "daily" else addon.price_tzs
            addons_amount += cost
            selected_addons.append(
                {
                    "id": str(addon.id),
                    "name_en": addon.name_en,
                    "name_sw": addon.name_sw,
                    "pricing_type": addon.pricing_type,
                    "cost_tzs": cost,
                }
            )

    one_way_fee = int(vehicle.one_way_fee_tzs or 0) if dropoff_city != pickup_city else 0
    deposit = int(vehicle.deposit_tzs or 0)
    total = base_amount + addons_amount + one_way_fee + deposit

    return {
        "pricing_mode": mode,
        "days": days,
        "unit_summary": unit_summary,
        "base_amount_tzs": base_amount,
        "addons_amount_tzs": addons_amount,
        "one_way_fee_tzs": one_way_fee,
        "deposit_tzs": deposit,
        "total_amount_tzs": total,
        "selected_addons": selected_addons,
    }


async def create_booking_hold(
    db: AsyncSession,
    *,
    vehicle_id: UUID,
    user_id: UUID,
    start_date: date,
    end_date: date,
    channel: str = "marketplace",
    hold_minutes: int = DEFAULT_HOLD_MINUTES,
) -> BookingHold:
    """Atomically lock vehicle, verify availability, and issue a temporary hold."""
    vehicle = await lock_vehicle_for_booking(db, vehicle_id)
    await assert_vehicle_available(
        db, vehicle.id, start_date, end_date, requester_user_id=user_id
    )
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=max(5, min(60, hold_minutes)))
    hold = BookingHold(
        vehicle_id=vehicle.id,
        business_id=vehicle.business_id,
        user_id=user_id,
        start_date=start_date,
        end_date=end_date,
        channel=channel,
        status="ACTIVE",
        expires_at=expires_at,
    )
    db.add(hold)
    await db.commit()
    await db.refresh(hold)
    return hold
