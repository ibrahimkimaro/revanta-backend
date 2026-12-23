from datetime import date, datetime, timedelta, timezone
import re
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user, get_optional_user
from app.database import get_db, redis_client
from app.services.email_service import schedule_email, send_vehicle_registration_email
from app.services.monetization_service import get_user_effective_entitlements
from app.services.vehicle_categories import (
    VEHICLE_CATEGORY_GROUPS,
    get_vehicle_categories,
    match_vehicle_categories,
)
from app.models import Booking, BookingHold, Business, User, Vehicle, VehicleAddon, VehicleBlockedDate
from app.schemas import VehicleCreate, VehicleOut, VehicleUpdate
from app.services.tenant_service import (
    ensure_owner_default_business,
    get_authorized_business_ids,
    require_business_access,
)

router = APIRouter(prefix="/api/vehicles", tags=["vehicles"])

OCCUPIED_BOOKING_STATUSES = ("OWNER_APPROVED", "READY_FOR_HANDOVER", "ACTIVE")


async def _hydrate_vehicles_with_occupancy(
    db: AsyncSession,
    rows: list[Vehicle],
    viewer: User | None,
) -> list[VehicleOut]:
    if not rows:
        return []
    today = date.today()
    vehicle_ids = [v.id for v in rows]

    req_totals: dict = {}
    req_pending: dict = {}
    counts_rows = (
        await db.execute(
            select(Booking.vehicle_id, Booking.status, func.count(Booking.id))
            .where(Booking.vehicle_id.in_(vehicle_ids))
            .group_by(Booking.vehicle_id, Booking.status)
        )
    ).all()
    for vid, st, cnt in counts_rows:
        req_totals[vid] = req_totals.get(vid, 0) + cnt
        if st == "REQUESTED":
            req_pending[vid] = req_pending.get(vid, 0) + cnt

    occ_rows = (
        await db.execute(
            select(Booking)
            .options(selectinload(Booking.renter))
            .where(
                Booking.vehicle_id.in_(vehicle_ids),
                Booking.status.in_(OCCUPIED_BOOKING_STATUSES),
                Booking.end_date >= today,
            )
            .order_by(Booking.start_date.asc())
        )
    ).scalars().all()

    by_vehicle: dict = {}
    for b in occ_rows:
        by_vehicle.setdefault(b.vehicle_id, []).append(b)

    out: list[VehicleOut] = []
    for v in rows:
        item = VehicleOut.model_validate(v)
        item.requests_count = req_totals.get(v.id, 0)
        item.pending_requests_count = req_pending.get(v.id, 0)

        v_bookings = by_vehicle.get(v.id, [])
        ranges: list[dict] = []
        active_b: Booking | None = None
        for b in v_bookings:
            eff_end = b.end_date
            if b.current_return_deadline and b.current_return_deadline.date() > eff_end:
                eff_end = b.current_return_deadline.date()
            ranges.append(
                {
                    "start_date": b.start_date.isoformat(),
                    "end_date": eff_end.isoformat(),
                    "status": b.status,
                }
            )
            if b.status == "ACTIVE":
                active_b = b
            elif active_b is None and b.start_date <= today <= eff_end:
                active_b = b

        item.booked_ranges = ranges

        if active_b is not None:
            eff_end = active_b.end_date
            if active_b.current_return_deadline and active_b.current_return_deadline.date() > eff_end:
                eff_end = active_b.current_return_deadline.date()
            item.is_currently_rented = True
            item.current_rental_end_date = eff_end
            item.remaining_rental_days = max(0, (eff_end - today).days)

            # Compute earliest free date for advance / early booking
            next_free = eff_end + timedelta(days=1)
            changed = True
            while changed:
                changed = False
                for r in ranges:
                    r_start = date.fromisoformat(r["start_date"])
                    r_end = date.fromisoformat(r["end_date"])
                    if r_start <= next_free <= r_end:
                        next_free = r_end + timedelta(days=1)
                        changed = True
            item.next_available_date = next_free

            # Strictly expose active renter info ONLY to the vehicle's owner or admin!
            if viewer and (viewer.id == v.owner_id or viewer.is_admin):
                item.active_booking_id = active_b.id
                item.active_booking_ref = active_b.booking_ref
                if active_b.renter:
                    item.active_renter_name = active_b.renter.full_name
                    item.active_renter_phone = active_b.renter.phone
                    item.active_renter_avatar = active_b.renter.avatar_url
        else:
            item.is_currently_rented = False
            item.current_rental_end_date = None
            item.remaining_rental_days = None
            item.next_available_date = today

        out.append(item)
    return out


def _apply_compliance_lock(v: Vehicle) -> Vehicle:
    today = date.today()
    if v.insurance_expires_at and v.insurance_expires_at < today:
        v.is_available = False
        v.auto_locked_reason = "Motor insurance expired"
    elif v.latra_expires_at and v.latra_expires_at < today:
        v.is_available = False
        v.auto_locked_reason = "LATRA rental licence expired"
    return v


def _slugify(title: str, city: str) -> str:
    raw = f"{title}-{city}".lower()
    clean = re.sub(r"[^a-z0-9]+", "-", raw).strip("-")[:80]
    return f"{clean}-{secrets.token_hex(3)}"


@router.get("", response_model=list[VehicleOut])
async def list_vehicles(
    q: str | None = Query(default=None),
    city: str | None = Query(default=None),
    category: str | None = Query(default=None),
    rental_mode: str | None = Query(default=None),
    operating_zone: str | None = Query(default=None),
    cross_border: bool | None = Query(default=None),
    destination_region: str | None = Query(default=None),
    pricing_mode: str | None = Query(default=None),
    use_case: str | None = Query(default=None),
    business_id: UUID | None = Query(default=None),
    max_price_tzs: int | None = Query(default=None),
    mine: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    stmt = select(Vehicle).options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))

    if mine:
        if not current_user:
            raise HTTPException(status_code=401, detail="Login required to view your fleet")
        if business_id:
            await require_business_access(db, current_user, business_id, "vehicles:read")
            stmt = stmt.where(Vehicle.business_id == business_id)
        else:
            auth_biz_ids = await get_authorized_business_ids(db, current_user, "vehicles:read")
            if auth_biz_ids:
                stmt = stmt.where(
                    or_(Vehicle.owner_id == current_user.id, Vehicle.business_id.in_(auth_biz_ids))
                )
            else:
                stmt = stmt.where(Vehicle.owner_id == current_user.id)
    elif business_id:
        # Independent White-Label Storefront mode: strictly scoped to that single tenant
        stmt = stmt.where(Vehicle.business_id == business_id, Vehicle.is_available.is_(True))
    else:
        # Public MyRydeLink Marketplace mode: exclude businesses that opted out (marketplace_enabled = False)
        opted_out_subq = select(Business.id).where(Business.marketplace_enabled.is_(False))
        stmt = stmt.where(
            Vehicle.is_available.is_(True),
            or_(Vehicle.business_id.is_(None), Vehicle.business_id.notin_(opted_out_subq)),
        )

    if city and city != "All":
        stmt = stmt.where(Vehicle.city.ilike(f"%{city}%"))
    if category and category != "All":
        stmt = stmt.where(Vehicle.category.ilike(f"%{category}%"))
    if operating_zone and operating_zone != "All":
        stmt = stmt.where(Vehicle.operating_zone.ilike(f"%{operating_zone}%"))
    if rental_mode and rental_mode != "all":
        stmt = stmt.where(or_(Vehicle.rental_mode == rental_mode, Vehicle.rental_mode == "both"))
    if cross_border is True:
        stmt = stmt.where(Vehicle.cross_border_allowed.is_(True))
    if max_price_tzs:
        stmt = stmt.where(Vehicle.daily_rate_tzs <= max_price_tzs)
    matched_categories: list[str] = []
    if q:
        pattern = f"%{q.strip()}%"
        matched_categories = match_vehicle_categories(q, await get_vehicle_categories(db))
        text_match = or_(
            Vehicle.title.ilike(pattern),
            Vehicle.make.ilike(pattern),
            Vehicle.model.ilike(pattern),
            Vehicle.city.ilike(pattern),
            Vehicle.category.ilike(pattern),
        )
        if matched_categories:
            stmt = stmt.where(or_(Vehicle.category.in_(matched_categories), text_match))
        else:
            stmt = stmt.where(text_match)

    if matched_categories:
        stmt = stmt.order_by(
            case((Vehicle.category.in_(matched_categories), 0), else_=1),
            Vehicle.rating_avg.desc(),
            Vehicle.created_at.desc(),
        )
    else:
        stmt = stmt.order_by(Vehicle.rating_avg.desc(), Vehicle.created_at.desc())

    rows = (await db.execute(stmt)).scalars().all()
    dest_norm = destination_region.strip().lower() if destination_region and destination_region.strip() != "All" else None
    mode_norm = pricing_mode.strip().lower() if pricing_mode and pricing_mode.strip().lower() not in ("all", "any") else None
    case_norm = use_case.strip().lower() if use_case and use_case.strip().lower() not in ("all", "any") else None

    visible_rows: list[Vehicle] = []
    for v in rows:
        _apply_compliance_lock(v)
        if not (mine or v.is_available):
            continue
        if dest_norm:
            scope = (v.travel_scope or "ALL_TANZANIA").upper()
            allowed = [str(r).strip().lower() for r in (v.allowed_regions or [])]
            excluded = [str(r).strip().lower() for r in (v.excluded_regions or [])]
            base_city = (v.city or "").strip().lower()
            if scope == "CITY_ONLY" and dest_norm != base_city:
                continue
            if scope == "INCLUDE_REGIONS" and allowed and dest_norm not in allowed:
                continue
            if scope == "EXCLUDE_REGIONS" and dest_norm in excluded:
                continue
        if mode_norm:
            modes = [str(m).strip().lower() for m in (v.pricing_modes or ["daily"])]
            if mode_norm == "hourly" and not ("hourly" in modes or (v.hourly_rate_tzs or 0) > 0):
                continue
            if mode_norm == "per_km" and not ("per_km" in modes or (v.per_km_rate_tzs or 0) > 0):
                continue
            if mode_norm == "daily" and "daily" not in modes and (v.daily_rate_tzs or 0) <= 0:
                continue
        if case_norm:
            cases = [str(c).strip().lower() for c in (v.use_cases or [])]
            if not any(case_norm in c for c in cases):
                continue
        visible_rows.append(v)
    return await _hydrate_vehicles_with_occupancy(db, visible_rows, current_user)


@router.get("/categories")
async def list_vehicle_categories(db: AsyncSession = Depends(get_db)):
    return {
        "groups": VEHICLE_CATEGORY_GROUPS,
        "categories": await get_vehicle_categories(db),
    }


@router.get("/owner/{owner_ref}")
async def get_public_owner_fleet(
    owner_ref: str,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    """Public shareable fleet storefront for an owner (by username or UUID). Never exposes private KYC/NIDA/TIN."""
    ref = owner_ref.strip()
    owner: User | None = None
    try:
        uid = UUID(ref)
        owner = (await db.execute(select(User).where(User.id == uid))).scalar_one_or_none()
    except ValueError:
        owner = (
            await db.execute(select(User).where(func.lower(User.username) == ref.lower()))
        ).scalar_one_or_none()

    if not owner:
        raise HTTPException(status_code=404, detail="Fleet owner profile not found")

    stmt = (
        select(Vehicle)
        .options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))
        .where(Vehicle.owner_id == owner.id)
        .order_by(Vehicle.rating_avg.desc(), Vehicle.created_at.desc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    visible_rows: list[Vehicle] = []
    for v in rows:
        _apply_compliance_lock(v)
        if v.is_available:
            visible_rows.append(v)

    hydrated = await _hydrate_vehicles_with_occupancy(db, visible_rows, current_user)
    return {
        "owner": {
            "id": str(owner.id),
            "username": owner.username,
            "full_name": owner.full_name,
            "business_name": owner.business_name or owner.full_name,
            "city": owner.city,
            "phone": owner.phone,
            "avatar_url": owner.avatar_url,
            "verification_status": owner.verification_status,
            "owner_verification_status": getattr(owner, "owner_verification_status", owner.verification_status),
            "member_since": owner.created_at.isoformat() if owner.created_at else None,
            "vehicles_count": len(hydrated),
        },
        "vehicles": [v.model_dump(mode="json") for v in hydrated],
    }


async def _validated_category(
    db: AsyncSession,
    category: str,
    current_category: str | None = None,
) -> str:
    categories = await get_vehicle_categories(db)
    cleaned = " ".join(category.split())
    for item in categories:
        if item["id"].casefold() == cleaned.casefold():
            return item["id"]
    if current_category and cleaned.casefold() == " ".join(current_category.split()).casefold():
        return current_category
    raise HTTPException(
        status_code=400,
        detail="Select an approved Vehicle Category from the current MyRydeLink category list.",
    )


@router.get("/{slug}", response_model=VehicleOut)
async def get_vehicle_by_slug(
    slug: str,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    stmt = (
        select(Vehicle)
        .options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))
        .where(Vehicle.slug == slug)
    )
    vehicle = (await db.execute(stmt)).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    vehicle.views_count = (vehicle.views_count or 0) + 1
    _apply_compliance_lock(vehicle)
    await db.commit()
    try:
        await redis_client.incr(f"rovanta:views:{vehicle.slug}")
    except Exception:
        pass
    hydrated = await _hydrate_vehicles_with_occupancy(db, [vehicle], current_user)
    return hydrated[0]


@router.post("", response_model=VehicleOut, status_code=status.HTTP_201_CREATED)
async def create_vehicle(
    payload: VehicleCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Enforce 24-hour unverified owner onboarding window
    if (
        not current_user.is_admin
        and current_user.owner_verification_status == "UNVERIFIED"
        and current_user.verification_status != "VERIFIED"
        and current_user.owner_onboarding_deadline
        and datetime.now(timezone.utc) > current_user.owner_onboarding_deadline
    ):
        raise HTTPException(
            status_code=403,
            detail="Your 24-hour unverified owner onboarding window has expired. Submit your NIDA/TIN verification documents in Settings to publish vehicles.",
        )

    # Enforce live SaaS subscription vehicle quota (Admin exempt; never bypasses KYC/compliance)
    if not current_user.is_admin:
        from sqlalchemy import func as sa_func
        ent = await get_user_effective_entitlements(db, current_user, "owner")
        max_allowed = int(ent.get("max_vehicles", 2))
        current_count = (
            await db.execute(select(sa_func.count(Vehicle.id)).where(Vehicle.owner_id == current_user.id))
        ).scalar_one() or 0
        if current_count >= max_allowed:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"PLAN_LIMIT_REACHED: Your current plan ({ent['plan_name']}) allows up to {max_allowed} vehicle(s). "
                    "Upgrade your subscription in Owner Console -> Plans & Commission Debt to list more vehicles."
                ),
            )

    canonical_category = await _validated_category(db, payload.category)
    if payload.business_id:
        tenant_biz, _member = await require_business_access(
            db, current_user, payload.business_id, "vehicles:write"
        )
    else:
        tenant_biz = await ensure_owner_default_business(db, current_user)

    vehicle = Vehicle(
        slug=_slugify(payload.title, payload.city),
        owner_id=tenant_biz.owner_user_id,
        business_id=tenant_biz.id,
        title=" ".join(payload.title.split()),
        make=payload.make.strip(),
        model=payload.model.strip(),
        year=payload.year,
        plate_number=payload.plate_number.strip().upper(),
        category=canonical_category,
        transmission=payload.transmission,
        fuel_type=payload.fuel_type,
        seats=payload.seats,
        city=payload.city,
        operating_zone=payload.operating_zone,
        cross_border_allowed=payload.cross_border_allowed,
        travel_scope=payload.travel_scope,
        allowed_regions=payload.allowed_regions,
        excluded_regions=payload.excluded_regions,
        rental_mode=payload.rental_mode,
        pricing_modes=payload.pricing_modes or ["daily"],
        daily_rate_tzs=payload.daily_rate_tzs,
        hourly_rate_tzs=payload.hourly_rate_tzs,
        min_hours=payload.min_hours,
        per_km_rate_tzs=payload.per_km_rate_tzs,
        base_trip_fee_tzs=payload.base_trip_fee_tzs,
        use_cases=payload.use_cases,
        weekly_rate_tzs=payload.weekly_rate_tzs or int(payload.daily_rate_tzs * 6.3),
        monthly_rate_tzs=payload.monthly_rate_tzs or int(payload.daily_rate_tzs * 22),
        deposit_tzs=payload.deposit_tzs,
        one_way_fee_tzs=payload.one_way_fee_tzs,
        chauffeur_daily_tzs=payload.chauffeur_daily_tzs,
        image_url=payload.image_url or "/images/car-prado.jpg",
        gallery_urls=payload.gallery_urls or [payload.image_url or "/images/car-prado.jpg"],
        features=payload.features,
        description_en=payload.description_en.strip(),
        description_sw=payload.description_sw.strip() or payload.description_en.strip(),
        insurance_type=payload.insurance_type,
        insurance_expires_at=payload.insurance_expires_at,
        latra_expires_at=payload.latra_expires_at,
        roadworthiness_expires_at=payload.roadworthiness_expires_at,
        odometer_km=payload.odometer_km,
        next_service_km=payload.next_service_km,
        default_agreement_terms=payload.default_agreement_terms.strip() if payload.default_agreement_terms else None,
        default_fuel_policy=payload.default_fuel_policy,
        default_late_fee_tzs=payload.default_late_fee_tzs,
        mileage_limit_km_per_day=payload.mileage_limit_km_per_day,
        cancellation_policy=payload.cancellation_policy,
        is_verified=(
            current_user.owner_verification_status == "VERIFIED"
            or current_user.verification_status == "VERIFIED"
        ),
        is_available=True,
    )
    _apply_compliance_lock(vehicle)
    db.add(vehicle)
    await db.flush()

    for addon in payload.addons:
        db.add(
            VehicleAddon(
                vehicle_id=vehicle.id,
                name_en=addon.name_en,
                name_sw=addon.name_sw,
                price_tzs=addon.price_tzs,
                pricing_type=addon.pricing_type,
            )
        )

    await db.commit()

    refreshed = (
        await db.execute(
            select(Vehicle)
            .options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))
            .where(Vehicle.id == vehicle.id)
        )
    ).scalar_one()
    if refreshed.owner and refreshed.owner.email:
        schedule_email(
            send_vehicle_registration_email(
                to_email=refreshed.owner.email,
                full_name=refreshed.owner.full_name,
                vehicle_title=refreshed.title,
                category=refreshed.category,
                city=refreshed.city,
                daily_rate_tzs=refreshed.daily_rate_tzs,
                plate_number=refreshed.plate_number,
                is_available=refreshed.is_available,
                is_verified=refreshed.is_verified,
            )
        )
    return VehicleOut.model_validate(refreshed)


@router.patch("/{vehicle_id}/availability")
async def toggle_availability(
    vehicle_id: UUID,
    is_available: bool,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vehicle = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")
    if vehicle.owner_id != current_user.id and not current_user.is_admin:
        if not vehicle.business_id:
            raise HTTPException(status_code=403, detail="Cross-tenant vehicle access denied")
        await require_business_access(db, current_user, vehicle.business_id, "vehicles:write")

    vehicle.is_available = is_available
    if is_available:
        vehicle.auto_locked_reason = None
        _apply_compliance_lock(vehicle)
    await db.commit()
    return {"id": str(vehicle.id), "is_available": vehicle.is_available, "auto_locked_reason": vehicle.auto_locked_reason}


@router.patch("/{vehicle_id}", response_model=VehicleOut)
async def update_vehicle(
    vehicle_id: UUID,
    payload: VehicleUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    stmt = (
        select(Vehicle)
        .options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))
        .where(Vehicle.id == vehicle_id)
    )
    vehicle = (await db.execute(stmt)).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")
    if vehicle.owner_id != current_user.id and not current_user.is_admin:
        if not vehicle.business_id:
            raise HTTPException(status_code=403, detail="Cross-tenant vehicle access denied")
        await require_business_access(db, current_user, vehicle.business_id, "vehicles:write")

    data = payload.model_dump(exclude_unset=True)
    if "title" in data:
        if not isinstance(data["title"], str) or not data["title"].strip():
            raise HTTPException(status_code=400, detail="Public Listing Title is required.")
        data["title"] = " ".join(data["title"].split())
    if "category" in data:
        if not isinstance(data["category"], str) or not data["category"].strip():
            raise HTTPException(status_code=400, detail="Vehicle Category is required.")
        data["category"] = await _validated_category(db, data["category"], current_category=vehicle.category)
    addons_payload = data.pop("addons", None)
    for k, val in data.items():
        if k == "plate_number" and isinstance(val, str):
            val = val.strip().upper()
        elif isinstance(val, str):
            val = val.strip()
        setattr(vehicle, k, val)

    if addons_payload is not None:
        vehicle.addons.clear()
        for addon in addons_payload:
            vehicle.addons.append(
                VehicleAddon(
                    vehicle_id=vehicle.id,
                    name_en=addon["name_en"],
                    name_sw=addon["name_sw"],
                    price_tzs=addon["price_tzs"],
                    pricing_type=addon["pricing_type"],
                )
            )

    vehicle.auto_locked_reason = None
    _apply_compliance_lock(vehicle)
    await db.commit()
    refreshed = (await db.execute(stmt)).scalar_one()
    return VehicleOut.model_validate(refreshed)


@router.delete("/{vehicle_id}")
async def delete_vehicle(
    vehicle_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vehicle = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")
    if vehicle.owner_id != current_user.id and not current_user.is_admin:
        if not vehicle.business_id:
            raise HTTPException(status_code=403, detail="Cross-tenant vehicle access denied")
        await require_business_access(db, current_user, vehicle.business_id, "vehicles:write")
    await db.delete(vehicle)
    await db.commit()
    return {"status": "deleted", "id": str(vehicle_id)}


@router.get("/{vehicle_id}/availability")
async def get_vehicle_availability(
    vehicle_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """Unified availability calendar across confirmed bookings, owner blocked dates & active holds."""
    today = date.today()
    now = datetime.now(timezone.utc)
    booked = (
        await db.execute(
            select(Booking).where(
                Booking.vehicle_id == vehicle_id,
                Booking.status.in_(OCCUPIED_BOOKING_STATUSES),
                Booking.end_date >= today,
            )
        )
    ).scalars().all()
    blocked = (
        await db.execute(
            select(VehicleBlockedDate)
            .where(VehicleBlockedDate.vehicle_id == vehicle_id, VehicleBlockedDate.end_date >= today)
            .order_by(VehicleBlockedDate.start_date.asc())
        )
    ).scalars().all()
    holds = (
        await db.execute(
            select(BookingHold).where(
                BookingHold.vehicle_id == vehicle_id,
                BookingHold.status == "ACTIVE",
                BookingHold.expires_at > now,
            )
        )
    ).scalars().all()
    return {
        "vehicle_id": str(vehicle_id),
        "booked_ranges": [
            {"start_date": b.start_date.isoformat(), "end_date": b.end_date.isoformat(), "status": b.status}
            for b in booked
        ],
        "blocked_dates": [
            {
                "id": str(bl.id),
                "start_date": bl.start_date.isoformat(),
                "end_date": bl.end_date.isoformat(),
                "reason": bl.reason,
            }
            for bl in blocked
        ],
        "active_holds": [
            {
                "start_date": h.start_date.isoformat(),
                "end_date": h.end_date.isoformat(),
                "expires_at": h.expires_at.isoformat(),
            }
            for h in holds
        ],
    }


@router.post("/{vehicle_id}/blocked-dates", status_code=status.HTTP_201_CREATED)
async def add_blocked_date(
    vehicle_id: UUID,
    start_date: date = Query(...),
    end_date: date = Query(...),
    reason: str = Query(default="Maintenance / Private Use", max_length=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Block a vehicle date range for maintenance or private use (tenant-isolated)."""
    if end_date < start_date:
        raise HTTPException(status_code=400, detail="end_date must be on or after start_date")
    vehicle = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")
    if vehicle.owner_id != current_user.id and not current_user.is_admin:
        if not vehicle.business_id:
            raise HTTPException(status_code=403, detail="Cross-tenant vehicle access denied")
        await require_business_access(db, current_user, vehicle.business_id, "vehicles:write")

    block = VehicleBlockedDate(
        vehicle_id=vehicle.id,
        business_id=vehicle.business_id,
        start_date=start_date,
        end_date=end_date,
        reason=reason.strip() or "Unavailable",
        created_by_id=current_user.id,
    )
    db.add(block)
    await db.commit()
    await db.refresh(block)
    return {
        "id": str(block.id),
        "vehicle_id": str(block.vehicle_id),
        "start_date": block.start_date.isoformat(),
        "end_date": block.end_date.isoformat(),
        "reason": block.reason,
    }


@router.delete("/{vehicle_id}/blocked-dates/{block_id}")
async def remove_blocked_date(
    vehicle_id: UUID,
    block_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vehicle = (await db.execute(select(Vehicle).where(Vehicle.id == vehicle_id))).scalar_one_or_none()
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")
    if vehicle.owner_id != current_user.id and not current_user.is_admin:
        if not vehicle.business_id:
            raise HTTPException(status_code=403, detail="Cross-tenant vehicle access denied")
        await require_business_access(db, current_user, vehicle.business_id, "vehicles:write")

    block = (
        await db.execute(
            select(VehicleBlockedDate).where(
                VehicleBlockedDate.id == block_id,
                VehicleBlockedDate.vehicle_id == vehicle.id,
            )
        )
    ).scalar_one_or_none()
    if not block:
        raise HTTPException(status_code=404, detail="Blocked date not found")
    await db.delete(block)
    await db.commit()
    return {"status": "deleted", "id": str(block_id)}
