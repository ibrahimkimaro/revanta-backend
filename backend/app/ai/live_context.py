"""Direct, privacy-safe live PostgreSQL context builder for ROVANTA AI (zero MCP overhead)."""

from __future__ import annotations

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from urllib.parse import quote

from app.models import (
    Booking,
    DriverBooking,
    DriverProfile,
    User,
    Vehicle,
    VerificationDocument,
)
from app.services.vehicle_categories import get_vehicle_categories, match_vehicle_categories

TANZANIA_CITY_HINTS = (
    "dar es salaam",
    "dar",
    "arusha",
    "zanzibar",
    "dodoma",
    "moshi",
    "kilimanjaro",
    "mwanza",
    "mbeya",
    "morogoro",
    "tanga",
    "iringa",
    "kigoma",
    "tabora",
    "mtwara",
)


async def build_live_rovanta_context(
    db: AsyncSession,
    query: str,
    current_user: User | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """
    Build a concise, strictly privacy-scoped live snapshot from PostgreSQL.
    Never includes NIDA numbers, full driving licences, passwords, or private addresses.
    Returns (context_text, quick_links).
    """
    q = (query or "").lower()
    lines: list[str] = ["## Live ROVANTA Snapshot"]
    quick_links: list[dict[str, str]] = []

    # Detect city filter if user mentioned a Tanzanian city
    matched_city = next((c for c in TANZANIA_CITY_HINTS if c in q), None)

    # Canonical vehicle categories (admin-managed) + category intent detection
    categories = await get_vehicle_categories(db)
    matched_categories = match_vehicle_categories(query or "", categories)
    if categories:
        cat_catalog = "; ".join(f"{c['id']} ({c['label']}, {c['group']})" for c in categories)
        lines.append(f"- Canonical vehicle categories (admin-managed): {cat_catalog}")
    if matched_categories:
        lines.append(
            f"- Detected vehicle category intent: {', '.join(matched_categories)} "
            "(prioritize these categories, then search all other fields such as title, make, model, city)"
        )

    # 1. Live Available Vehicles (public catalog, category-prioritized)
    try:
        vehicles: list[Vehicle] = []
        if matched_categories:
            vehicles = (
                await db.execute(
                    select(Vehicle)
                    .where(
                        Vehicle.is_available.is_(True),
                        Vehicle.category.in_(matched_categories),
                    )
                    .order_by(desc(Vehicle.rating_avg), desc(Vehicle.created_at))
                    .limit(5)
                )
            ).scalars().all()
        if not vehicles and matched_city:
            vehicles = (
                await db.execute(
                    select(Vehicle)
                    .where(Vehicle.is_available.is_(True), Vehicle.city.ilike(f"%{matched_city}%"))
                    .order_by(desc(Vehicle.created_at))
                    .limit(5)
                )
            ).scalars().all()
        if not vehicles:
            vehicles = (
                await db.execute(
                    select(Vehicle)
                    .where(Vehicle.is_available.is_(True))
                    .order_by(desc(Vehicle.created_at))
                    .limit(5)
                )
            ).scalars().all()
        total_v = (await db.execute(select(func.count(Vehicle.id)).where(Vehicle.is_available.is_(True)))).scalar_one() or 0
        lines.append(f"- Available vehicles on ROVANTA right now: {total_v}")
        cat_count_rows = (
            await db.execute(
                select(Vehicle.category, func.count(Vehicle.id))
                .where(Vehicle.is_available.is_(True))
                .group_by(Vehicle.category)
                .order_by(desc(func.count(Vehicle.id)))
            )
        ).all()
        if cat_count_rows:
            lines.append(
                "- Live inventory by category: "
                + ", ".join(f"{cat}: {cnt}" for cat, cnt in cat_count_rows)
            )
        for v in vehicles[:5]:
            lines.append(
                f"  * {v.title} ({v.category}, {v.city}) — TZS {int(v.daily_rate_tzs):,}/day · {v.transmission}, {v.seats} seats"
            )
        vehicle_intent_words = (
            "car", "vehicle", "rent", "suv", "truck", "bike", "boat", "gari", "kodi", "price", "bei",
            "motorcycle", "motorbike", "motorycle", "pikipiki", "bodaboda", "boda", "scooter", "bicycle",
            "baiskeli", "bajaji", "tuk", "tractor", "trekta", "lorry", "lori", "van", "bus", "plane",
            "ndege", "helicopter", "jet", "yacht", "speedboat", "find", "tafuta", "nahitaji",
        )
        if matched_categories or any(w in q for w in vehicle_intent_words):
            href = (
                f"/explore?category={quote(matched_categories[0])}"
                if matched_categories
                else ("/renter" if current_user else "/#fleet")
            )
            quick_links.append({"label": "Browse Vehicles", "href": href})
    except Exception:
        pass

    # 2. Live Approved & Available Pro Drivers (PUBLIC info ONLY — never PII!)
    if any(w in q for w in ("driver", "dereva", "chauffeur", "hire", "pickup", "trip", "safari")):
        try:
            drivers = (
                await db.execute(
                    select(DriverProfile)
                    .where(
                        DriverProfile.application_status == "APPROVED",
                        DriverProfile.is_available.is_(True),
                    )
                    .order_by(desc(DriverProfile.rating_avg))
                    .limit(5)
                )
            ).scalars().all()
            lines.append(f"- Approved & available Pro Drivers right now: {len(drivers)}")
            for d in drivers:
                cats = ", ".join(d.licence_categories or ["B"])
                lines.append(
                    f"  * {d.display_name} ({d.base_city}) — {d.years_experience} yrs exp · Classes: {cats} · {d.transmission_capability} · Rating {d.rating_avg:.1f}/5 ({d.completed_bookings_count} trips)"
                )
            quick_links.append({"label": "Hire a Pro Driver", "href": "/hire-driver"})
        except Exception:
            pass

    # 3. Signed-in User Personal Context (strictly scoped to current_user.id)
    if current_user is not None:
        role_label = (
            "Platform Admin"
            if current_user.is_admin
            else "Fleet Owner"
            if current_user.account_type == "business"
            else "Professional Driver"
            if current_user.account_type == "driver"
            else "Customer / Renter"
        )
        lines.append(
            f"- Signed-in user: {current_user.full_name} (Role: {role_label}, City: {current_user.city}, KYC Status: {current_user.verification_status})"
        )

        # User's KYC document statuses (NO raw document numbers!)
        try:
            my_docs = (
                await db.execute(
                    select(VerificationDocument)
                    .where(VerificationDocument.user_id == current_user.id)
                    .order_by(desc(VerificationDocument.updated_at))
                    .limit(6)
                )
            ).scalars().all()
            if my_docs:
                doc_summary = ", ".join(f"{d.doc_type.upper()}: {d.status}" for d in my_docs)
                lines.append(f"- User's submitted verification documents: {doc_summary}")
            if any(w in q for w in ("nida", "kyc", "verify", "licence", "leseni", "uthibitisho", "pdpc")):
                portal = (
                    "/owner"
                    if current_user.account_type == "business"
                    else "/driver"
                    if current_user.account_type == "driver"
                    else "/renter"
                )
                quick_links.append({"label": "Open Verification Settings", "href": f"{portal}?tab=settings"})
        except Exception:
            pass

        # User's recent vehicle rental bookings
        try:
            b_stmt = (
                select(Booking)
                .where(
                    Booking.owner_id == current_user.id
                    if current_user.account_type == "business"
                    else Booking.renter_id == current_user.id
                )
                .order_by(desc(Booking.created_at))
                .limit(4)
            )
            my_bookings = (await db.execute(b_stmt)).scalars().all()
            if my_bookings:
                lines.append(f"- User's recent vehicle bookings ({len(my_bookings)} shown):")
                for b in my_bookings:
                    lines.append(
                        f"  * {b.booking_ref}: {b.start_date} to {b.end_date} · Status: {b.status} · Payment: {b.payment_status} · Total TZS {int(b.total_amount_tzs):,}"
                    )
        except Exception:
            pass

        # Driver bookings if relevant
        if current_user.account_type == "driver":
            try:
                drv = (
                    await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id))
                ).scalar_one_or_none()
                if drv:
                    lines.append(
                        f"- Driver profile status: {drv.application_status}, Available: {drv.is_available}, Completed trips: {drv.completed_bookings_count}"
                    )
                    d_trips = (
                        await db.execute(
                            select(DriverBooking)
                            .where(DriverBooking.driver_profile_id == drv.id)
                            .order_by(desc(DriverBooking.created_at))
                            .limit(3)
                        )
                    ).scalars().all()
                    for dt in d_trips:
                        lines.append(
                            f"  * Driver trip {dt.booking_ref}: {dt.status} · TZS {int(dt.estimated_total_tzs):,}"
                        )
            except Exception:
                pass

        # Admin KPIs snapshot
        if current_user.is_admin:
            try:
                u_cnt = (await db.execute(select(func.count(User.id)))).scalar_one() or 0
                b_cnt = (await db.execute(select(func.count(Booking.id)))).scalar_one() or 0
                pend_kyc = (
                    await db.execute(
                        select(func.count(VerificationDocument.id)).where(
                            VerificationDocument.status.in_(["PENDING_REVIEW", "UNDER_REVIEW"])
                        )
                    )
                ).scalar_one() or 0
                lines.append(
                    f"- Admin Platform Summary: {u_cnt} total users, {b_cnt} vehicle bookings, {pend_kyc} KYC documents awaiting review."
                )
            except Exception:
                pass
    else:
        lines.append("- Visitor is not signed in yet (public mode — encourage signing in at /auth to book or hire).")
        if any(w in q for w in ("book", "hire", "login", "sign", "register", "account", "jisajili", "ingia")):
            quick_links.append({"label": "Sign In / Sign Up", "href": "/auth"})

    # Deduplicate quick links
    seen_hrefs: set[str] = set()
    dedup_links: list[dict[str, str]] = []
    for lk in quick_links:
        if lk["href"] not in seen_hrefs:
            seen_hrefs.add(lk["href"])
            dedup_links.append(lk)

    return "\n".join(lines), dedup_links[:3]
