"""Direct, privacy-safe live PostgreSQL context builder for MyRydeLink AI (zero MCP overhead)."""

from __future__ import annotations

import math
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from urllib.parse import quote

from app.models import (
    Booking,
    CommissionRule,
    DriverBooking,
    DriverProfile,
    SubscriptionPlan,
    User,
    Vehicle,
    VerificationDocument,
)
from app.services.vehicle_categories import get_vehicle_categories, match_vehicle_categories

TANZANIA_CITY_COORDS: dict[str, tuple[float, float]] = {
    "dar es salaam": (-6.7924, 39.2083),
    "dar": (-6.7924, 39.2083),
    "arusha": (-3.3869, 36.6830),
    "zanzibar": (-6.1659, 39.2026),
    "dodoma": (-6.1630, 35.7516),
    "moshi": (-3.3500, 37.3400),
    "kilimanjaro": (-3.3500, 37.3400),
    "mwanza": (-2.5164, 32.9175),
    "mbeya": (-8.9094, 33.4608),
    "morogoro": (-6.8278, 37.6591),
    "tanga": (-5.0689, 39.0988),
    "iringa": (-7.7667, 35.7000),
    "kigoma": (-4.8769, 29.6267),
    "tabora": (-5.0162, 32.8266),
    "mtwara": (-10.2676, 40.1828),
}


def _haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))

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
    lines: list[str] = ["## Live MyRydeLink Snapshot"]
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
        lines.append(f"- Available vehicles on MyRydeLink right now: {total_v}")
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
                "/renter?tab=discover"
                if current_user
                else (f"/explore?category={quote(matched_categories[0])}" if matched_categories else "/#fleet")
            )
            quick_links.append({"label": "Browse Vehicles", "href": href})
    except Exception:
        pass

    # 2. Live Approved & Available Pro Drivers — Smart Nearby & Capability Matching (PUBLIC info ONLY — never PII!)
    if any(w in q for w in ("driver", "dereva", "chauffeur", "hire", "pickup", "trip", "safari", "karibu", "nearby", "manual", "automatic")):
        try:
            all_drivers = (
                await db.execute(
                    select(DriverProfile)
                    .where(
                        DriverProfile.application_status == "APPROVED",
                        DriverProfile.is_available.is_(True),
                    )
                    .order_by(desc(DriverProfile.rating_avg))
                    .limit(25)
                )
            ).scalars().all()

            ref_city = matched_city or ((current_user.city or "").lower() if current_user else None)
            ref_coords = TANZANIA_CITY_COORDS.get(ref_city or "")
            wants_manual = "manual" in q
            wants_auto = "automatic" in q or "auto" in q

            scored: list[tuple[float, float | None, DriverProfile]] = []
            for d in all_drivers:
                dist_km: float | None = None
                if ref_coords and d.current_lat is not None and d.current_lng is not None:
                    dist_km = _haversine_km(ref_coords[0], ref_coords[1], float(d.current_lat), float(d.current_lng))
                city_match = bool(
                    ref_city
                    and (
                        ref_city in (d.base_city or "").lower()
                        or any(ref_city in str(area).lower() for area in (d.service_areas or []))
                    )
                )
                trans = (d.transmission_capability or "BOTH").upper()
                trans_ok = True
                if wants_manual and trans not in ("MANUAL", "BOTH"):
                    trans_ok = False
                if wants_auto and trans not in ("AUTOMATIC", "BOTH"):
                    trans_ok = False

                score = float(d.rating_avg or 4.5) * 10.0 + min(int(d.years_experience or 0), 15)
                if city_match:
                    score += 40.0
                if dist_km is not None:
                    score += max(0.0, 35.0 - dist_km)
                if trans_ok:
                    score += 15.0
                scored.append((score, dist_km, d))

            scored.sort(key=lambda item: item[0], reverse=True)
            top_drivers = scored[:5]

            lines.append(
                f"- Approved & available Pro Drivers right now: {len(all_drivers)}"
                + (f" (ranked for {ref_city.title()})" if ref_city else "")
            )
            for _, dist_km, d in top_drivers:
                cats = ", ".join(d.licence_categories or ["B"])
                dist_txt = f" · ~{dist_km:.1f} km away (~{max(5, int(dist_km * 2.5))} min ETA)" if dist_km is not None else ""
                lines.append(
                    f"  * {d.display_name} ({d.base_city}{dist_txt}) — {d.years_experience} yrs exp · Classes: {cats} · {d.transmission_capability} · Rating {d.rating_avg:.1f}/5 ({d.completed_bookings_count} trips)"
                )
            hire_href = (
                "/driver?tab=hire_driver"
                if current_user and current_user.account_type == "driver"
                else ("/renter?tab=hire_driver" if current_user else "/hire-driver")
            )
            quick_links.append({"label": "Hire a Pro Driver", "href": hire_href})
        except Exception:
            pass

    # 2.5 Live Subscription Plans & Platform Commission Rates from DB
    if any(w in q for w in ("plan", "pricing", "subscription", "commission", "fee", "bei", "kifurushi", "gharama", "kamisheni", "earn", "money")):
        try:
            plans = (
                await db.execute(
                    select(SubscriptionPlan)
                    .where(SubscriptionPlan.is_active.is_(True))
                    .order_by(SubscriptionPlan.monthly_price_tzs.asc())
                    .limit(8)
                )
            ).scalars().all()
            if plans:
                lines.append("- Live Subscription Plans (TZS):")
                for pl in plans:
                    lines.append(
                        f"  * {pl.name} ({pl.target_role}): TZS {int(pl.monthly_price_tzs):,}/month or TZS {int(pl.annual_price_tzs):,}/year"
                    )
            rules = (
                await db.execute(
                    select(CommissionRule).where(CommissionRule.is_active.is_(True)).limit(6)
                )
            ).scalars().all()
            if rules:
                lines.append(
                    "- Live Commission Rules: "
                    + "; ".join(f"{r.service_type}: {float(r.percentage_rate):.1f}%" for r in rules)
                )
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
