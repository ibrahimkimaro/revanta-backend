"""
MyRydeLink Intelligent Agent Database Tools + Declarative A2UI (a2ui.org) Surface Builders.

Every tool:
- Queries live PostgreSQL directly (strictly scoped to current_user.id for personal data; never leaks PII).
- Returns (llm_summary_dict, a2ui_messages) where a2ui_messages follow the declarative A2UI protocol:
  createSurface -> updateComponents -> updateDataModel.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from sqlalchemy import case, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Booking,
    DriverBooking,
    DriverProfile,
    OwnerPaymentProfile,
    SubscriptionPlan,
    User,
    Vehicle,
    VerificationDocument,
)
from app.services.routing_service import calculate_route, coords_for_city, haversine_km, search_locations
from app.services.vehicle_categories import get_vehicle_categories, match_vehicle_categories

_SEARCH_STOP = {
    "the", "and", "for", "with", "that", "this", "from", "have", "near", "around", "please",
    "need", "find", "show", "looking", "look", "want", "search", "available", "vehicle", "vehicles",
    "rent", "rental", "hire", "book", "any", "some", "good", "best", "cheap", "affordable",
    "i", "me", "my", "we", "you", "your", "a", "an", "in", "on", "of", "to", "for", "at", "by",
    "tafadhali", "nahitaji", "tafuta", "katika", "kwa", "na", "ya", "wa", "za",
}


def _search_tokens(text: str) -> list[str]:
    return list(
        dict.fromkeys(
            w for w in re.findall(r"[a-z0-9]{3,}", (text or "").lower()) if w not in _SEARCH_STOP
        )
    )


def _portal_hire_driver_href(current_user: User | None) -> str:
    if current_user is None:
        return "/hire-driver"
    if current_user.account_type == "driver":
        return "/driver?tab=hire_driver"
    return "/renter?tab=hire_driver"


def _portal_vehicle_href(slug: str | None, current_user: User | None) -> str:
    if current_user is not None:
        return f"/renter/vehicles/{slug}" if slug else "/renter?tab=discover"
    return f"/cars/{slug}" if slug else "/#fleet"


def _a2ui_surface(surface_id: str, components: list[dict[str, Any]], data_model: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Build standard A2UI declarative message bundle (createSurface + updateComponents + updateDataModel)."""
    msgs: list[dict[str, Any]] = [
        {
            "type": "createSurface",
            "surfaceId": surface_id,
            "catalogId": "rovanta.a2ui.v1",
        },
        {
            "type": "updateComponents",
            "surfaceId": surface_id,
            "components": components,
        },
    ]
    if data_model is not None:
        msgs.append(
            {
                "type": "updateDataModel",
                "surfaceId": surface_id,
                "data": data_model,
            }
        )
    return msgs


# OpenAI-compatible Tool Schemas (works natively with Google Gemini, Ollama Qwen, and Hugging Face)
AGENT_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_vehicles",
            "description": "Search live available vehicles in MyRydeLink's PostgreSQL database by keyword, category (SUV, Sedan, Motorcycle/Bodaboda, Bajaji/Tuk-Tuk, Scooter, Bicycle, Truck, Van, Tractor, Boat, Jet, Helicopter), Tanzanian city/region, or max daily price in TZS. Vehicle category is the primary search/filter signal; it searches all fields but prioritizes category matches and tolerates English/Kiswahili aliases and minor spelling mistakes (e.g. 'motorycle' -> Motorcycle). Automatically renders visual A2UI Vehicle Cards.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search keyword in English or Kiswahili (e.g. pikipiki, Prado, SUV, boat)."},
                    "category": {"type": "string", "description": "Vehicle category filter (e.g. SUV, Sedan, Motorcycle, Truck, Boat, Luxury)."},
                    "city": {"type": "string", "description": "Tanzanian city or region (e.g. Dar es Salaam, Arusha, Zanzibar, Mwanza, Dodoma)."},
                    "max_price_tzs": {"type": "integer", "description": "Optional maximum daily price in TZS."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_drivers",
            "description": "Search live approved and available Professional Drivers in MyRydeLink's database by city, transmission capability (manual/automatic/both), or driving licence category. Returns public profile info ONLY (never NIDA/licence/address) and renders visual A2UI Driver Cards.",
            "parameters": {
                "type": "object",
                "properties": {
                    "city": {"type": "string", "description": "City or region in Tanzania (e.g. Dar es Salaam, Arusha)."},
                    "transmission": {"type": "string", "description": "Optional transmission: manual, automatic, or both."},
                    "licence_category": {"type": "string", "description": "Optional driving licence class (e.g. B, C1, D)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_pricing_plans",
            "description": "Fetch live MyRydeLink subscription plans and pricing in TZS from the database and render visual A2UI Pricing Plan Cards.",
            "parameters": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "description": "Optional target role filter: owner, fleet, or driver."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_my_bookings",
            "description": "Fetch the currently signed-in user's own vehicle rental bookings and professional driver bookings from the database, rendering A2UI Booking Cards.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_my_verification_status",
            "description": "Fetch the currently signed-in user's KYC / NIDA / Driving Licence verification status (masked numbers only) and render an A2UI Status Card.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_my_full_profile",
            "description": "Read the signed-in user's full account profile, phone, email, city, business name, TIN, emergency contact, enabled roles, payment profile, and verification status. Automatically asks for user permission via an A2UI PermissionCard if sensitive access has not yet been granted.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_nearby_drivers",
            "description": "Find approved available Professional Drivers near a Tanzanian city or GPS location with real road distance and ETA in minutes, rendering A2UI Driver Cards.",
            "parameters": {
                "type": "object",
                "properties": {
                    "location": {"type": "string", "description": "Place or city name in Tanzania (e.g. Masaki, JNIA Airport, Arusha, Dodoma)."},
                    "radius_km": {"type": "number", "description": "Search radius in km (default 35)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calculate_route_eta",
            "description": "Calculate real driving route distance (km) and estimated travel duration (minutes) between two places in Tanzania using GraphHopper / OpenStreetMap routing and render an A2UI RouteCard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "origin": {"type": "string", "description": "Starting place or city in Tanzania (e.g. JNIA Airport, Dar es Salaam)."},
                    "destination": {"type": "string", "description": "Destination place or city in Tanzania (e.g. Masaki, Arusha, Bagamoyo)."},
                },
                "required": ["origin", "destination"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_marketplace_summary",
            "description": "Get live counts of available vehicles grouped by category and city plus approved Pro Drivers across Tanzania so you know exact live inventory.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]


def _has_sensitive_consent(user: User | None) -> bool:
    if not user:
        return False
    prefs = user.preferences if isinstance(user.preferences, dict) else {}
    return bool(prefs.get("ai_sensitive_access"))


def _permission_required_response(surf_id: str, scope_label: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    components = [
        {
            "id": "perm_card",
            "component": "PermissionCard",
            "props": {
                "title": "Permission Required for Sensitive Account Details",
                "description": f"MyRydeLink AI needs your permission before reading your private {scope_label}. You can revoke access anytime.",
                "scope": scope_label,
                "allowLabel": "Allow AI Access",
                "denyLabel": "Keep Private",
            },
        }
    ]
    return (
        {
            "permission_required": True,
            "scope": scope_label,
            "instruction": "Politely ask the user to tap 'Allow AI Access' on the permission card below so you can view their private account details.",
            "ui_rendered": True,
        },
        _a2ui_surface(surf_id, components),
    )


async def execute_agent_tool(
    name: str,
    arguments: dict[str, Any],
    db: AsyncSession,
    current_user: User | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Execute a MyRydeLink DB tool safely and return (llm_result_dict, a2ui_messages)."""
    args = arguments if isinstance(arguments, dict) else {}
    surf_id = f"surf_{name}_{uuid.uuid4().hex[:8]}"

    if name == "search_vehicles":
        q_raw = str(args.get("query") or "").strip()
        cat_raw = str(args.get("category") or "").strip()
        city_raw = str(args.get("city") or "").strip()
        max_price = args.get("max_price_tzs")

        stmt = select(Vehicle).where(Vehicle.is_available.is_(True))
        if city_raw:
            stmt = stmt.where(Vehicle.city.ilike(f"%{city_raw}%"))
        if max_price and isinstance(max_price, (int, float)) and max_price > 0:
            stmt = stmt.where(Vehicle.daily_rate_tzs <= int(max_price))

        categories = await get_vehicle_categories(db)
        matched_categories = match_vehicle_categories(q_raw, categories)
        if not matched_categories and cat_raw:
            matched_categories = match_vehicle_categories(cat_raw, categories)
        tokens = _search_tokens(f"{q_raw} {cat_raw}")
        if matched_categories:
            conds: list[Any] = [Vehicle.category.in_(matched_categories)]
            for term in [q_raw, cat_raw, *tokens]:
                term = term.strip()
                if len(term) < 2:
                    continue
                pattern = f"%{term}%"
                conds.extend(
                    [
                        Vehicle.title.ilike(pattern),
                        Vehicle.category.ilike(pattern),
                        Vehicle.make.ilike(pattern),
                        Vehicle.model.ilike(pattern),
                        Vehicle.city.ilike(pattern),
                    ]
                )
            stmt = stmt.where(or_(*conds))
        elif q_raw:
            conds = []
            for term in [q_raw, *tokens]:
                term = term.strip()
                if len(term) < 2:
                    continue
                pattern = f"%{term}%"
                conds.extend(
                    [
                        Vehicle.title.ilike(pattern),
                        Vehicle.category.ilike(pattern),
                        Vehicle.make.ilike(pattern),
                        Vehicle.model.ilike(pattern),
                        Vehicle.city.ilike(pattern),
                    ]
                )
            if conds:
                stmt = stmt.where(or_(*conds))

        if matched_categories:
            stmt = stmt.order_by(
                case((Vehicle.category.in_(matched_categories), 0), else_=1),
                desc(Vehicle.created_at),
            )
        else:
            stmt = stmt.order_by(desc(Vehicle.created_at))
        rows = (await db.execute(stmt.limit(6))).scalars().all()

        if rows:
            cards = []
            summary_items = []
            for v in rows:
                img = v.image_url or (v.gallery_urls[0] if isinstance(v.gallery_urls, list) and v.gallery_urls else None) or "/images/car-prado.jpg"
                cards.append(
                    {
                        "id": f"veh_{v.id}",
                        "component": "VehicleCard",
                        "props": {
                            "id": str(v.id),
                            "slug": v.slug,
                            "title": v.title,
                            "category": v.category,
                            "city": v.city,
                            "dailyPriceTzs": int(v.daily_rate_tzs),
                            "transmission": v.transmission,
                            "seats": v.seats,
                            "fuelType": v.fuel_type,
                            "verified": bool(v.is_verified),
                            "imageUrl": img,
                            "actionHref": _portal_vehicle_href(v.slug, current_user),
                            "actionLabel": "View & Book",
                        },
                    }
                )
                summary_items.append(
                    {
                        "title": v.title,
                        "category": v.category,
                        "city": v.city,
                        "daily_price_tzs": int(v.daily_rate_tzs),
                        "transmission": v.transmission,
                        "seats": v.seats,
                    }
                )
            components = [
                {
                    "id": "hdr",
                    "component": "SectionHeader",
                    "props": {
                        "title": f"Available Vehicles ({len(rows)})",
                        "subtitle": city_raw
                        or (", ".join(matched_categories) if matched_categories else "")
                        or cat_raw
                        or q_raw
                        or "Live MyRydeLink Fleet",
                    },
                },
                *cards,
            ]
            return (
                {
                    "found": len(rows),
                    "matched_categories": matched_categories,
                    "vehicles": summary_items,
                    "ui_rendered": True,
                },
                _a2ui_surface(surf_id, components, {"count": len(rows)}),
            )

        # No exact match: fetch live available categories & cities so UI gives helpful 1-click chips!
        avail_cats = (
            await db.execute(
                select(Vehicle.category, func.count(Vehicle.id))
                .where(Vehicle.is_available.is_(True))
                .group_by(Vehicle.category)
                .order_by(desc(func.count(Vehicle.id)))
                .limit(6)
            )
        ).all()
        avail_cities = (
            await db.execute(
                select(Vehicle.city, func.count(Vehicle.id))
                .where(Vehicle.is_available.is_(True))
                .group_by(Vehicle.city)
                .order_by(desc(func.count(Vehicle.id)))
                .limit(6)
            )
        ).all()

        chips = [
            {"label": f"{c} ({cnt})", "prompt": f"Show available {c} vehicles"}
            for c, cnt in avail_cats
        ]
        city_chips = [
            {"label": f"{ct} ({cnt})", "prompt": f"Show available vehicles in {ct}"}
            for ct, cnt in avail_cities
        ]
        components = [
            {
                "id": "empty_banner",
                "component": "StatusBanner",
                "props": {
                    "tone": "info",
                    "title": f"No live listings found for '{q_raw or cat_raw or city_raw}' yet",
                    "description": "MyRydeLink supports all vehicle types across Tanzania. Tap an available category or city below to view live vehicles right now, or list your own!",
                    "actionLabel": "Browse Full Marketplace",
                    "actionHref": "/renter" if current_user else "/#fleet",
                },
            },
        ]
        if chips or city_chips:
            components.append(
                {
                    "id": "suggest_chips",
                    "component": "ChipGroup",
                    "props": {
                        "title": "Available Right Now",
                        "chips": (chips + city_chips)[:8],
                    },
                }
            )
        return (
            {
                "found": 0,
                "matched_categories": matched_categories,
                "query_interpreted_as": ", ".join(matched_categories) if matched_categories else (q_raw or cat_raw),
                "available_categories": [{c: cnt} for c, cnt in avail_cats],
                "available_cities": [{ct: cnt} for ct, cnt in avail_cities],
                "ui_rendered": True,
            },
            _a2ui_surface(surf_id, components),
        )

    if name == "search_drivers":
        city_raw = str(args.get("city") or "").strip()
        trans_raw = str(args.get("transmission") or "").strip().lower()
        lic_raw = str(args.get("licence_category") or "").strip().upper()

        stmt = select(DriverProfile).where(
            DriverProfile.application_status == "APPROVED",
            DriverProfile.is_available.is_(True),
        )
        if city_raw:
            stmt = stmt.where(DriverProfile.base_city.ilike(f"%{city_raw}%"))
        if trans_raw in ("manual", "automatic", "both"):
            stmt = stmt.where(
                or_(
                    DriverProfile.transmission_capability == trans_raw,
                    DriverProfile.transmission_capability == "both",
                )
            )
        rows = (await db.execute(stmt.order_by(desc(DriverProfile.rating_avg)).limit(5))).scalars().all()
        if lic_raw:
            rows = [d for d in rows if lic_raw in (d.licence_categories or [])]

        if rows:
            cards = []
            summary_items = []
            for d in rows:
                cards.append(
                    {
                        "id": f"drv_{d.id}",
                        "component": "DriverCard",
                        "props": {
                            "id": str(d.id),
                            "name": d.display_name,
                            "city": d.base_city,
                            "yearsExperience": d.years_experience,
                            "rating": round(float(d.rating_avg or 5.0), 1),
                            "completedTrips": int(d.completed_bookings_count or 0),
                            "transmission": d.transmission_capability,
                            "licenceCategories": d.licence_categories or ["B"],
                            "languages": d.languages or ["English", "Swahili"],
                            "actionHref": _portal_hire_driver_href(current_user),
                            "actionLabel": "Hire Driver",
                        },
                    }
                )
                summary_items.append(
                    {
                        "name": d.display_name,
                        "city": d.base_city,
                        "years_experience": d.years_experience,
                        "rating": round(float(d.rating_avg or 5.0), 1),
                        "transmission": d.transmission_capability,
                        "licence_categories": d.licence_categories or ["B"],
                    }
                )
            components = [
                {
                    "id": "hdr_drv",
                    "component": "SectionHeader",
                    "props": {
                        "title": f"Verified Pro Drivers ({len(rows)})",
                        "subtitle": city_raw or "Ready to drive your vehicle",
                    },
                },
                *cards,
            ]
            return (
                {"found": len(rows), "drivers": summary_items, "ui_rendered": True},
                _a2ui_surface(surf_id, components),
            )

        components = [
            {
                "id": "no_drv",
                "component": "StatusBanner",
                "props": {
                    "tone": "info",
                    "title": "No available Pro Drivers matched that filter right now",
                    "description": "Open Hire a Driver to request automatic matching across Tanzania or schedule a future pickup.",
                    "actionLabel": "Open Hire a Driver",
                    "actionHref": _portal_hire_driver_href(current_user),
                },
            }
        ]
        return ({"found": 0, "drivers": [], "ui_rendered": True}, _a2ui_surface(surf_id, components))

    if name == "get_pricing_plans":
        role_raw = str(args.get("role") or "").strip().lower()
        stmt = select(SubscriptionPlan).where(SubscriptionPlan.is_active.is_(True)).order_by(SubscriptionPlan.monthly_price_tzs)
        if role_raw:
            stmt = stmt.where(SubscriptionPlan.target_role.ilike(f"%{role_raw}%"))
        plans = (await db.execute(stmt.limit(6))).scalars().all()

        cards = []
        summary_items = []
        for p in plans:
            highlights = (p.features or {}).get("highlights", []) if isinstance(p.features, dict) else []
            cards.append(
                {
                    "id": f"plan_{p.id}",
                    "component": "PricingPlanCard",
                    "props": {
                        "name": p.name,
                        "targetRole": p.target_role,
                        "monthlyPriceTzs": int(p.monthly_price_tzs),
                        "annualPriceTzs": int(p.annual_price_tzs),
                        "highlights": highlights[:3],
                        "actionHref": "/#pricing",
                        "actionLabel": "View Plan",
                    },
                }
            )
            summary_items.append(
                {
                    "name": p.name,
                    "role": p.target_role,
                    "monthly_tzs": int(p.monthly_price_tzs),
                    "annual_tzs": int(p.annual_price_tzs),
                }
            )
        components = [
            {
                "id": "hdr_plans",
                "component": "SectionHeader",
                "props": {"title": "MyRydeLink Subscription Plans", "subtitle": "Basic marketplace access is always free"},
            },
            *cards,
        ]
        return (
            {"plans": summary_items, "ui_rendered": True},
            _a2ui_surface(surf_id, components),
        )

    if name == "get_my_full_profile":
        if not current_user:
            components = [
                {
                    "id": "prof_login",
                    "component": "StatusBanner",
                    "props": {
                        "tone": "warning",
                        "title": "Sign in to view your profile",
                        "description": "Sign in to your MyRydeLink account so I can access your profile details with your permission.",
                        "actionLabel": "Sign In",
                        "actionHref": "/auth",
                    },
                }
            ]
            return ({"signed_in": False, "ui_rendered": True}, _a2ui_surface(surf_id, components))
        if not _has_sensitive_consent(current_user):
            return _permission_required_response(surf_id, "profile, contact details, payment profile & verification status")

        pay_prof = (
            await db.execute(select(OwnerPaymentProfile).where(OwnerPaymentProfile.owner_id == current_user.id))
        ).scalar_one_or_none()
        portal = (
            "/admin"
            if current_user.is_admin
            else "/owner"
            if current_user.account_type == "business"
            else "/driver"
            if current_user.account_type == "driver"
            else "/renter"
        )
        profile_data = {
            "full_name": current_user.full_name,
            "email": current_user.email,
            "phone": current_user.phone or "Not set",
            "city": current_user.city,
            "account_type": current_user.account_type,
            "enabled_roles": current_user.enabled_roles or [current_user.account_type],
            "verification_status": current_user.verification_status,
            "business_name": current_user.business_name,
            "tin_number": current_user.tin_number,
            "emergency_contact_name": current_user.emergency_contact_name,
            "emergency_contact_phone": current_user.emergency_contact_phone,
            "payment_profile": (
                {
                    "provider": pay_prof.mobile_money_provider,
                    "account_holder": pay_prof.account_holder_name,
                    "default_method": pay_prof.default_payment_method,
                }
                if pay_prof
                else None
            ),
        }
        components = [
            {
                "id": "my_prof",
                "component": "StatusBanner",
                "props": {
                    "tone": "success" if current_user.verification_status == "VERIFIED" else "info",
                    "title": f"{current_user.full_name} · {current_user.verification_status.replace('_', ' ')}",
                    "description": f"{current_user.email} · {current_user.phone or 'No phone'} · {current_user.city}",
                    "actionLabel": "Manage Profile in Settings",
                    "actionHref": f"{portal}?tab=settings",
                },
            }
        ]
        return ({"profile": profile_data, "ui_rendered": True}, _a2ui_surface(surf_id, components))

    if name == "find_nearby_drivers":
        loc_q = str(args.get("location") or "").strip()
        radius_km = float(args.get("radius_km") or 35.0)
        lat, lng = coords_for_city(loc_q)
        if loc_q:
            hits = await search_locations(loc_q, limit=1)
            if hits:
                lat, lng = float(hits[0]["lat"]), float(hits[0]["lng"])

        drivers = (
            await db.execute(
                select(DriverProfile)
                .where(DriverProfile.application_status == "APPROVED", DriverProfile.is_available.is_(True))
                .order_by(desc(DriverProfile.rating_avg))
                .limit(20)
            )
        ).scalars().all()
        nearby = []
        for d in drivers:
            d_lat = d.current_lat if d.current_lat is not None else coords_for_city(d.base_city)[0]
            d_lng = d.current_lng if d.current_lng is not None else coords_for_city(d.base_city)[1]
            dist = round(haversine_km(lat, lng, float(d_lat), float(d_lng)) * 1.25, 1)
            if dist <= radius_km:
                eta = max(4, int(round((dist / 32.0) * 60.0)))
                nearby.append((dist, eta, d))
        nearby.sort(key=lambda x: x[0])

        if nearby:
            cards = [
                {
                    "id": f"ndrv_{d.id}",
                    "component": "DriverCard",
                    "props": {
                        "id": str(d.id),
                        "name": d.display_name,
                        "city": f"{d.base_city} · {dist} km (~{eta} min)",
                        "yearsExperience": d.years_experience,
                        "rating": round(float(d.rating_avg or 5.0), 1),
                        "completedTrips": int(d.completed_bookings_count or 0),
                        "transmission": d.transmission_capability,
                        "licenceCategories": d.licence_categories or ["B"],
                        "actionHref": "/hire-driver",
                        "actionLabel": "Hire Driver",
                    },
                }
                for dist, eta, d in nearby[:5]
            ]
            components = [
                {
                    "id": "hdr_ndrv",
                    "component": "SectionHeader",
                    "props": {"title": f"Nearby Pro Drivers ({len(nearby)})", "subtitle": loc_q or "Dar es Salaam"},
                },
                *cards,
            ]
            return (
                {
                    "found": len(nearby),
                    "drivers": [{"name": d.display_name, "distance_km": dist, "eta_min": eta} for dist, eta, d in nearby[:5]],
                    "ui_rendered": True,
                },
                _a2ui_surface(surf_id, components),
            )
        return ({"found": 0, "drivers": [], "ui_rendered": True}, _a2ui_surface(surf_id, [
            {
                "id": "no_ndrv",
                "component": "StatusBanner",
                "props": {
                    "tone": "info",
                    "title": f"No Pro Drivers found within {int(radius_km)} km of {loc_q or 'your location'}",
                    "description": "Open Hire a Driver to request automatic driver matching or schedule a trip.",
                    "actionLabel": "Open Hire a Driver",
                    "actionHref": _portal_hire_driver_href(current_user),
                },
            }
        ]))

    if name == "calculate_route_eta":
        orig_q = str(args.get("origin") or "Dar es Salaam").strip()
        dest_q = str(args.get("destination") or "Masaki").strip()
        orig_hits = await search_locations(orig_q, limit=1)
        dest_hits = await search_locations(dest_q, limit=1)
        o_lat, o_lng = (float(orig_hits[0]["lat"]), float(orig_hits[0]["lng"])) if orig_hits else coords_for_city(orig_q)
        d_lat, d_lng = (float(dest_hits[0]["lat"]), float(dest_hits[0]["lng"])) if dest_hits else coords_for_city(dest_q)
        route = await calculate_route([(o_lat, o_lng), (d_lat, d_lng)])
        components = [
            {
                "id": "route_card",
                "component": "RouteCard",
                "props": {
                    "origin": orig_hits[0]["name"] if orig_hits else orig_q,
                    "destination": dest_hits[0]["name"] if dest_hits else dest_q,
                    "distanceKm": route["distance_km"],
                    "durationMin": route["duration_min"],
                    "provider": route["provider"],
                    "actionLabel": "Open on Map / Hire Driver",
                    "actionHref": _portal_hire_driver_href(current_user),
                },
            }
        ]
        return (
            {
                "origin": orig_q,
                "destination": dest_q,
                "distance_km": route["distance_km"],
                "duration_min": route["duration_min"],
                "ui_rendered": True,
            },
            _a2ui_surface(surf_id, components),
        )

    if name == "get_my_bookings":
        if not current_user:
            components = [
                {
                    "id": "auth_needed",
                    "component": "StatusBanner",
                    "props": {
                        "tone": "warning",
                        "title": "Sign in to view your bookings",
                        "description": "Your rental bookings, agreements, and receipts are private to your account.",
                        "actionLabel": "Sign In / Sign Up",
                        "actionHref": "/auth",
                    },
                }
            ]
            return ({"signed_in": False, "ui_rendered": True}, _a2ui_surface(surf_id, components))
        if not _has_sensitive_consent(current_user):
            return _permission_required_response(surf_id, "bookings, payment statuses & trip history")

        b_rows = (
            await db.execute(
                select(Booking)
                .where(
                    Booking.owner_id == current_user.id
                    if current_user.account_type == "business"
                    else Booking.renter_id == current_user.id
                )
                .order_by(desc(Booking.created_at))
                .limit(5)
            )
        ).scalars().all()
        portal = "/owner" if current_user.account_type == "business" else "/renter"
        cards = [
            {
                "id": f"bk_{b.id}",
                "component": "BookingCard",
                "props": {
                    "ref": b.booking_ref,
                    "dates": f"{b.start_date} → {b.end_date}",
                    "status": b.status,
                    "paymentStatus": b.payment_status,
                    "totalTzs": int(b.total_amount_tzs),
                    "actionHref": f"{portal}?tab=bookings",
                    "actionLabel": "Open Booking",
                },
            }
            for b in b_rows
        ]
        if not cards:
            cards = [
                {
                    "id": "no_bk",
                    "component": "StatusBanner",
                    "props": {
                        "tone": "info",
                        "title": "No bookings yet",
                        "description": "You haven't created or received any bookings yet.",
                        "actionLabel": "Browse Vehicles",
                        "actionHref": portal,
                    },
                }
            ]
        return (
            {"count": len(b_rows), "bookings": [{"ref": b.booking_ref, "status": b.status, "payment": b.payment_status} for b in b_rows], "ui_rendered": True},
            _a2ui_surface(surf_id, cards),
        )

    if name == "get_my_verification_status":
        if not current_user:
            components = [
                {
                    "id": "kyc_login",
                    "component": "StatusBanner",
                    "props": {
                        "tone": "info",
                        "title": "Verify with Official NIDA Format",
                        "description": "Sign in and submit your NIDA (YYYYMMDD-XXXXX-XXXXX-XX) in Settings. All documents are encrypted under Tanzania PDPC 2022.",
                        "actionLabel": "Sign In to Verify",
                        "actionHref": "/auth",
                    },
                }
            ]
            return ({"signed_in": False, "ui_rendered": True}, _a2ui_surface(surf_id, components))
        if not _has_sensitive_consent(current_user):
            return _permission_required_response(surf_id, "KYC / NIDA & Driving Licence verification status")

        docs = (
            await db.execute(
                select(VerificationDocument)
                .where(VerificationDocument.user_id == current_user.id)
                .order_by(desc(VerificationDocument.updated_at))
            )
        ).scalars().all()
        portal = (
            "/owner"
            if current_user.account_type == "business"
            else "/driver"
            if current_user.account_type == "driver"
            else "/renter"
        )
        doc_summary = ", ".join(f"{d.doc_type.upper()}: {d.status}" for d in docs) if docs else "No documents uploaded yet"
        tone = "success" if current_user.verification_status == "VERIFIED" else "warning"
        components = [
            {
                "id": "kyc_status",
                "component": "StatusBanner",
                "props": {
                    "tone": tone,
                    "title": f"Account Verification: {current_user.verification_status.replace('_', ' ')}",
                    "description": f"Documents: {doc_summary}. NIDA format: YYYYMMDD-XXXXX-XXXXX-XX (PDPC 2022 protected).",
                    "actionLabel": "Open Verification Settings",
                    "actionHref": f"{portal}?tab=settings",
                },
            }
        ]
        return (
            {"account_status": current_user.verification_status, "documents": doc_summary, "ui_rendered": True},
            _a2ui_surface(surf_id, components),
        )

    if name == "get_marketplace_summary":
        total_v = (await db.execute(select(func.count(Vehicle.id)).where(Vehicle.is_available.is_(True)))).scalar_one() or 0
        total_d = (
            await db.execute(
                select(func.count(DriverProfile.id)).where(
                    DriverProfile.application_status == "APPROVED",
                    DriverProfile.is_available.is_(True),
                )
            )
        ).scalar_one() or 0
        cats = (
            await db.execute(
                select(Vehicle.category, func.count(Vehicle.id))
                .where(Vehicle.is_available.is_(True))
                .group_by(Vehicle.category)
                .order_by(desc(func.count(Vehicle.id)))
                .limit(6)
            )
        ).all()
        cities = (
            await db.execute(
                select(Vehicle.city, func.count(Vehicle.id))
                .where(Vehicle.is_available.is_(True))
                .group_by(Vehicle.city)
                .order_by(desc(func.count(Vehicle.id)))
                .limit(6)
            )
        ).all()
        components = [
            {
                "id": "stats",
                "component": "StatRow",
                "props": {
                    "items": [
                        {"label": "Live Vehicles", "value": str(total_v)},
                        {"label": "Verified Drivers", "value": str(total_d)},
                        {"label": "Active Cities", "value": str(len(cities))},
                    ]
                },
            },
            {
                "id": "cat_chips",
                "component": "ChipGroup",
                "props": {
                    "title": "Explore Live Categories",
                    "chips": [{"label": f"{c} ({cnt})", "prompt": f"Show available {c} vehicles"} for c, cnt in cats],
                },
            },
        ]
        return (
            {
                "total_vehicles": total_v,
                "total_drivers": total_d,
                "categories": [{c: cnt} for c, cnt in cats],
                "cities": [{ct: cnt} for ct, cnt in cities],
                "ui_rendered": True,
            },
            _a2ui_surface(surf_id, components),
        )

    return ({"error": f"Unknown tool: {name}"}, [])
