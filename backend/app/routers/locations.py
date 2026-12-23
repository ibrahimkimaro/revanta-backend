"""
MyRydeLink Shared Locations, Routing (GraphHopper/OSM) & Authorized Live Tracking API (`/api/v1/...`).

Exposes:
- GET  /api/v1/locations/search
- POST /api/v1/routes/calculate
- POST /api/v1/routes/matrix
- GET  /api/v1/locations/nearby-drivers
- GET  /api/v1/locations/nearby-vehicles
- POST /api/v1/locations/share/{booking_id}
- GET  /api/v1/locations/live/{booking_id}
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user
from app.database import get_db, redis_client
from app.models import Booking, DriverBooking, DriverProfile, User, Vehicle
from app.services.routing_service import (
    calculate_matrix,
    calculate_route,
    coords_for_city,
    haversine_km,
    search_locations,
)

router = APIRouter(prefix="/api/v1", tags=["locations-routing"])


class CoordPoint(BaseModel):
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)


class RouteCalculateRequest(BaseModel):
    origin: CoordPoint
    destination: CoordPoint
    waypoints: list[CoordPoint] = Field(default_factory=list)


class RouteMatrixRequest(BaseModel):
    origins: list[CoordPoint] = Field(min_length=1, max_length=10)
    destinations: list[CoordPoint] = Field(min_length=1, max_length=10)


class LiveLocationSharePayload(BaseModel):
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)
    speed_kmh: float | None = Field(default=None, ge=0, le=260)
    heading: float | None = Field(default=None, ge=0, le=360)


@router.get("/locations/search")
async def api_search_locations(
    q: str = Query(default="", max_length=160),
    limit: int = Query(default=6, ge=1, le=15),
):
    results = await search_locations(q, limit=limit)
    return {"query": q, "results": results}


@router.post("/routes/calculate")
async def api_calculate_route(payload: RouteCalculateRequest):
    pts: list[tuple[float, float]] = [(payload.origin.lat, payload.origin.lng)]
    for wp in payload.waypoints[:5]:
        pts.append((wp.lat, wp.lng))
    pts.append((payload.destination.lat, payload.destination.lng))
    return await calculate_route(pts)


@router.post("/routes/matrix")
async def api_calculate_matrix(payload: RouteMatrixRequest):
    origins = [(p.lat, p.lng) for p in payload.origins]
    destinations = [(p.lat, p.lng) for p in payload.destinations]
    return await calculate_matrix(origins, destinations)


@router.get("/locations/nearby-drivers")
async def api_nearby_drivers(
    lat: float = Query(default=-6.7924, ge=-90, le=90),
    lng: float = Query(default=39.2083, ge=-180, le=180),
    radius_km: float = Query(default=35.0, ge=1.0, le=500.0),
    limit: int = Query(default=10, ge=1, le=30),
    db: AsyncSession = Depends(get_db),
):
    """Discover approved, available Professional Drivers sorted by distance & ETA (public profile only)."""
    drivers = (
        await db.execute(
            select(DriverProfile)
            .where(
                DriverProfile.application_status == "APPROVED",
                DriverProfile.is_available.is_(True),
            )
            .order_by(desc(DriverProfile.rating_avg))
            .limit(40)
        )
    ).scalars().all()

    items = []
    for d in drivers:
        d_lat = d.current_lat if d.current_lat is not None else coords_for_city(d.base_city)[0]
        d_lng = d.current_lng if d.current_lng is not None else coords_for_city(d.base_city)[1]
        dist = round(haversine_km(lat, lng, float(d_lat), float(d_lng)) * 1.25, 2)
        if dist <= radius_km:
            eta_min = max(4, int(round((dist / 32.0) * 60.0)))
            items.append(
                {
                    "id": str(d.id),
                    "display_name": d.display_name,
                    "base_city": d.base_city,
                    "lat": round(float(d_lat), 6),
                    "lng": round(float(d_lng), 6),
                    "distance_km": dist,
                    "eta_minutes": eta_min,
                    "rating_avg": round(float(d.rating_avg or 5.0), 2),
                    "years_experience": d.years_experience,
                    "transmission_capability": d.transmission_capability,
                    "licence_categories": d.licence_categories or ["B"],
                    "completed_bookings_count": d.completed_bookings_count,
                }
            )
    items.sort(key=lambda x: x["distance_km"])
    return {"center": {"lat": lat, "lng": lng}, "radius_km": radius_km, "drivers": items[:limit]}


@router.get("/locations/nearby-vehicles")
async def api_nearby_vehicles(
    lat: float = Query(default=-6.7924, ge=-90, le=90),
    lng: float = Query(default=39.2083, ge=-180, le=180),
    radius_km: float = Query(default=60.0, ge=1.0, le=1000.0),
    category: str | None = Query(default=None),
    limit: int = Query(default=12, ge=1, le=40),
    db: AsyncSession = Depends(get_db),
):
    """Discover available rental vehicles near pickup coordinates sorted by distance."""
    stmt = select(Vehicle).where(Vehicle.is_available.is_(True))
    if category and category.strip() and category.strip().lower() != "all":
        stmt = stmt.where(Vehicle.category.ilike(f"%{category.strip()}%"))
    vehicles = (await db.execute(stmt.order_by(desc(Vehicle.created_at)).limit(50))).scalars().all()

    items = []
    for idx, v in enumerate(vehicles):
        base_lat, base_lng = coords_for_city(v.city)
        # Small deterministic spread within city hub so markers don't stack on top of each other
        v_lat = round(base_lat + ((idx % 5) - 2) * 0.008, 6)
        v_lng = round(base_lng + (((idx // 5) % 5) - 2) * 0.008, 6)
        dist = round(haversine_km(lat, lng, v_lat, v_lng) * 1.25, 2)
        if dist <= radius_km:
            items.append(
                {
                    "id": str(v.id),
                    "slug": v.slug,
                    "title": v.title,
                    "category": v.category,
                    "city": v.city,
                    "daily_rate_tzs": int(v.daily_rate_tzs),
                    "transmission": v.transmission,
                    "seats": v.seats,
                    "is_verified": bool(v.is_verified),
                    "image_url": v.image_url,
                    "lat": v_lat,
                    "lng": v_lng,
                    "distance_km": dist,
                }
            )
    items.sort(key=lambda x: x["distance_km"])
    return {"center": {"lat": lat, "lng": lng}, "radius_km": radius_km, "vehicles": items[:limit]}


async def _verify_booking_location_participant(
    booking_id: UUID, current_user: User, db: AsyncSession
) -> tuple[str, DriverBooking | Booking]:
    """Ensure ONLY authorized participants (customer, owner, assigned driver, or admin) can share/read live GPS."""
    dbk = (await db.execute(select(DriverBooking).where(DriverBooking.id == booking_id))).scalar_one_or_none()
    if dbk:
        allowed = current_user.is_admin or dbk.customer_id == current_user.id
        if not allowed and dbk.driver_profile_id:
            drv = (await db.execute(select(DriverProfile).where(DriverProfile.id == dbk.driver_profile_id))).scalar_one_or_none()
            if drv and drv.user_id == current_user.id:
                allowed = True
        if not allowed:
            raise HTTPException(status_code=403, detail="Not authorized to access live location for this trip.")
        return "driver_booking", dbk

    bk = (await db.execute(select(Booking).where(Booking.id == booking_id))).scalar_one_or_none()
    if bk:
        if not (current_user.is_admin or bk.renter_id == current_user.id or bk.owner_id == current_user.id):
            raise HTTPException(status_code=403, detail="Not authorized to access live location for this booking.")
        return "vehicle_booking", bk

    raise HTTPException(status_code=404, detail="Booking not found.")


@router.post("/locations/share/{booking_id}")
async def api_share_live_location(
    booking_id: UUID,
    payload: LiveLocationSharePayload,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Push consent-based live GPS update for an active booking (authorized participants only)."""
    kind, obj = await _verify_booking_location_participant(booking_id, current_user, db)
    now_iso = datetime.now(timezone.utc).isoformat()
    record = {
        "booking_id": str(booking_id),
        "kind": kind,
        "shared_by_id": str(current_user.id),
        "shared_by_name": current_user.full_name,
        "lat": payload.lat,
        "lng": payload.lng,
        "speed_kmh": payload.speed_kmh,
        "heading": payload.heading,
        "updated_at": now_iso,
    }
    try:
        await redis_client.set(f"rovanta:live_loc:{booking_id}", json.dumps(record), ex=1800)
    except Exception:
        pass
    if kind == "driver_booking" and isinstance(obj, DriverBooking) and obj.driver_profile_id:
        drv = (await db.execute(select(DriverProfile).where(DriverProfile.id == obj.driver_profile_id))).scalar_one_or_none()
        if drv and drv.user_id == current_user.id:
            drv.current_lat = payload.lat
            drv.current_lng = payload.lng
            drv.last_location_at = datetime.now(timezone.utc)
            await db.commit()
    return {"ok": True, "location": record}


@router.get("/locations/live/{booking_id}")
async def api_get_live_location(
    booking_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Read live shared GPS coordinates for an active booking (authorized participants only)."""
    await _verify_booking_location_participant(booking_id, current_user, db)
    try:
        raw = await redis_client.get(f"rovanta:live_loc:{booking_id}")
        if raw:
            return {"active": True, "location": json.loads(raw)}
    except Exception:
        pass
    return {"active": False, "location": None}
