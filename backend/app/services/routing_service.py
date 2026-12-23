"""
MyRydeLink Provider-Independent Location & Routing Service.

Current free stack:
- Geocoding / Search: OpenStreetMap Nominatim (Tanzania-biased) + local Tanzania hub index
- Routing & Matrix: GraphHopper Routing API (when GRAPHHOPPER_API_KEY / self-hosted URL is set)
  -> Free OSRM OpenStreetMap road routing fallback -> Road-adjusted Haversine offline fallback
- Future-ready for Google Maps / Routes API via MAP_PROVIDER adapter without changing callers.
"""

from __future__ import annotations

import math
from typing import Any

import httpx

from app.config import settings

TANZANIA_CITY_COORDS: dict[str, tuple[float, float]] = {
    "dar es salaam": (-6.7924, 39.2083),
    "masaki": (-6.7510, 39.2792),
    "oysterbay": (-6.7689, 39.2775),
    "kariakoo": (-6.8184, 39.2738),
    "jnia": (-6.8781, 39.2026),
    "arusha": (-3.3869, 36.6830),
    "zanzibar": (-6.1659, 39.2026),
    "stone town": (-6.1622, 39.1875),
    "dodoma": (-6.1630, 35.7516),
    "moshi": (-3.3349, 37.3404),
    "kilimanjaro": (-3.3349, 37.3404),
    "mwanza": (-2.5164, 32.9175),
    "mbeya": (-8.9094, 33.4608),
    "morogoro": (-6.8278, 37.6591),
    "tanga": (-5.0689, 39.0988),
    "iringa": (-7.7700, 35.6900),
    "kigoma": (-4.8769, 29.6267),
    "tabora": (-5.0162, 32.8266),
    "mtwara": (-10.2676, 40.1828),
    "bagamoyo": (-6.4422, 38.9042),
}

TANZANIA_LANDMARKS: list[dict[str, Any]] = [
    {"name": "Julius Nyerere International Airport (JNIA), Dar es Salaam", "city": "Dar es Salaam", "lat": -6.8781, "lng": 39.2026},
    {"name": "Masaki Peninsula / Slipway, Dar es Salaam", "city": "Dar es Salaam", "lat": -6.7510, "lng": 39.2792},
    {"name": "Oysterbay / Coco Beach, Dar es Salaam", "city": "Dar es Salaam", "lat": -6.7689, "lng": 39.2775},
    {"name": "Posta / Dar es Salaam CBD", "city": "Dar es Salaam", "lat": -6.8161, "lng": 39.2894},
    {"name": "Mlimani City Mall, Dar es Salaam", "city": "Dar es Salaam", "lat": -6.7745, "lng": 39.2194},
    {"name": "Kariakoo Market, Dar es Salaam", "city": "Dar es Salaam", "lat": -6.8184, "lng": 39.2738},
    {"name": "Arusha Clock Tower, Arusha", "city": "Arusha", "lat": -3.3696, "lng": 36.6889},
    {"name": "Kilimanjaro International Airport (JRO)", "city": "Kilimanjaro", "lat": -3.4294, "lng": 37.0745},
    {"name": "Stone Town Ferry Terminal, Zanzibar", "city": "Zanzibar", "lat": -6.1567, "lng": 39.1897},
    {"name": "Abeid Amani Karume Airport (ZNZ), Zanzibar", "city": "Zanzibar", "lat": -6.2220, "lng": 39.2249},
    {"name": "Dodoma City Centre / Bunge", "city": "Dodoma", "lat": -6.1630, "lng": 35.7516},
    {"name": "Mwanza Rock City Mall", "city": "Mwanza", "lat": -2.5164, "lng": 32.9175},
    {"name": "Moshi Town Centre, Kilimanjaro", "city": "Moshi", "lat": -3.3349, "lng": 37.3404},
]


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def coords_for_city(city: str | None) -> tuple[float, float]:
    c = (city or "").strip().lower()
    for key, pair in TANZANIA_CITY_COORDS.items():
        if key in c or c in key:
            return pair
    return (-6.7924, 39.2083)  # Default Dar es Salaam


async def search_locations(query: str, limit: int = 6) -> list[dict[str, Any]]:
    """Search locations using OpenStreetMap Nominatim (Tanzania-biased) + instant local landmarks."""
    q = (query or "").strip()
    if not q:
        return TANZANIA_LANDMARKS[:limit]

    ql = q.lower()
    local_hits = [
        {**lm, "source": "rovanta_hub"}
        for lm in TANZANIA_LANDMARKS
        if ql in lm["name"].lower() or ql in lm["city"].lower()
    ]

    remote_hits: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(
                f"{settings.nominatim_base_url.rstrip('/')}/search",
                params={
                    "q": q,
                    "format": "jsonv2",
                    "limit": limit,
                    "countrycodes": "tz",
                    "addressdetails": 1,
                },
                headers={"User-Agent": "MyRydeLink-Mobility-Tanzania/1.2 (support@myrydelink.com)"},
            )
            if resp.status_code == 200:
                for item in resp.json():
                    addr = item.get("address") or {}
                    city = addr.get("city") or addr.get("town") or addr.get("state") or "Tanzania"
                    remote_hits.append(
                        {
                            "name": item.get("display_name", q),
                            "city": city,
                            "lat": round(float(item["lat"]), 6),
                            "lng": round(float(item["lon"]), 6),
                            "source": "openstreetmap",
                        }
                    )
    except Exception:
        pass

    merged = local_hits + [
        r for r in remote_hits if not any(haversine_km(r["lat"], r["lng"], l["lat"], l["lng"]) < 0.3 for l in local_hits)
    ]
    return merged[:limit]


async def calculate_route(points: list[tuple[float, float]]) -> dict[str, Any]:
    """
    Calculate real driving route & ETA using GraphHopper -> OSRM -> road-adjusted Haversine fallback.
    points: list of (lat, lng) tuples (minimum 2).
    """
    if len(points) < 2:
        raise ValueError("At least 2 coordinates (origin and destination) are required.")

    # 1. Try GraphHopper (official cloud with API key OR self-hosted GraphHopper URL)
    gh_key = (settings.graphhopper_api_key or "").strip()
    gh_base = (settings.graphhopper_base_url or "https://graphhopper.com/api/1").rstrip("/")
    use_gh = bool(gh_key) or ("graphhopper.com" not in gh_base)
    if use_gh:
        try:
            params: list[tuple[str, str]] = [
                ("profile", "car"),
                ("points_encoded", "false"),
                ("calc_points", "true"),
            ]
            for lat, lng in points:
                params.append(("point", f"{lat},{lng}"))
            if gh_key:
                params.append(("key", gh_key))
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(f"{gh_base}/route", params=params)
                if resp.status_code == 200:
                    data = resp.json()
                    paths = data.get("paths") or []
                    if paths:
                        p0 = paths[0]
                        return {
                            "distance_km": round(float(p0.get("distance", 0)) / 1000.0, 2),
                            "duration_min": max(1, int(round(float(p0.get("time", 0)) / 60000.0))),
                            "geometry": p0.get("points")
                            or {"type": "LineString", "coordinates": [[lng, lat] for lat, lng in points]},
                            "provider": "graphhopper",
                        }
        except Exception:
            pass

    # 2. Try free OpenStreetMap OSRM public routing server (real road geometry + shortest-path selection)
    try:
        coord_str = ";".join(f"{lng},{lat}" for lat, lng in points)
        osrm_url = f"{settings.osrm_base_url.rstrip('/')}/route/v1/driving/{coord_str}"
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(
                osrm_url,
                params={
                    "overview": "full",
                    "geometries": "geojson",
                    "alternatives": "true",
                    "steps": "false",
                },
            )
            if resp.status_code == 200:
                data = resp.json()
                routes = data.get("routes") or []
                if routes:
                    # Shortest-path selection: choose the minimum-distance drivable road route
                    shortest = min(routes, key=lambda r: float(r.get("distance", 1e12)))
                    return {
                        "distance_km": round(float(shortest.get("distance", 0)) / 1000.0, 2),
                        "duration_min": max(1, int(round(float(shortest.get("duration", 0)) / 60.0))),
                        "geometry": shortest.get("geometry")
                        or {"type": "LineString", "coordinates": [[lng, lat] for lat, lng in points]},
                        "provider": "osrm_shortest_path",
                        "algorithm": "shortest_path",
                        "alternatives_evaluated": len(routes),
                    }
    except Exception:
        pass

    # 3. Road-adjusted Haversine fallback (works 100% offline)
    total_km = 0.0
    for i in range(len(points) - 1):
        total_km += haversine_km(points[i][0], points[i][1], points[i + 1][0], points[i + 1][1]) * 1.28
    dur_min = max(3, int(round((total_km / 36.0) * 60.0)))
    return {
        "distance_km": round(total_km, 2),
        "duration_min": dur_min,
        "geometry": {"type": "LineString", "coordinates": [[lng, lat] for lat, lng in points]},
        "provider": "haversine_estimate",
        "algorithm": "shortest_path",
        "alternatives_evaluated": 1,
    }


async def calculate_matrix(
    origins: list[tuple[float, float]],
    destinations: list[tuple[float, float]],
) -> dict[str, Any]:
    """Compute road distance & ETA matrix between origins and destinations."""
    rows: list[list[dict[str, Any]]] = []
    for o_lat, o_lng in origins[:10]:
        row: list[dict[str, Any]] = []
        for d_lat, d_lng in destinations[:10]:
            dist_km = round(haversine_km(o_lat, o_lng, d_lat, d_lng) * 1.28, 2)
            dur_min = max(2, int(round((dist_km / 36.0) * 60.0)))
            row.append({"distance_km": dist_km, "duration_min": dur_min})
        rows.append(row)
    return {"provider": "rovanta_matrix", "rows": rows}
