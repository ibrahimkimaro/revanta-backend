from __future__ import annotations

from collections.abc import Iterable
from difflib import SequenceMatcher
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import PlatformSetting

VEHICLE_CATEGORY_GROUPS = [
    "Cars & Road",
    "Commercial & Farm",
    "Two & Three-Wheelers",
    "Marine & Water",
    "Aviation & Air",
]

DEFAULT_VEHICLE_CATEGORIES: list[dict[str, str]] = [
    {"id": "SUV", "label": "Executive SUV", "group": "Cars & Road", "desc": "Prado, Harrier, Fortuner, RAV4"},
    {"id": "Safari 4x4", "label": "Safari 4x4", "group": "Cars & Road", "desc": "Land Cruiser 78, Pop-up roof"},
    {"id": "Sedan", "label": "Car / Sedan", "group": "Cars & Road", "desc": "Corolla, Crown, Mark X, Premio"},
    {"id": "Hatchback", "label": "Compact / Hatchback", "group": "Cars & Road", "desc": "IST, Vitz, Fit, Demio, Swift"},
    {"id": "Luxury", "label": "Luxury & VIP Car", "group": "Cars & Road", "desc": "Alphard, V-Class, Mercedes, Range Rover"},
    {"id": "Van", "label": "Van / Minibus", "group": "Cars & Road", "desc": "HiAce, Noah, Alphard, Group transfers"},
    {"id": "Bus / Coach", "label": "Bus / Coach", "group": "Cars & Road", "desc": "Coaster, Tour bus, Charter coach"},
    {"id": "Pickup", "label": "Pickup Truck", "group": "Cars & Road", "desc": "Hilux, Ranger, Double Cab, Field work"},
    {"id": "Truck / Lorry", "label": "Truck / Lorry", "group": "Commercial & Farm", "desc": "Cargo truck, Tipper, Flatbed, Semi-trailer"},
    {"id": "Tractor", "label": "Tractor / Farm Machinery", "group": "Commercial & Farm", "desc": "Agricultural tractor, Harvester, Plough"},
    {"id": "Heavy Equipment", "label": "Heavy Equipment / Excavator", "group": "Commercial & Farm", "desc": "Excavator, Wheel Loader, Crane, Forklift"},
    {"id": "Motorcycle", "label": "Motorcycle / Bodaboda", "group": "Two & Three-Wheelers", "desc": "Sport, Cruiser, Adventure, Commuter"},
    {"id": "Bajaji / Tuk-Tuk", "label": "Bajaji / Tuk-Tuk", "group": "Two & Three-Wheelers", "desc": "Three-wheeler city & town transport"},
    {"id": "Scooter / Bike", "label": "Scooter / Moped", "group": "Two & Three-Wheelers", "desc": "City scooter, Delivery bike"},
    {"id": "Bicycle", "label": "Bicycle / E-Bike", "group": "Two & Three-Wheelers", "desc": "Mountain bike, Road bike, Electric bike"},
    {"id": "Boat / Yacht", "label": "Boat / Yacht", "group": "Marine & Water", "desc": "Speedboat, Fishing boat, Luxury yacht"},
    {"id": "Ferry / Dhow", "label": "Dhow / Passenger Boat", "group": "Marine & Water", "desc": "Zanzibar dhow, Island transfer boat"},
    {"id": "Jet Ski", "label": "Jet Ski / Watercraft", "group": "Marine & Water", "desc": "Personal watercraft, Coastal recreation"},
    {"id": "Airplane", "label": "Airplane / Charter", "group": "Aviation & Air", "desc": "Cessna Caravan, Bush plane, Regional charter"},
    {"id": "Private Jet", "label": "Private Jet", "group": "Aviation & Air", "desc": "Executive business jet charter"},
    {"id": "Helicopter", "label": "Helicopter", "group": "Aviation & Air", "desc": "Helicopter, Scenic tour, VIP transfer, Medevac"},
]

CATEGORY_HINTS: dict[str, list[str]] = {
    "SUV": ["suv", "prado", "land cruiser", "harrier", "fortuner", "rav4", "off roader", "jippu"],
    "Safari 4x4": ["safari", "safari 4x4", "land cruiser 78", "pop up roof", "game drive", "4x4"],
    "Sedan": ["sedan", "saloon", "corolla", "crown", "mark x", "premio", "passenger car"],
    "Hatchback": ["hatchback", "compact car", "vitz", "demio", "swift", "small car"],
    "Luxury": ["luxury", "vip car", "executive car", "alphard", "mercedes", "range rover", "lexus"],
    "Van": ["van", "minibus", "hiace", "noah", "group transfer"],
    "Bus / Coach": ["bus", "coach", "coaster", "tour bus", "basi", "charter coach"],
    "Pickup": ["pickup", "pick up", "hilux", "ranger", "double cab", "field work"],
    "Truck / Lorry": ["truck", "lorry", "lori", "fuso", "canter", "tipper", "flatbed", "semi trailer", "cargo truck"],
    "Tractor": ["tractor", "trekta", "farm machinery", "harvester", "plough", "plow", "agricultural"],
    "Heavy Equipment": ["heavy equipment", "excavator", "wheel loader", "loader", "crane", "forklift", "bulldozer", "construction machine"],
    "Motorcycle": [
        "motorcycle",
        "motorbike",
        "motor bike",
        "motorycle",
        "motorbike",
        "boda",
        "bodaboda",
        "boda boda",
        "pikipiki",
        "piki piki",
        "sport bike",
        "cruiser bike",
        "commuter bike",
        "two wheeler",
        "2 wheeler",
        "moto",
    ],
    "Bajaji / Tuk-Tuk": ["bajaji", "bajaj", "tuk tuk", "tuktuk", "three wheeler", "3 wheeler", "auto rickshaw"],
    "Scooter / Bike": ["scooter", "moped", "vespa", "scooty", "city scooter", "delivery bike"],
    "Bicycle": ["bicycle", "baiskeli", "e-bike", "ebike", "electric bike", "mountain bike", "road bike", "pedal bike"],
    "Boat / Yacht": ["boat", "boti", "yacht", "speedboat", "fishing boat", "motorboat", "boat ride"],
    "Ferry / Dhow": ["ferry", "dhow", "passenger boat", "island transfer boat"],
    "Jet Ski": ["jet ski", "jetski", "watercraft", "personal watercraft", "sea doo"],
    "Airplane": ["airplane", "aeroplane", "plane", "charter plane", "bush plane", "cessna", "caravan", "ndege", "flight charter"],
    "Private Jet": ["private jet", "business jet", "executive jet"],
    "Helicopter": ["helicopter", "helikopta", "chopper", "medevac"],
}

GROUP_HINTS: dict[str, list[str]] = {
    "Two & Three-Wheelers": [
        "two wheeler",
        "two wheelers",
        "two wheels",
        "2 wheeler",
        "2 wheelers",
        "2 wheels",
        "three wheeler",
        "three wheelers",
        "three wheels",
        "3 wheeler",
        "3 wheelers",
        "3 wheels",
        "two and three wheeler",
        "two and three wheelers",
    ],
    "Marine & Water": ["marine", "water transport", "watercraft", "sea transport"],
    "Aviation & Air": ["aviation", "air transport", "aircraft", "ndege"],
    "Commercial & Farm": ["farm machinery", "heavy machinery", "construction equipment"],
}

_MATCH_STOP = {
    "please",
    "need",
    "find",
    "show",
    "looking",
    "look",
    "want",
    "search",
    "available",
    "vehicle",
    "vehicles",
    "rent",
    "rental",
    "hire",
    "book",
    "with",
    "that",
    "this",
    "from",
    "have",
    "near",
    "around",
    "tafadhali",
    "nahitaji",
    "tafuta",
    "magari",
    "gari",
    "na",
    "kwa",
    "ya",
    "wa",
    "za",
    "katika",
}


def normalize_vehicle_categories(values: Iterable[dict]) -> list[dict[str, str]]:
    seen: set[str] = set()
    cleaned: list[dict[str, str]] = []
    for raw in values:
        if not isinstance(raw, dict):
            continue
        cid = " ".join(str(raw.get("id") or "").split())
        label = " ".join(str(raw.get("label") or "").split())
        group = " ".join(str(raw.get("group") or "").split())
        desc = " ".join(str(raw.get("desc") or "").split())
        key = cid.casefold()
        if not cid or not label or not group or key in seen:
            continue
        seen.add(key)
        cleaned.append({"id": cid, "label": label, "group": group, "desc": desc})
    return cleaned


async def get_vehicle_categories(db: AsyncSession) -> list[dict[str, str]]:
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "governance"))
    ).scalar_one_or_none()
    configured = (row.value or {}).get("vehicle_categories") if row else None
    if isinstance(configured, list):
        cats = normalize_vehicle_categories(configured)
        if cats:
            return cats
    return [dict(c) for c in DEFAULT_VEHICLE_CATEGORIES]


def _norm(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _phrase_score(phrase: str, norm_query: str, q_tokens: list[str]) -> float:
    p_norm = _norm(phrase)
    if not p_norm:
        return 0.0
    padded = f" {norm_query} "
    if len(p_norm) >= 3 and f" {p_norm} " in padded:
        return 120.0 + len(p_norm)
    p_tokens = p_norm.split()
    if len(p_tokens) == 1:
        p = p_tokens[0]
        if len(p) < 3 or p in _MATCH_STOP:
            return 0.0
        best = 0.0
        for token in q_tokens:
            if token == p:
                best = max(best, 90.0 + len(p))
            elif len(token) >= 4 and len(p) >= 4 and abs(len(token) - len(p)) <= 2:
                ratio = SequenceMatcher(None, token, p).ratio()
                if ratio >= 0.84:
                    best = max(best, 70.0 * ratio)
        return best

    ratios: list[float] = []
    used_indices: set[int] = set()
    for pt in p_tokens:
        if pt in _MATCH_STOP or len(pt) < 3:
            ratios.append(1.0)
            continue
        exact_idx = next((i for i, t in enumerate(q_tokens) if i not in used_indices and t == pt), None)
        if exact_idx is not None:
            used_indices.add(exact_idx)
            ratios.append(1.0)
            continue
        best_ratio = 0.0
        best_idx = -1
        for i, token in enumerate(q_tokens):
            if i in used_indices or len(token) < 4 or abs(len(token) - len(pt)) > 2:
                continue
            ratio = SequenceMatcher(None, token, pt).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_idx = i
        if best_ratio >= 0.86:
            used_indices.add(best_idx)
            ratios.append(best_ratio)
        else:
            return 0.0
    return 70.0 * (sum(ratios) / len(ratios))


def match_vehicle_categories(
    text: str,
    categories: list[dict[str, str]] | None = None,
    max_results: int = 6,
) -> list[str]:
    norm_query = _norm(text)
    if not norm_query:
        return []
    q_tokens = norm_query.split()
    cats = categories or DEFAULT_VEHICLE_CATEGORIES
    group_scores: dict[str, float] = {}
    for group, hints in GROUP_HINTS.items():
        score = max((_phrase_score(h, norm_query, q_tokens) for h in hints), default=0.0)
        if score > 0:
            group_scores[group] = score * 0.9

    scored: list[tuple[float, str]] = []
    for cat in cats:
        cid = cat["id"]
        phrases = [cid, cat.get("label", "")]
        phrases.extend(CATEGORY_HINTS.get(cid, []))
        for field in (cid, cat.get("label", ""), cat.get("desc", "")):
            phrases.extend(_norm(field).split())
        score = max((_phrase_score(p, norm_query, q_tokens) for p in phrases if p), default=0.0)
        score = max(score, group_scores.get(cat.get("group", ""), 0.0))
        if score >= 45.0:
            scored.append((score, cid))

    if not scored:
        return []
    scored.sort(key=lambda item: -item[0])
    top = scored[0][0]
    cutoff = max(45.0, top * 0.65)
    picked: list[str] = []
    for score, cid in scored:
        if score < cutoff or cid in picked:
            continue
        picked.append(cid)
        if len(picked) >= max_results:
            break
    return picked
