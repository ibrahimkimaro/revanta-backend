"""Multi-tenant Business Isolation, RBAC Permission Matrix & Safe Legacy Backfill."""

from __future__ import annotations

import re
import secrets
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import and_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Booking, Business, BusinessMember, User, Vehicle

BUSINESS_ROLES = ("OWNER", "ADMIN", "MANAGER", "BOOKING_AGENT", "FINANCE", "STAFF")

SECURE_TOKEN_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"

BUSINESS_CATEGORIES = (
    "vehicle_rental",
    "tour_operator",
    "chauffeur_fleet",
    "moving_logistics",
    "mixed_mobility",
    "chauffeur_service",
    "transport_moving",
    "safari_tours",
    "fleet_agency",
)

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "OWNER": {"*"},
    "ADMIN": {
        "business:manage",
        "staff:manage",
        "vehicles:write",
        "vehicles:read",
        "bookings:manage",
        "bookings:read",
        "drivers:manage",
        "payments:manage",
        "payments:read",
        "agreements:manage",
        "website:manage",
        "analytics:read",
    },
    "MANAGER": {
        "vehicles:write",
        "vehicles:read",
        "bookings:manage",
        "bookings:read",
        "drivers:manage",
        "payments:read",
        "agreements:manage",
        "analytics:read",
    },
    "BOOKING_AGENT": {
        "vehicles:read",
        "bookings:manage",
        "bookings:read",
        "agreements:manage",
    },
    "FINANCE": {
        "bookings:read",
        "payments:manage",
        "payments:read",
        "analytics:read",
    },
    "STAFF": {
        "vehicles:read",
        "bookings:read",
    },
}


def _secure_slug_token(length: int = 6) -> str:
    return "".join(secrets.choice(SECURE_TOKEN_ALPHABET) for _ in range(length))


def _norm_slug(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").strip().lower()).strip("-")


def is_personal_identity_leak(candidate: str | None, user: User | None) -> bool:
    """
    Returns True if a business name or URL slug exposes the owner's personal
    full name, personal account username, or personal email local-part.
    """
    if not candidate or not user:
        return False
    cand = _norm_slug(candidate)
    if not cand:
        return False

    personal_tokens: set[str] = set()
    if user.full_name:
        fn = _norm_slug(user.full_name)
        if len(fn) >= 3:
            personal_tokens.add(fn)
    if user.username:
        un = _norm_slug(user.username)
        if len(un) >= 3:
            personal_tokens.add(un)
            # Strip trailing 4-hex signup suffix (e.g. ibrahim-kimaro-58ae -> ibrahim-kimaro)
            stripped_un = re.sub(r"-[0-9a-f]{4}$", "", un)
            if len(stripped_un) >= 3:
                personal_tokens.add(stripped_un)
    if user.email and "@" in user.email:
        em = _norm_slug(user.email.split("@", 1)[0])
        if len(em) >= 3:
            personal_tokens.add(em)

    # Compare against candidate and candidate without trailing short hex/token
    cand_base = re.sub(r"-[a-z0-9]{4,8}$", "", cand)
    for tok in personal_tokens:
        if cand == tok or cand_base == tok or cand.startswith(f"{tok}-"):
            return True
    return False


def slugify_business_name(
    name: str,
    user: User | None = None,
    city: str | None = None,
) -> str:
    """
    Build a secure, non-enumerable company storefront slug:
    `<company-slug>-<6-char-crypto-token>` — never exposing the user's personal name.
    """
    token = _secure_slug_token(6)
    if not name or is_personal_identity_leak(name, user):
        city_slug = _norm_slug(city or (user.city if user else None) or "tz")[:20] or "tz"
        return f"{city_slug}-mobility-{_secure_slug_token(8)}"
    base = _norm_slug(name)[:42] or "company"
    # Strip any trailing random token before appending fresh secure token
    base = re.sub(r"-[0-9a-f]{4}$", "", base) or "company"
    return f"{base}-{token}"


def effective_member_permissions(role: str, custom_permissions: list[str] | None = None) -> set[str]:
    base = set(ROLE_PERMISSIONS.get(role.upper(), set()))
    if custom_permissions:
        base.update(str(p).strip() for p in custom_permissions if str(p).strip())
    return base


def member_has_permission(member: BusinessMember, permission: str | None) -> bool:
    if not member.is_active:
        return False
    if not permission:
        return True
    perms = effective_member_permissions(member.role, member.permissions)
    return "*" in perms or permission in perms


async def get_membership(
    db: AsyncSession,
    business_id: UUID,
    user_id: UUID,
) -> BusinessMember | None:
    return (
        await db.execute(
            select(BusinessMember).where(
                BusinessMember.business_id == business_id,
                BusinessMember.user_id == user_id,
                BusinessMember.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()


async def require_business_access(
    db: AsyncSession,
    user: User,
    business_id: UUID,
    permission: str | None = None,
) -> tuple[Business, BusinessMember | None]:
    """
    Strictly enforces tenant isolation & RBAC at the database/service layer.
    Platform super-admins retain read/oversight access; all other users must be active
    members of the exact tenant with the required permission.
    """
    business = (
        await db.execute(select(Business).where(Business.id == business_id))
    ).scalar_one_or_none()
    if not business:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Business tenant not found")

    if user.is_admin:
        member = await get_membership(db, business_id, user.id)
        return business, member

    member = await get_membership(db, business_id, user.id)
    if not member:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access denied: you are not a member of this business.",
        )

    if permission and not member_has_permission(member, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Insufficient business role permissions ({permission} required).",
        )

    return business, member


async def get_authorized_business_ids(
    db: AsyncSession,
    user: User,
    permission: str | None = None,
) -> list[UUID]:
    """Return all active Business IDs the user is authorized to access for SQL WHERE filtering."""
    memberships = (
        await db.execute(
            select(BusinessMember).where(
                BusinessMember.user_id == user.id,
                BusinessMember.is_active.is_(True),
            )
        )
    ).scalars().all()
    return [m.business_id for m in memberships if member_has_permission(m, permission)]


async def sanitize_business_identity_if_personal(
    db: AsyncSession,
    biz: Business,
    owner: User | None,
) -> bool:
    """
    Auto-heal legacy businesses whose public slug or default name leaked the
    owner's personal full_name / username (e.g. `/b/ibrahim-kimaro-58ae`).
    Returns True if updated.
    """
    if not owner or biz.owner_user_id != owner.id:
        return False

    changed = False
    has_distinct_company_on_user = bool(
        owner.business_name
        and owner.business_name.strip()
        and not is_personal_identity_leak(owner.business_name, owner)
    )

    if is_personal_identity_leak(biz.name, owner):
        if has_distinct_company_on_user:
            biz.name = owner.business_name.strip()  # type: ignore[union-attr]
        else:
            city_label = (biz.city or owner.city or "Tanzania").strip()
            biz.name = f"{city_label} Mobility Services"
        changed = True

    if is_personal_identity_leak(biz.slug, owner):
        for _ in range(5):
            candidate = slugify_business_name(biz.name, owner, biz.city)
            clash = (
                await db.execute(
                    select(Business.id).where(Business.slug == candidate, Business.id != biz.id)
                )
            ).scalar_one_or_none()
            if not clash:
                biz.slug = candidate
                changed = True
                break

    if changed:
        await db.flush()
    return changed


async def ensure_owner_default_business(db: AsyncSession, user: User) -> Business:
    """
    Ensure a vehicle owner / business user has a default Business tenant + OWNER membership.
    Never exposes the user's personal name or personal username in the public B2B URL.
    """
    existing = (
        await db.execute(
            select(Business)
            .where(Business.owner_user_id == user.id)
            .order_by(Business.created_at.asc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing:
        await sanitize_business_identity_if_personal(db, existing, user)
        # Ensure OWNER membership row exists
        mem = await get_membership(db, existing.id, user.id)
        if not mem:
            db.add(
                BusinessMember(
                    business_id=existing.id,
                    user_id=user.id,
                    role="OWNER",
                    permissions=[],
                    is_active=True,
                )
            )
            await db.flush()
        return existing

    city = (user.city or "Dar es Salaam").strip()
    raw_company = (user.business_name or "").strip()
    if raw_company and not is_personal_identity_leak(raw_company, user):
        biz_name = raw_company
    else:
        biz_name = f"{city} Mobility Services"

    slug = slugify_business_name(biz_name, user, city)
    for _ in range(5):
        slug_taken = (
            await db.execute(select(Business.id).where(Business.slug == slug))
        ).scalar_one_or_none()
        if not slug_taken:
            break
        slug = slugify_business_name(biz_name, user, city)

    biz = Business(
        slug=slug,
        owner_user_id=user.id,
        name=biz_name,
        category="vehicle_rental",
        logo_url=user.avatar_url,
        contact_email=user.email,
        contact_phone=user.phone,
        whatsapp_number=user.phone,
        city=city,
        operating_locations=[city],
        marketplace_enabled=True,
        payment_model="agency",
        verification_status=user.owner_verification_status or user.verification_status or "UNVERIFIED",
        is_active=True,
    )
    db.add(biz)
    await db.flush()

    db.add(
        BusinessMember(
            business_id=biz.id,
            user_id=user.id,
            role="OWNER",
            permissions=[],
            is_active=True,
        )
    )
    await db.flush()
    return biz


async def backfill_legacy_owner_businesses(db: AsyncSession) -> None:
    """
    Zero-downtime idempotent backfill:
    1. Creates a default Business + OWNER membership for every existing owner/business user.
    2. Links all existing vehicles and bookings with NULL business_id to their owner's Business.
    """
    owner_ids_from_vehicles = (
        await db.execute(select(Vehicle.owner_id).where(Vehicle.business_id.is_(None)).distinct())
    ).scalars().all()
    business_users = (
        await db.execute(
            select(User).where(
                or_(
                    User.account_type == "business",
                    User.id.in_(owner_ids_from_vehicles) if owner_ids_from_vehicles else False,
                )
            )
        )
    ).scalars().all()

    for owner in business_users:
        biz = await ensure_owner_default_business(db, owner)
        await db.execute(
            update(Vehicle)
            .where(and_(Vehicle.owner_id == owner.id, Vehicle.business_id.is_(None)))
            .values(business_id=biz.id)
        )
        await db.execute(
            update(Booking)
            .where(and_(Booking.owner_id == owner.id, Booking.business_id.is_(None)))
            .values(business_id=biz.id)
        )

    await db.commit()
