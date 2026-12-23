"""Multi-Tenant Business Management, Staff RBAC, Marketplace Mode & Public Tenant Resolution."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user
from app.config import settings
from app.database import get_db, redis_client
from app.models import AuditLog, Booking, Business, BusinessApiKey, BusinessMember, DriverProfile, User, Vehicle
from app.services.tenant_service import (
    BUSINESS_CATEGORIES,
    BUSINESS_ROLES,
    effective_member_permissions,
    ensure_owner_default_business,
    is_personal_identity_leak,
    require_business_access,
    sanitize_business_identity_if_personal,
    slugify_business_name,
)

router = APIRouter(prefix="/api/businesses", tags=["businesses"])


class BusinessCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str | None = Field(default=None, max_length=100)
    category: str = Field(default="vehicle_rental", max_length=60)
    logo_url: str | None = Field(default=None, max_length=500)
    description: str | None = Field(default=None, max_length=2000)
    contact_email: str | None = Field(default=None, max_length=255)
    contact_phone: str | None = Field(default=None, max_length=32)
    whatsapp_number: str | None = Field(default=None, max_length=32)
    city: str = Field(default="Dar es Salaam", max_length=80)
    operating_locations: list[str] = Field(default_factory=list)
    marketplace_enabled: bool = True
    payment_model: str = Field(default="agency", pattern="^(agency|platform_collection)$")


class BusinessUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    slug: str | None = Field(default=None, max_length=90)
    regenerate_secure_slug: bool | None = None
    category: str | None = Field(default=None, max_length=60)
    logo_url: str | None = Field(default=None, max_length=500)
    description: str | None = Field(default=None, max_length=2000)
    contact_email: str | None = Field(default=None, max_length=255)
    contact_phone: str | None = Field(default=None, max_length=32)
    whatsapp_number: str | None = Field(default=None, max_length=32)
    city: str | None = Field(default=None, max_length=80)
    operating_locations: list[str] | None = None
    marketplace_enabled: bool | None = None
    payment_model: str | None = Field(default=None, pattern="^(agency|platform_collection)$")
    default_policies: dict | None = None
    website_config: dict | None = None
    custom_domain: str | None = Field(default=None, max_length=255)


class StaffInviteRequest(BaseModel):
    identifier: str = Field(min_length=2, max_length=255, description="User email or username")
    role: str = Field(default="STAFF", pattern="^(OWNER|ADMIN|MANAGER|BOOKING_AGENT|FINANCE|STAFF)$")
    permissions: list[str] = Field(default_factory=list)


class StaffUpdateRequest(BaseModel):
    role: str | None = Field(default=None, pattern="^(OWNER|ADMIN|MANAGER|BOOKING_AGENT|FINANCE|STAFF)$")
    permissions: list[str] | None = None
    is_active: bool | None = None


def _serialize_business(
    biz: Business,
    member: BusinessMember | None = None,
    analytics: dict | None = None,
) -> dict:
    role = member.role if member else ("OWNER" if biz.owner_user_id else None)
    perms = sorted(effective_member_permissions(role, member.permissions)) if (member and role) else []
    data = {
        "id": str(biz.id),
        "slug": biz.slug,
        "owner_user_id": str(biz.owner_user_id),
        "name": biz.name,
        "category": biz.category,
        "logo_url": biz.logo_url,
        "description": biz.description,
        "contact_email": biz.contact_email,
        "contact_phone": biz.contact_phone,
        "whatsapp_number": biz.whatsapp_number,
        "city": biz.city,
        "operating_locations": biz.operating_locations or [],
        "marketplace_enabled": biz.marketplace_enabled,
        "payment_model": biz.payment_model,
        "commission_rate_bps": biz.commission_rate_bps,
        "verification_status": biz.verification_status,
        "default_policies": biz.default_policies or {},
        "website_config": biz.website_config or {},
        "custom_domain": biz.custom_domain,
        "domain_verified": biz.domain_verified,
        "is_active": biz.is_active,
        "my_role": member.role if member else None,
        "my_permissions": perms,
        "created_at": biz.created_at.isoformat() if biz.created_at else None,
    }
    if analytics is not None:
        data["analytics"] = analytics
    return data


def _serialize_member(m: BusinessMember) -> dict:
    u = m.user
    return {
        "id": str(m.id),
        "business_id": str(m.business_id),
        "user_id": str(m.user_id),
        "role": m.role,
        "permissions": m.permissions or [],
        "effective_permissions": sorted(effective_member_permissions(m.role, m.permissions)),
        "is_active": m.is_active,
        "joined_at": m.joined_at.isoformat() if m.joined_at else None,
        "user": {
            "id": str(u.id),
            "full_name": u.full_name,
            "email": u.email,
            "username": u.username,
            "phone": u.phone,
            "avatar_url": u.avatar_url,
        }
        if u
        else None,
    }


@router.get("/me")
async def list_my_businesses(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return all businesses this user owns or belongs to as staff."""
    memberships = (
        await db.execute(
            select(BusinessMember)
            .options(selectinload(BusinessMember.business))
            .where(
                BusinessMember.user_id == current_user.id,
                BusinessMember.is_active.is_(True),
            )
            .order_by(BusinessMember.created_at.asc())
        )
    ).scalars().all()

    if not memberships and current_user.account_type == "business":
        await ensure_owner_default_business(db, current_user)
        await db.commit()
        memberships = (
            await db.execute(
                select(BusinessMember)
                .options(selectinload(BusinessMember.business))
                .where(
                    BusinessMember.user_id == current_user.id,
                    BusinessMember.is_active.is_(True),
                )
            )
        ).scalars().all()

    sanitized_any = False
    for m in memberships:
        if m.business is not None and m.business.owner_user_id == current_user.id:
            if await sanitize_business_identity_if_personal(db, m.business, current_user):
                sanitized_any = True
    if sanitized_any:
        await db.commit()

    return {
        "businesses": [
            _serialize_business(m.business, m)
            for m in memberships
            if m.business is not None and m.business.is_active
        ],
        "roles": list(BUSINESS_ROLES),
        "categories": list(BUSINESS_CATEGORIES),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_business(
    payload: BusinessCreateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Register a new independent multi-tenant business environment."""
    category = payload.category.strip().lower()
    if category not in BUSINESS_CATEGORIES:
        category = "vehicle_rental"

    raw_slug = payload.slug.strip().lower() if payload.slug else ""
    if is_personal_identity_leak(payload.name, current_user):
        raise HTTPException(
            status_code=400,
            detail="Please enter your Company / Brand Name rather than your personal account name.",
        )
    if raw_slug:
        clean_base = re.sub(r"[^a-z0-9-]+", "-", raw_slug).strip("-")[:56]
        if len(clean_base) < 3:
            raise HTTPException(status_code=400, detail="Company URL handle must be at least 3 characters.")
        if is_personal_identity_leak(clean_base, current_user):
            raise HTTPException(
                status_code=400,
                detail="For your privacy and security, your public B2B URL must use your Company Name rather than your personal name.",
            )
        # Ensure cryptographic suffix if not already token-suffixed
        if not re.search(r"-[a-z0-9]{6,8}$", clean_base):
            clean_slug = slugify_business_name(clean_base, current_user, payload.city)
        else:
            clean_slug = clean_base
        exists = (
            await db.execute(select(Business.id).where(Business.slug == clean_slug))
        ).scalar_one_or_none()
        if exists:
            clean_slug = slugify_business_name(clean_base, current_user, payload.city)
    else:
        clean_slug = slugify_business_name(payload.name, current_user, payload.city)

    biz = Business(
        slug=clean_slug,
        owner_user_id=current_user.id,
        name=payload.name.strip(),
        category=category,
        logo_url=payload.logo_url,
        description=payload.description.strip() if payload.description else None,
        contact_email=payload.contact_email or current_user.email,
        contact_phone=payload.contact_phone or current_user.phone,
        whatsapp_number=payload.whatsapp_number or payload.contact_phone or current_user.phone,
        city=payload.city.strip(),
        operating_locations=payload.operating_locations or [payload.city.strip()],
        marketplace_enabled=payload.marketplace_enabled,
        payment_model=payload.payment_model,
        verification_status=current_user.owner_verification_status or "UNVERIFIED",
        is_active=True,
    )
    db.add(biz)
    await db.flush()

    owner_member = BusinessMember(
        business_id=biz.id,
        user_id=current_user.id,
        role="OWNER",
        permissions=[],
        is_active=True,
    )
    db.add(owner_member)

    # Ensure business role is enabled on the owner's account
    roles = list(current_user.enabled_roles or [])
    if "business" not in roles:
        roles.append("business")
        current_user.enabled_roles = roles

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="BUSINESS_CREATED",
            entity_type="business",
            entity_id=str(biz.id),
            summary=f"Created business tenant '{biz.name}' ({biz.slug})",
        )
    )
    await db.commit()
    await db.refresh(biz)
    await db.refresh(owner_member)
    return _serialize_business(biz, owner_member)


@router.get("/resolve/public")
async def resolve_public_business(
    slug: str | None = Query(default=None),
    host: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Public hostname/slug tenant resolver for white-label websites (never exposes private data)."""
    biz: Business | None = None
    if host:
        clean_host = host.strip().lower().split(":")[0]
        biz = (
            await db.execute(
                select(Business).where(
                    Business.custom_domain == clean_host,
                    Business.domain_verified.is_(True),
                    Business.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if not biz and "." in clean_host:
            sub = clean_host.split(".")[0]
            if sub not in ("www", "api", "app", "rovanta"):
                biz = (
                    await db.execute(
                        select(Business).where(Business.slug == sub, Business.is_active.is_(True))
                    )
                ).scalar_one_or_none()
    elif slug:
        biz = (
            await db.execute(
                select(Business).where(
                    Business.slug == slug.strip().lower(),
                    Business.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()

    if not biz:
        raise HTTPException(status_code=404, detail="Business storefront not found")

    return {
        "id": str(biz.id),
        "slug": biz.slug,
        "name": biz.name,
        "category": biz.category,
        "logo_url": biz.logo_url,
        "description": biz.description,
        "contact_email": biz.contact_email,
        "contact_phone": biz.contact_phone,
        "whatsapp_number": biz.whatsapp_number,
        "city": biz.city,
        "operating_locations": biz.operating_locations or [],
        "verification_status": biz.verification_status,
        "default_policies": biz.default_policies or {},
        "website_config": biz.website_config or {},
        "marketplace_enabled": biz.marketplace_enabled,
    }


@router.get("/{business_id}")
async def get_business_details(
    business_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Tenant-isolated business details & analytics summary."""
    biz, member = await require_business_access(db, current_user, business_id)
    if biz.owner_user_id == current_user.id:
        if await sanitize_business_identity_if_personal(db, biz, current_user):
            await db.commit()
            await db.refresh(biz)

    vehicles_count = (
        await db.execute(select(func.count(Vehicle.id)).where(Vehicle.business_id == biz.id))
    ).scalar_one() or 0
    bookings_count = (
        await db.execute(select(func.count(Booking.id)).where(Booking.business_id == biz.id))
    ).scalar_one() or 0
    active_staff = (
        await db.execute(
            select(func.count(BusinessMember.id)).where(
                BusinessMember.business_id == biz.id,
                BusinessMember.is_active.is_(True),
            )
        )
    ).scalar_one() or 0
    confirmed_revenue_tzs = (
        await db.execute(
            select(func.coalesce(func.sum(Booking.total_amount_tzs), 0)).where(
                Booking.business_id == biz.id,
                Booking.status.in_(("OWNER_APPROVED", "READY_FOR_HANDOVER", "ACTIVE", "COMPLETED")),
            )
        )
    ).scalar_one() or 0

    return _serialize_business(
        biz,
        member,
        analytics={
            "vehicles_count": int(vehicles_count),
            "bookings_count": int(bookings_count),
            "active_staff_count": int(active_staff),
            "confirmed_revenue_tzs": int(confirmed_revenue_tzs),
        },
    )


@router.patch("/{business_id}")
async def update_business(
    business_id: UUID,
    payload: BusinessUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update business profile, company storefront URL slug, marketplace mode, or website settings."""
    biz, member = await require_business_access(db, current_user, business_id, "business:manage")
    updates = payload.model_dump(exclude_unset=True)

    owner_user = (
        current_user
        if biz.owner_user_id == current_user.id
        else (await db.execute(select(User).where(User.id == biz.owner_user_id))).scalar_one_or_none()
    )

    if "name" in updates and updates["name"]:
        next_name = updates["name"].strip()
        if is_personal_identity_leak(next_name, owner_user):
            raise HTTPException(
                status_code=400,
                detail="For security and brand privacy, please use your Company / Business Name instead of your personal full name.",
            )
        updates["name"] = next_name
        # Keep owner.business_name in sync when primary owner updates company name
        if owner_user and biz.owner_user_id == owner_user.id:
            owner_user.business_name = next_name

    requested_slug = updates.pop("slug", None)
    regen_slug = bool(updates.pop("regenerate_secure_slug", False))
    target_company_name = updates.get("name") or biz.name
    target_city = updates.get("city") or biz.city

    if requested_slug is not None and str(requested_slug).strip():
        raw_base = re.sub(r"[^a-z0-9-]+", "-", str(requested_slug).strip().lower()).strip("-")[:56]
        if len(raw_base) < 3:
            raise HTTPException(status_code=400, detail="Company URL handle must be at least 3 characters.")
        if is_personal_identity_leak(raw_base, owner_user):
            raise HTTPException(
                status_code=400,
                detail="Security policy: public B2B URL cannot contain the owner's personal account name. Use your Company Name instead.",
            )
        # Strip trailing old 6-8 char token if rotating, or preserve/attach secure token
        stripped_base = re.sub(r"-[23456789abcdefghjkmnpqrstuvwxyz]{6,8}$", "", raw_base) or raw_base
        if regen_slug or not re.search(r"-[23456789abcdefghjkmnpqrstuvwxyz]{6,8}$", raw_base):
            next_slug = slugify_business_name(stripped_base, owner_user, target_city)
        else:
            next_slug = raw_base
        clash = (
            await db.execute(
                select(Business.id).where(Business.slug == next_slug, Business.id != biz.id)
            )
        ).scalar_one_or_none()
        if clash:
            next_slug = slugify_business_name(stripped_base, owner_user, target_city)
        biz.slug = next_slug
    elif regen_slug or (
        "name" in updates
        and (
            "-mobility-" in (biz.slug or "")
            or is_personal_identity_leak(biz.slug, owner_user)
        )
    ):
        # Automatically upgrade default/generic slug to the new Company Name + secure token
        for _ in range(5):
            candidate = slugify_business_name(target_company_name, owner_user, target_city)
            clash = (
                await db.execute(
                    select(Business.id).where(Business.slug == candidate, Business.id != biz.id)
                )
            ).scalar_one_or_none()
            if not clash:
                biz.slug = candidate
                break

    if "custom_domain" in updates and updates["custom_domain"]:
        clean_dom = updates["custom_domain"].strip().lower()
        clash = (
            await db.execute(
                select(Business.id).where(Business.custom_domain == clean_dom, Business.id != biz.id)
            )
        ).scalar_one_or_none()
        if clash:
            raise HTTPException(status_code=409, detail="This custom domain is already connected to another business.")
        updates["custom_domain"] = clean_dom
        if clean_dom != biz.custom_domain:
            biz.domain_verified = False

    for k, v in updates.items():
        setattr(biz, k, v)

    await db.commit()
    await db.refresh(biz)
    return _serialize_business(biz, member)


@router.get("/{business_id}/staff")
async def list_business_staff(
    business_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all staff members belonging strictly to this business tenant."""
    await require_business_access(db, current_user, business_id)
    rows = (
        await db.execute(
            select(BusinessMember)
            .options(selectinload(BusinessMember.user))
            .where(BusinessMember.business_id == business_id)
            .order_by(BusinessMember.created_at.asc())
        )
    ).scalars().all()
    return {"staff": [_serialize_member(m) for m in rows], "roles": list(BUSINESS_ROLES)}


@router.post("/{business_id}/staff", status_code=status.HTTP_201_CREATED)
async def add_business_staff(
    business_id: UUID,
    payload: StaffInviteRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Add an existing MyRydeLink user as a staff member with an explicit business role."""
    biz, _actor_member = await require_business_access(db, current_user, business_id, "staff:manage")
    ident = payload.identifier.strip().lower()
    target = (
        await db.execute(
            select(User).where(
                or_(func.lower(User.email) == ident, func.lower(User.username) == ident)
            )
        )
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="No MyRydeLink user found with that email or username.")

    existing = (
        await db.execute(
            select(BusinessMember).where(
                BusinessMember.business_id == biz.id,
                BusinessMember.user_id == target.id,
            )
        )
    ).scalar_one_or_none()

    if existing:
        existing.role = payload.role
        existing.permissions = payload.permissions
        existing.is_active = True
        member = existing
    else:
        member = BusinessMember(
            business_id=biz.id,
            user_id=target.id,
            role=payload.role,
            permissions=payload.permissions,
            is_active=True,
            invited_by_id=current_user.id,
        )
        db.add(member)

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="BUSINESS_STAFF_ADDED",
            entity_type="business",
            entity_id=str(biz.id),
            summary=f"Added {target.email} as {payload.role} to {biz.name}",
        )
    )
    await db.commit()

    loaded = (
        await db.execute(
            select(BusinessMember)
            .options(selectinload(BusinessMember.user))
            .where(BusinessMember.id == member.id)
        )
    ).scalar_one()
    return _serialize_member(loaded)


@router.patch("/{business_id}/staff/{member_id}")
async def update_business_staff(
    business_id: UUID,
    member_id: UUID,
    payload: StaffUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update a staff member's role, custom permissions, or active status."""
    biz, _actor = await require_business_access(db, current_user, business_id, "staff:manage")
    member = (
        await db.execute(
            select(BusinessMember)
            .options(selectinload(BusinessMember.user))
            .where(BusinessMember.id == member_id, BusinessMember.business_id == biz.id)
        )
    ).scalar_one_or_none()
    if not member:
        raise HTTPException(status_code=404, detail="Staff member not found in this business.")

    if member.user_id == biz.owner_user_id and (
        (payload.role and payload.role != "OWNER") or payload.is_active is False
    ):
        raise HTTPException(status_code=400, detail="Cannot demote or deactivate the primary business owner.")

    if payload.role is not None:
        member.role = payload.role
    if payload.permissions is not None:
        member.permissions = payload.permissions
    if payload.is_active is not None:
        member.is_active = payload.is_active

    await db.commit()
    await db.refresh(member)
    return _serialize_member(member)


@router.delete("/{business_id}/staff/{member_id}")
async def remove_business_staff(
    business_id: UUID,
    member_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Remove a staff member from this business tenant."""
    biz, _actor = await require_business_access(db, current_user, business_id, "staff:manage")
    member = (
        await db.execute(
            select(BusinessMember).where(
                BusinessMember.id == member_id,
                BusinessMember.business_id == biz.id,
            )
        )
    ).scalar_one_or_none()
    if not member:
        raise HTTPException(status_code=404, detail="Staff member not found in this business.")
    if member.user_id == biz.owner_user_id:
        raise HTTPException(status_code=400, detail="Cannot remove the primary business owner.")

    await db.delete(member)
    await db.commit()
    return {"status": "removed", "member_id": str(member_id)}


@router.get("/public/{slug}/storefront")
async def get_public_business_storefront(
    slug: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Public white-label storefront payload for /b/<slug> and custom domains.
    Returns business branding + ONLY this business's available vehicles
    (works even when marketplace_enabled is False).
    """
    biz = (
        await db.execute(
            select(Business).where(
                Business.slug == slug.strip().lower(),
                Business.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if not biz:
        raise HTTPException(status_code=404, detail="Business storefront not found")

    vehicles = (
        await db.execute(
            select(Vehicle)
            .options(selectinload(Vehicle.owner), selectinload(Vehicle.addons))
            .where(
                or_(Vehicle.business_id == biz.id, Vehicle.owner_id == biz.owner_user_id),
                Vehicle.is_available.is_(True),
            )
            .order_by(Vehicle.created_at.desc())
        )
    ).scalars().all()

    drivers = (
        await db.execute(
            select(DriverProfile)
            .where(
                DriverProfile.business_id == biz.id,
                DriverProfile.application_status.in_(("VERIFIED", "APPROVED", "ACTIVE")),
            )
            .order_by(DriverProfile.created_at.desc())
        )
    ).scalars().all()

    raw_cfg = dict(biz.website_config or {})
    raw_auth = dict(raw_cfg.get("authConfig") or {})
    # Never expose OAuth client secrets publicly
    safe_auth_config = {
        "allowRegistration": raw_auth.get("allowRegistration", True),
        "requirePhone": raw_auth.get("requirePhone", True),
        "requireKycBeforeBooking": raw_auth.get("requireKycBeforeBooking", False),
        "enableGoogleOAuth": bool(raw_auth.get("enableGoogleOAuth", False)),
        "oauthProviderName": raw_auth.get("oauthProviderName") or "",
        "oauthClientId": raw_auth.get("oauthClientId") or "",
        "authHeadline": raw_auth.get("authHeadline") or f"Welcome to {biz.name}",
        "authSubtitle": raw_auth.get("authSubtitle") or "Sign in or create your customer account to book directly.",
        "termsCheckboxLabel": raw_auth.get("termsCheckboxLabel") or f"I agree to {biz.name} booking terms and privacy policy.",
    }
    raw_cfg["authConfig"] = safe_auth_config

    return {
        "business": {
            "id": str(biz.id),
            "slug": biz.slug,
            "name": biz.name,
            "category": biz.category,
            "logo_url": biz.logo_url,
            "description": biz.description,
            "contact_email": biz.contact_email,
            "contact_phone": biz.contact_phone,
            "whatsapp_number": biz.whatsapp_number,
            "city": biz.city,
            "operating_locations": biz.operating_locations or [],
            "verification_status": biz.verification_status,
            "default_policies": biz.default_policies or {},
            "website_config": raw_cfg,
            "marketplace_enabled": biz.marketplace_enabled,
        },
        "drivers": [
            {
                "id": str(d.id),
                "display_name": d.display_name,
                "profile_photo_url": d.profile_photo_url,
                "city": d.base_city or biz.city,
                "years_experience": int(d.years_experience or 1),
                "languages": d.languages or ["English", "Swahili"],
                "hourly_rate_tzs": int(d.hourly_rate_tzs or 25000),
                "daily_rate_tzs": int(d.daily_rate_tzs or 80000),
                "rating_avg": float(d.rating_avg or 5.0),
                "completed_trips": int(d.completed_trips or 0),
                "is_available": bool(d.is_available),
            }
            for d in drivers
        ],
        "vehicles": [
            {
                "id": str(v.id),
                "slug": v.slug,
                "business_id": str(v.business_id) if v.business_id else str(biz.id),
                "title": v.title,
                "make": v.make,
                "model": v.model,
                "year": v.year,
                "category": v.category,
                "transmission": v.transmission,
                "fuel_type": v.fuel_type,
                "seats": v.seats,
                "city": v.city,
                "operating_zone": v.operating_zone,
                "cross_border_allowed": v.cross_border_allowed,
                "travel_scope": v.travel_scope,
                "allowed_regions": v.allowed_regions or [],
                "excluded_regions": v.excluded_regions or [],
                "rental_mode": v.rental_mode,
                "pricing_modes": v.pricing_modes or ["daily"],
                "daily_rate_tzs": int(v.daily_rate_tzs),
                "hourly_rate_tzs": int(v.hourly_rate_tzs) if v.hourly_rate_tzs else None,
                "min_hours": int(v.min_hours or 2),
                "per_km_rate_tzs": int(v.per_km_rate_tzs) if v.per_km_rate_tzs else None,
                "base_trip_fee_tzs": int(v.base_trip_fee_tzs or 0),
                "use_cases": v.use_cases or [],
                "weekly_rate_tzs": int(v.weekly_rate_tzs) if v.weekly_rate_tzs else None,
                "monthly_rate_tzs": int(v.monthly_rate_tzs) if v.monthly_rate_tzs else None,
                "deposit_tzs": int(v.deposit_tzs),
                "one_way_fee_tzs": int(v.one_way_fee_tzs),
                "chauffeur_daily_tzs": int(v.chauffeur_daily_tzs),
                "image_url": v.image_url,
                "gallery_urls": v.gallery_urls or [v.image_url],
                "features": v.features or [],
                "description_en": v.description_en,
                "description_sw": v.description_sw,
                "insurance_type": v.insurance_type,
                "is_verified": v.is_verified,
                "is_available": v.is_available,
                "views_count": v.views_count,
                "rating_avg": float(v.rating_avg or 5.0),
                "trips_count": v.trips_count,
                "addons": [
                    {
                        "id": str(a.id),
                        "name_en": a.name_en,
                        "name_sw": a.name_sw,
                        "price_tzs": int(a.price_tzs),
                        "pricing_type": a.pricing_type,
                    }
                    for a in (v.addons or [])
                ],
            }
            for v in vehicles
        ],
    }


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: list[str] = Field(
        default_factory=lambda: ["vehicles:read", "availability:read", "bookings:write"]
    )


@router.get("/{business_id}/api-keys")
async def list_business_api_keys(
    business_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await require_business_access(db, current_user, business_id, "business:manage")
    rows = (
        await db.execute(
            select(BusinessApiKey)
            .where(BusinessApiKey.business_id == business_id)
            .order_by(BusinessApiKey.created_at.desc())
        )
    ).scalars().all()
    return {
        "keys": [
            {
                "id": str(k.id),
                "name": k.name,
                "key_prefix": k.key_prefix,
                "scopes": k.scopes or [],
                "is_active": k.is_active,
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "created_at": k.created_at.isoformat() if k.created_at else None,
            }
            for k in rows
        ]
    }


@router.post("/{business_id}/api-keys", status_code=status.HTTP_201_CREATED)
async def create_business_api_key(
    business_id: UUID,
    payload: ApiKeyCreateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    biz, _member = await require_business_access(db, current_user, business_id, "business:manage")
    raw_secret = f"mrl_live_{secrets.token_urlsafe(28)}"
    key_prefix = raw_secret[:16]
    key_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()

    row = BusinessApiKey(
        business_id=biz.id,
        name=payload.name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=payload.scopes or ["vehicles:read", "availability:read", "bookings:write"],
        is_active=True,
        created_by_id=current_user.id,
    )
    db.add(row)
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="BUSINESS_API_KEY_CREATED",
            entity_type="business",
            entity_id=str(biz.id),
            summary=f"Created API key '{row.name}' ({key_prefix}...)",
        )
    )
    await db.commit()
    await db.refresh(row)
    return {
        "id": str(row.id),
        "name": row.name,
        "key_prefix": row.key_prefix,
        "secret_key": raw_secret,  # Shown ONCE only
        "scopes": row.scopes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.delete("/{business_id}/api-keys/{key_id}")
async def revoke_business_api_key(
    business_id: UUID,
    key_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    biz, _member = await require_business_access(db, current_user, business_id, "business:manage")
    row = (
        await db.execute(
            select(BusinessApiKey).where(
                BusinessApiKey.id == key_id,
                BusinessApiKey.business_id == biz.id,
            )
        )
    ).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="API key not found")
    await db.delete(row)
    await db.commit()
    return {"status": "revoked", "key_id": str(key_id)}


class BusinessDriverAttachRequest(BaseModel):
    identifier: str = Field(min_length=2, max_length=255, description="Driver email or username")


@router.get("/{business_id}/drivers")
async def list_business_drivers(
    business_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await require_business_access(db, current_user, business_id)
    rows = (
        await db.execute(
            select(DriverProfile)
            .where(DriverProfile.business_id == business_id)
            .order_by(DriverProfile.created_at.desc())
        )
    ).scalars().all()
    return {
        "drivers": [
            {
                "id": str(d.id),
                "user_id": str(d.user_id),
                "display_name": d.display_name,
                "profile_photo_url": d.profile_photo_url,
                "application_status": d.application_status,
                "city": d.base_city or "Dar es Salaam",
                "hourly_rate_tzs": int(d.hourly_rate_tzs or 25000),
                "daily_rate_tzs": int(d.daily_rate_tzs or 80000),
                "is_available": bool(d.is_available),
                "rating_avg": float(d.rating_avg or 5.0),
                "completed_trips": int(d.completed_trips or 0),
            }
            for d in rows
        ]
    }


@router.post("/{business_id}/drivers", status_code=status.HTTP_201_CREATED)
async def attach_business_driver(
    business_id: UUID,
    payload: BusinessDriverAttachRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    biz, _member = await require_business_access(db, current_user, business_id, "business:manage")
    ident = payload.identifier.strip().lower()
    target = (
        await db.execute(
            select(User).where(
                or_(func.lower(User.email) == ident, func.lower(User.username) == ident)
            )
        )
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="No MyRydeLink user found with that email or username.")

    driver = (
        await db.execute(select(DriverProfile).where(DriverProfile.user_id == target.id))
    ).scalar_one_or_none()
    if not driver:
        raise HTTPException(status_code=404, detail="This user has not created a Professional Driver profile yet.")

    driver.business_id = biz.id
    await db.commit()
    await db.refresh(driver)
    return {
        "id": str(driver.id),
        "display_name": driver.display_name,
        "application_status": driver.application_status,
        "city": driver.base_city or biz.city,
    }


@router.delete("/{business_id}/drivers/{driver_id}")
async def detach_business_driver(
    business_id: UUID,
    driver_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    biz, _member = await require_business_access(db, current_user, business_id, "business:manage")
    driver = (
        await db.execute(
            select(DriverProfile).where(
                DriverProfile.id == driver_id,
                DriverProfile.business_id == biz.id,
            )
        )
    ).scalar_one_or_none()
    if not driver:
        raise HTTPException(status_code=404, detail="Driver not found in this business.")
    driver.business_id = None
    await db.commit()
    return {"status": "detached", "driver_id": str(driver_id)}


AI_WEBSITE_PRICE_TZS = 70_000
AI_BUILDER_ADMIN_REDIS_KEY = "myrydelink:admin:ai_website_builder_config"
_AI_KNOWLEDGE_FILE = (
    pathlib.Path(__file__).resolve().parent.parent
    / "ai"
    / "rovanta_knowledge"
    / "white_label_website_builder.md"
)


def _default_admin_ai_config() -> dict:
    return {
        "enabled": True,
        "provider": "gemini",  # gemini | openai | anthropic
        "model": getattr(settings, "gemini_model", "gemini-2.5-flash") or "gemini-2.5-flash",
        "api_key": "",  # Optional override; falls back to env GEMINI_API_KEY
        "price_tzs": AI_WEBSITE_PRICE_TZS,
        "duration_days": 7,
        "custom_knowledge": (
            "Always design conversion-focused Tanzanian mobility websites for MyRydeLink partners. "
            "Highlight verified NIDA/licence trust, SHA-256 OTP digital agreements, direct M-Pesa/Airtel/Yas/HaloPesa payments, "
            "and clear Login/Register & Fleet CTAs."
        ),
    }


async def _load_admin_ai_config() -> dict:
    cfg = _default_admin_ai_config()
    try:
        raw = await redis_client.get(AI_BUILDER_ADMIN_REDIS_KEY)
        if raw:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                cfg.update(saved)
    except Exception:
        pass
    return cfg


def _load_website_builder_knowledge(custom_knowledge: str) -> str:
    base_kb = ""
    try:
        if _AI_KNOWLEDGE_FILE.exists():
            base_kb = _AI_KNOWLEDGE_FILE.read_text(encoding="utf-8")[:3500]
    except Exception:
        base_kb = ""
    parts = [p for p in (base_kb, custom_knowledge.strip()) if p]
    return "\n\n".join(parts)


class AdminAiBuilderConfigUpdate(BaseModel):
    enabled: bool | None = None
    provider: str | None = Field(default=None, pattern="^(gemini|openai|anthropic)$")
    model: str | None = Field(default=None, min_length=2, max_length=120)
    api_key: str | None = Field(default=None, max_length=256)
    price_tzs: int | None = Field(default=None, ge=0, le=50_000_000)
    duration_days: int | None = Field(default=None, ge=1, le=365)
    custom_knowledge: str | None = Field(default=None, max_length=6000)


class AdminBusinessAiSubAction(BaseModel):
    action: str = Field(pattern="^(grant|extend_7d|revoke)$")
    duration_days: int = Field(default=7, ge=1, le=365)


@router.get("/admin/ai-builder")
async def admin_get_ai_builder_overview(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    cfg = await _load_admin_ai_config()
    businesses = (
        await db.execute(select(Business).order_by(Business.created_at.desc()))
    ).scalars().all()

    safe_cfg = {
        **cfg,
        "has_custom_api_key": bool(cfg.get("api_key")),
        "has_env_gemini_key": bool(getattr(settings, "gemini_api_key", "")),
        "api_key": "",  # Never return raw API key to client
    }

    rows = []
    for b in businesses:
        ai_meta = dict((b.website_config or {}).get("aiBuilder") or {})
        rows.append(
            {
                "id": str(b.id),
                "name": b.name,
                "slug": b.slug,
                "city": b.city,
                "unlocked": bool(ai_meta.get("unlocked")),
                "price_tzs": int(ai_meta.get("price_tzs") or cfg.get("price_tzs") or AI_WEBSITE_PRICE_TZS),
                "payment_method": ai_meta.get("payment_method"),
                "payer_phone": ai_meta.get("payer_phone"),
                "payment_reference": ai_meta.get("payment_reference"),
                "unlocked_at": ai_meta.get("unlocked_at"),
                "expires_at": ai_meta.get("expires_at"),
                "generations_count": int(ai_meta.get("generations_count") or 0),
                "last_prompt": ai_meta.get("last_prompt"),
            }
        )

    return {"config": safe_cfg, "businesses": rows}


@router.patch("/admin/ai-builder/config")
async def admin_update_ai_builder_config(
    payload: AdminAiBuilderConfigUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    cfg = await _load_admin_ai_config()
    updates = payload.model_dump(exclude_unset=True)
    # Keep existing key if blank string sent
    if "api_key" in updates and not (updates["api_key"] or "").strip():
        updates.pop("api_key", None)
    cfg.update(updates)
    try:
        await redis_client.set(AI_BUILDER_ADMIN_REDIS_KEY, json.dumps(cfg))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not persist AI builder config: {exc}")

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="ADMIN_AI_BUILDER_CONFIG_UPDATED",
            entity_type="platform",
            entity_id="ai_website_builder",
            summary=f"Updated AI Website Builder: provider={cfg['provider']}, model={cfg['model']}, price={cfg['price_tzs']} TZS, days={cfg['duration_days']}, enabled={cfg['enabled']}",
        )
    )
    await db.commit()
    return {
        "status": "saved",
        "config": {
            **cfg,
            "has_custom_api_key": bool(cfg.get("api_key")),
            "has_env_gemini_key": bool(getattr(settings, "gemini_api_key", "")),
            "api_key": "",
        },
    }


@router.post("/admin/ai-builder/businesses/{business_id}/subscription")
async def admin_manage_business_ai_subscription(
    business_id: UUID,
    payload: AdminBusinessAiSubAction,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    biz = (await db.execute(select(Business).where(Business.id == business_id))).scalar_one_or_none()
    if not biz:
        raise HTTPException(status_code=404, detail="Business not found")

    admin_cfg = await _load_admin_ai_config()
    cfg = dict(biz.website_config or {})
    ai_meta = dict(cfg.get("aiBuilder") or {})
    now = datetime.now(timezone.utc)

    if payload.action == "revoke":
        ai_meta["unlocked"] = False
        ai_meta["revoked_at"] = now.isoformat()
    elif payload.action == "extend_7d":
        base_dt = now
        if ai_meta.get("expires_at"):
            try:
                parsed = datetime.fromisoformat(ai_meta["expires_at"])
                if parsed > now:
                    base_dt = parsed
            except ValueError:
                pass
        ai_meta["unlocked"] = True
        ai_meta["expires_at"] = (base_dt + timedelta(days=7)).isoformat()
    else:  # grant
        days = int(payload.duration_days or admin_cfg.get("duration_days") or 7)
        ai_meta.update(
            {
                "unlocked": True,
                "price_tzs": int(admin_cfg.get("price_tzs") or AI_WEBSITE_PRICE_TZS),
                "plan_duration_days": days,
                "scope": "single_website_only",
                "business_slug": biz.slug,
                "payment_method": ai_meta.get("payment_method") or "Admin Grant",
                "payment_reference": ai_meta.get("payment_reference") or f"ADM-{secrets.token_hex(3).upper()}",
                "unlocked_at": now.isoformat(),
                "expires_at": (now + timedelta(days=days)).isoformat(),
            }
        )

    cfg["aiBuilder"] = ai_meta
    biz.website_config = cfg
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action=f"ADMIN_AI_BUILDER_{payload.action.upper()}",
            entity_type="business",
            entity_id=str(biz.id),
            summary=f"Admin {payload.action} AI Website Builder for {biz.name}",
        )
    )
    await db.commit()
    return {"status": "ok", "business_id": str(biz.id), "aiBuilder": ai_meta}


class AiWebsiteUnlockRequest(BaseModel):
    payment_method: str = Field(default="M-Pesa", max_length=40)
    payer_phone: str = Field(min_length=9, max_length=32)
    payment_reference: str | None = Field(default=None, max_length=80)


class AiWebsiteGenerateRequest(BaseModel):
    prompt: str = Field(min_length=8, max_length=2000)


@router.post("/{business_id}/ai-website/unlock")
async def unlock_ai_website_builder(
    business_id: UUID,
    payload: AiWebsiteUnlockRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    One-time 70,000 TZS AI Website Builder license strictly scoped to THIS single business website.
    Allows iterative AI prompting until the business website is generated and published.
    """
    biz, member = await require_business_access(db, current_user, business_id, "business:manage")
    cfg = dict(biz.website_config or {})
    existing = dict(cfg.get("aiBuilder") or {})
    if existing.get("unlocked"):
        return _serialize_business(biz, member)

    ref = (payload.payment_reference or f"AIW-{secrets.token_hex(4).upper()}").strip()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=7)
    cfg["aiBuilder"] = {
        "unlocked": True,
        "price_tzs": AI_WEBSITE_PRICE_TZS,
        "plan_duration_days": 7,
        "scope": "single_website_only",
        "business_slug": biz.slug,
        "payment_method": payload.payment_method,
        "payer_phone": payload.payer_phone.strip(),
        "payment_reference": ref,
        "unlocked_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "generations_count": int(existing.get("generations_count") or 0),
    }
    biz.website_config = cfg
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="AI_WEBSITE_BUILDER_UNLOCKED",
            entity_type="business",
            entity_id=str(biz.id),
            summary=f"Unlocked AI Website Builder ({AI_WEBSITE_PRICE_TZS:,} TZS, 1 website) for {biz.name} via {payload.payment_method} ({ref})",
        )
    )
    await db.commit()
    await db.refresh(biz)
    return _serialize_business(biz, member)


def _fallback_ai_website_config(biz: Business, prompt: str) -> dict:
    p = prompt.lower()
    is_safari = any(k in p for k in ("safari", "serengeti", "4x4", "arusha", "tour", "adventure", "gold", "amber"))
    is_green = any(k in p for k in ("eco", "green", "emerald", "nature", "zanzibar"))
    is_moving = any(k in p for k in ("moving", "cargo", "truck", "logistics", "delivery", "mizigo"))
    is_sw = any(k in p for k in ("kiswahili", "swahili", "magari", "kukodisha", "tanzania"))

    template = "safari" if is_safari else ("fleet" if is_moving else "executive")
    primary = "#1C1917" if is_safari else ("#064E3B" if is_green else "#001B44")
    accent = "#D97706" if is_safari else ("#10B981" if is_green else "#007BFF")

    return {
        "template": template,
        "primaryColor": primary,
        "accentColor": accent,
        "announcementText": (
            f"Ofa Maalum: Usafiri wa uhakika {biz.city} — Weka booking mtandaoni leo!"
            if is_sw
            else f"Direct Bookings Open in {biz.city} — Instant Digital Agreements & QR Receipts"
        ),
        "heroTitle": (
            f"Safari & 4x4 Adventures with {biz.name}"
            if is_safari
            else (
                f"Fast Moving, Cargo & Fleet Hire by {biz.name}"
                if is_moving
                else f"Premium Mobility & Verified Fleet by {biz.name}"
            )
        ),
        "heroSubtitle": f"{prompt.strip()[:180]} — Serving {biz.city} and across Tanzania with transparent pricing and verified vehicles.",
        "aboutText": f"{biz.name} operates verified vehicles and professional drivers from {biz.city}, tailored for: {prompt.strip()[:260]}",
        "termsText": "Valid driving licence and NIDA/Passport required at handover. Fuel returned at the same level. Digital OTP agreement signed before pickup.",
        "showLoginButton": True,
        "loginButtonLabel": "Ingia" if is_sw else "Customer Login",
        "showRegisterButton": True,
        "registerButtonLabel": "Jisajili" if is_sw else "Create Account",
        "showWhatsAppButton": True,
        "whatsappButtonLabel": "WhatsApp",
        "heroPrimaryCtaLabel": "Tazama Magari" if is_sw else "Explore Our Fleet",
        "bookButtonLabel": "Kodi Sasa" if is_sw else "Book Now",
        "customButtons": [
            {"label": "Customer Login" if not is_sw else "Ingia Akaunti", "target": "login"},
            {"label": "Hire a Driver" if not is_sw else "Kodi Dereva", "target": "drivers"},
        ],
        "stats": [
            {"value": "100%", "label": "Verified Fleet" if not is_sw else "Magari Yaliyothibitishwa"},
            {"value": "27", "label": "Tanzania Regions" if not is_sw else "Mikoa ya Tanzania"},
            {"value": "Instant", "label": "Digital Contracts" if not is_sw else "Mikataba ya Kidijitali"},
            {"value": "4.9★", "label": "Customer Rating" if not is_sw else "Ukadiriaji wa Wateja"},
        ],
        "highlights": [
            {
                "title": "Transparent Pricing" if not is_sw else "Bei za Uwazi",
                "desc": "Clear daily, hourly, or per-km rates with zero hidden fees and instant booking quotes." if not is_sw else "Bei wazi za siku, saa au kilomita bila gharama zilizofichwa.",
            },
            {
                "title": "Verified Safety & Insurance" if not is_sw else "Usalama & Bima Kamili",
                "desc": "Every vehicle carries active commercial insurance, roadworthiness, and verified ownership." if not is_sw else "Kila gari lina bima hai ya biashara na ukaguzi kamili.",
            },
            {
                "title": "Fast Mobile Money & QR Receipts" if not is_sw else "Malipo ya Simu & Risiti QR",
                "desc": "Pay directly via M-Pesa, Airtel Money, Mixx by Yas, HaloPesa, or Cash with verifiable receipts." if not is_sw else "Lipa moja kwa moja kwa M-Pesa, Airtel, Yas, HaloPesa au Taslimu.",
            },
        ],
        "steps": [
            {"step": "01", "title": "Choose Vehicle & Dates" if not is_sw else "Chagua Gari & Tarehe", "desc": "Pick your preferred vehicle, dates, and pricing mode from live availability." if not is_sw else "Chagua gari, tarehe na aina ya bei kutoka kalenda hai."},
            {"step": "02", "title": "Sign Digital Agreement" if not is_sw else "Saini Mkataba Kidijitali", "desc": "Review terms and sign securely with a 6-digit Email OTP." if not is_sw else "Kagua masharti na saini kwa usalama kupitia OTP ya barua pepe."},
            {"step": "03", "title": "Pay & Collect Keys" if not is_sw else "Lipa & Chukua Funguo", "desc": "Confirm direct payment, receive your official QR receipt, and hand over with your 6-digit PIN." if not is_sw else "Thibitisha malipo, pata risiti ya QR na anza safari yako."},
        ],
        "faqs": [
            {"q": "What documents do I need to rent?" if not is_sw else "Nahitaji nyaraka gani kukodisha?", "a": "A valid driving licence and NIDA or Passport for identity verification." if not is_sw else "Leseni hai ya udereva na kitambulisho cha NIDA au Pasipoti."},
            {"q": "How do I pay for my booking?" if not is_sw else "Ninalipaje booking yangu?", "a": "Pay directly via M-Pesa, Airtel Money, Mixx by Yas, HaloPesa, or Cash and receive an official QR receipt." if not is_sw else "Lipa moja kwa moja kupitia M-Pesa, Airtel Money, Mixx by Yas, HaloPesa au taslimu."},
            {"q": "Can I travel upcountry?" if not is_sw else "Naweza kusafiri mikoani?", "a": "Yes! Each vehicle clearly shows its permitted Tanzania regions before you book." if not is_sw else "Ndiyo! Kila gari linaonyesha mikoa inayoruhusiwa kabla ya kuhifadhi."},
        ],
    }


@router.post("/{business_id}/ai-website/generate")
async def generate_ai_website(
    business_id: UUID,
    payload: AiWebsiteGenerateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Generate or refine a white-label business website from a natural-language prompt.
    Requires the 70,000 TZS single-website AI Builder unlock on this business.
    """
    biz, member = await require_business_access(db, current_user, business_id, "business:manage")
    admin_cfg = await _load_admin_ai_config()
    if not admin_cfg.get("enabled", True):
        raise HTTPException(status_code=503, detail="AI Website Builder is currently paused by platform admin.")

    cfg = dict(biz.website_config or {})
    ai_meta = dict(cfg.get("aiBuilder") or {})
    price_tzs = int(admin_cfg.get("price_tzs") or AI_WEBSITE_PRICE_TZS)
    if not ai_meta.get("unlocked"):
        raise HTTPException(
            status_code=402,
            detail=f"AI Website Builder requires a 1-week ({price_tzs:,} TZS) subscription for this website.",
        )
    exp_raw = ai_meta.get("expires_at")
    if exp_raw:
        try:
            if datetime.fromisoformat(exp_raw) < datetime.now(timezone.utc):
                raise HTTPException(
                    status_code=402,
                    detail="Your 7-day AI Website Builder subscription for this site has expired. Renew to prompt AI again.",
                )
        except ValueError:
            pass

    generated: dict | None = None
    provider = str(admin_cfg.get("provider") or "gemini").lower()
    model = str(admin_cfg.get("model") or getattr(settings, "gemini_model", "gemini-2.5-flash"))
    override_key = (admin_cfg.get("api_key") or "").strip()
    kb_context = _load_website_builder_knowledge(str(admin_cfg.get("custom_knowledge") or ""))

    system_msg = (
        "You are an expert brand & web designer for MyRydeLink Tanzanian car rental, safari, and moving businesses.\n"
        f"PLATFORM KNOWLEDGE:\n{kb_context}\n\n"
        "Return ONLY valid JSON (no markdown fences) with these exact keys for a FULL multi-section website: "
        "template ('executive'|'safari'|'fleet'), primaryColor (hex), accentColor (hex), "
        "announcementText (string), heroTitle (string, max 70 chars), heroSubtitle (string, max 160 chars), "
        "aboutText (string), termsText (string), showLoginButton (bool), loginButtonLabel (string), "
        "showRegisterButton (bool), registerButtonLabel (string), showWhatsAppButton (bool), "
        "whatsappButtonLabel (string), heroPrimaryCtaLabel (string), bookButtonLabel (string), "
        "customButtons (array of up to 3 objects: {label, target: 'login'|'register'|'fleet'|'drivers'|'whatsapp'}), "
        "stats (array of 4 objects: {value, label}), "
        "highlights (array of 3 objects: {title, desc}), "
        "steps (array of 3 objects: {step, title, desc}), "
        "faqs (array of 3 objects: {q, a})."
    )
    user_msg = f"Business Name: {biz.name}\nCity: {biz.city}\nCategory: {biz.category}\nUser Prompt: {payload.prompt}"

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            if provider == "anthropic" and override_key:
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": override_key,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": model,
                        "max_tokens": 1800,
                        "system": system_msg,
                        "messages": [{"role": "user", "content": user_msg}],
                    },
                )
                if resp.status_code == 200:
                    blocks = resp.json().get("content") or []
                    text_out = "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()
                    text_out = re.sub(r"^```(?:json)?\s*|\s*```$", "", text_out)
                    parsed = json.loads(text_out)
                    if isinstance(parsed, dict) and parsed.get("heroTitle"):
                        generated = parsed
            elif provider == "openai" and override_key:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {override_key}", "Content-Type": "application/json"},
                    json={
                        "model": model,
                        "temperature": 0.65,
                        "messages": [
                            {"role": "system", "content": system_msg},
                            {"role": "user", "content": user_msg},
                        ],
                    },
                )
                if resp.status_code == 200:
                    content = resp.json()["choices"][0]["message"]["content"].strip()
                    content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content)
                    parsed = json.loads(content)
                    if isinstance(parsed, dict) and parsed.get("heroTitle"):
                        generated = parsed
            else:
                # Default: Google Gemini via OpenAI-compatible endpoint
                gemini_key = override_key or getattr(settings, "gemini_api_key", "") or ""
                base_url = getattr(settings, "gemini_base_url", "https://generativelanguage.googleapis.com/v1beta/openai/")
                if gemini_key:
                    resp = await client.post(
                        f"{base_url.rstrip('/')}/chat/completions",
                        headers={"Authorization": f"Bearer {gemini_key}", "Content-Type": "application/json"},
                        json={
                            "model": model,
                            "temperature": 0.65,
                            "messages": [
                                {"role": "system", "content": system_msg},
                                {"role": "user", "content": user_msg},
                            ],
                        },
                    )
                    if resp.status_code == 200:
                        content = resp.json()["choices"][0]["message"]["content"].strip()
                        content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content)
                        parsed = json.loads(content)
                        if isinstance(parsed, dict) and parsed.get("heroTitle"):
                            generated = parsed
    except Exception:
        generated = None

    if not generated:
        generated = _fallback_ai_website_config(biz, payload.prompt)

    ai_meta["generations_count"] = int(ai_meta.get("generations_count") or 0) + 1
    ai_meta["last_prompt"] = payload.prompt.strip()
    ai_meta["last_generated_at"] = datetime.now(timezone.utc).isoformat()
    ai_meta["last_provider"] = f"{provider}:{model}"
    ai_meta["has_unpublished_draft"] = True

    # Save generated full website into draft so owner can review & refine before clicking Publish!
    merged = {
        **cfg,
        "draft": generated,
        "aiBuilder": ai_meta,
    }
    biz.website_config = merged
    await db.commit()
    await db.refresh(biz)
    return _serialize_business(biz, member)
