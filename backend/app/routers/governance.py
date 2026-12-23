from __future__ import annotations

from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user, get_optional_user
from app.database import get_db, redis_client
from app.models import (
    AuditLog,
    Booking,
    LegalDocument,
    SecurityEvent,
    SiteVisit,
    SupportTicket,
    User,
    UserConsent,
    Vehicle,
    VerificationDocument,
)
from app.routers.admin import get_platform_settings, record_audit, require_admin
from app.security import ROLE_PERMISSIONS, effective_staff_role, sanitize_text
from app.services.realtime_sync import publish_admin_event

router = APIRouter(prefix="/api/governance", tags=["governance"])

DEFAULT_LEGAL_DOCS = [
    {
        "slug": "terms_of_service",
        "title": "MyRydeLink Terms of Service & Marketplace Rules",
        "version": "v1.1",
        "summary": "Platform usage terms for renters, vehicle fleet owners, and professional drivers across Tanzania.",
        "content": (
            "1. Scope: MyRydeLink operates Tanzania's verified mobility marketplace connecting renters, fleet owners, and licensed drivers.\n"
            "2. Eligibility & KYC: All users submitting NIDA, Driving Licence, Motor Insurance, or LATRA credentials agree to genuine identity verification by MyRydeLink Compliance Administrators.\n"
            "3. Compliance & Safety: Vehicles must maintain valid commercial insurance, LATRA permits, and roadworthiness certificates. Expired compliance documents automatically pause listings.\n"
            "4. Security Deposits & e-Fines: Security deposits are governed by the digital handover/return inspection and post-return Police e-Fine reconciliation window.\n"
            "5. Account Enforcement: Fraudulent documents, abuse, or security attacks result in immediate suspension and immutable audit recording."
        ),
        "requires_consent": True,
    },
    {
        "slug": "privacy_policy",
        "title": "Privacy Policy & Tanzania PDPA Data Protection Notice",
        "version": "v1.1",
        "summary": "How MyRydeLink encrypts, protects, and restricts access to personal identity data (NIDA, licences, receipts).",
        "content": (
            "1. Data Minimization: MyRydeLink collects only identity, contact, and compliance details required for safe vehicle rentals and regulatory compliance.\n"
            "2. Encryption at Rest & Transit: Uploaded NIDA, Driving Licence, Insurance, and LATRA files are stored encrypted (RVENC1 Encrypt-then-MAC) in private non-public storage.\n"
            "3. Strict Access Control (RBAC/ABAC/DAC): Private identity documents are accessible strictly by the document owner and cleared Compliance Administrators; Support Agents view masked metadata only.\n"
            "4. Visitor Telemetry: Traffic analytics use daily salted anonymous hashes without storing raw personal browsing identities.\n"
            "5. Data Rights: Users may export their account data or request deletion at any time from Account Settings."
        ),
        "requires_consent": True,
    },
    {
        "slug": "kyc_consent",
        "title": "Identity & Document Verification Consent (NIDA / Licence / LATRA)",
        "version": "v1.0",
        "summary": "Explicit user authorization allowing MyRydeLink admins to verify submitted NIDA, Driving Licence, Insurance, and LATRA documents.",
        "content": (
            "By submitting your NIDA / National ID, Driving Licence, Motor Insurance certificate, or LATRA permit number and image, "
            "you explicitly consent to MyRydeLink Platform Administrators reviewing, verifying, and retaining timestamped audit logs of your verification status "
            "for marketplace trust, fraud prevention, and statutory compliance."
        ),
        "requires_consent": True,
    },
    {
        "slug": "rental_liability",
        "title": "Digital Handover, Deposit & Dispute Arbitration Policy",
        "version": "v1.0",
        "summary": "Rules governing 2-step handover PINs, SHA-256 digital contracts, damage evidence, and admin dispute rulings.",
        "content": (
            "1. Digital Agreements: Every booking generates a tamper-evident SHA-256 agreement hash upon mutual owner and renter execution.\n"
            "2. Handover & Return Inspections: Odometer, fuel level, exterior/interior condition, and photos recorded at handover form the binding baseline.\n"
            "3. Dispute Arbitration: Platform Administrators may freeze deposits under DISPUTE_HOLD and issue auditable settlements based on documented inspection & e-Fine evidence."
        ),
        "requires_consent": False,
    },
]


async def ensure_default_legal_docs(db: AsyncSession) -> None:
    existing_slugs = set((await db.execute(select(LegalDocument.slug))).scalars().all())
    added = False
    for doc in DEFAULT_LEGAL_DOCS:
        if doc["slug"] not in existing_slugs:
            db.add(
                LegalDocument(
                    slug=doc["slug"],
                    title=doc["title"],
                    version=doc["version"],
                    summary=doc["summary"],
                    content=doc["content"],
                    requires_consent=doc["requires_consent"],
                    is_active=True,
                    updated_by_name="MyRydeLink System",
                )
            )
            added = True
    if added:
        await db.commit()


# ==============================================================================
# 1. VISITOR TELEMETRY & TRAFFIC VS SIGNUP CONVERSION ANALYTICS
# ==============================================================================


class VisitTrackRequest(BaseModel):
    path: str = Field(default="/", max_length=255)
    referrer: str | None = Field(default=None, max_length=255)
    device_type: str = Field(default="desktop", pattern="^(desktop|mobile|tablet)$")
    session_key: str | None = Field(default=None, max_length=120)


@router.post("/visit")
async def record_site_visit(
    payload: VisitTrackRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    """Privacy-preserving page visit tracker (salted daily hash, no raw IP stored)."""
    ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")).split(",")[0].strip()
    ua = (request.headers.get("user-agent") or "")[:160]
    day_salt = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    raw_fp = f"{day_salt}|{payload.session_key or ip}|{ua}"
    visitor_hash = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()[:40]

    clean_path = (payload.path.split("?")[0] or "/")[:255]
    db.add(
        SiteVisit(
            visitor_hash=visitor_hash,
            user_id=current_user.id if current_user else None,
            path=clean_path,
            referrer=sanitize_text(payload.referrer, max_len=255),
            device_type=payload.device_type,
        )
    )
    await db.commit()
    return {"recorded": True}


@router.get("/admin/traffic")
async def admin_traffic_and_signups(
    days: int = Query(default=30, ge=7, le=365),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    """Visited users vs. accounts created totals, conversion funnel, device mix & time-series graphs."""
    now = datetime.now(timezone.utc)
    today = now.date()
    start_date = today - timedelta(days=days - 1)

    visits_all = (await db.execute(select(SiteVisit))).scalars().all()
    users_all = (await db.execute(select(User))).scalars().all()

    total_visits_all_time = len(visits_all)
    unique_visitors_all_time = len({v.visitor_hash for v in visits_all})
    total_accounts_all_time = len(users_all)

    # Time-series buckets
    bucket_size = 1 if days <= 30 else (3 if days <= 90 else 14)
    buckets: list[dict] = []
    bucket_map: dict = {}
    bucket_unique_sets: list[set[str]] = []

    cursor = start_date
    while cursor <= today:
        b_end = min(cursor + timedelta(days=bucket_size - 1), today)
        idx = len(buckets)
        buckets.append(
            {
                "date": cursor.isoformat(),
                "end_date": b_end.isoformat(),
                "label": cursor.strftime("%b %d"),
                "visits": 0,
                "unique_visitors": 0,
                "accounts_created": 0,
                "authenticated_visits": 0,
            }
        )
        bucket_unique_sets.append(set())
        d = cursor
        while d <= b_end:
            bucket_map[d] = idx
            d += timedelta(days=1)
        cursor = b_end + timedelta(days=1)

    period_visits = 0
    period_unique_set: set[str] = set()
    period_signups = 0
    path_counts: dict[str, int] = defaultdict(int)
    device_counts: dict[str, int] = defaultdict(int)

    for v in visits_all:
        v_date = v.created_at.date() if v.created_at else today
        path_counts[v.path or "/"] += 1
        device_counts[v.device_type or "desktop"] += 1
        idx = bucket_map.get(v_date)
        if idx is not None:
            period_visits += 1
            period_unique_set.add(v.visitor_hash)
            buckets[idx]["visits"] += 1
            bucket_unique_sets[idx].add(v.visitor_hash)
            if v.user_id:
                buckets[idx]["authenticated_visits"] += 1

    for idx, s in enumerate(bucket_unique_sets):
        buckets[idx]["unique_visitors"] = len(s)

    for u in users_all:
        if u.created_at:
            idx = bucket_map.get(u.created_at.date())
            if idx is not None:
                period_signups += 1
                buckets[idx]["accounts_created"] += 1

    # Today stats
    today_visits = sum(1 for v in visits_all if v.created_at and v.created_at.date() == today)
    today_unique = len({v.visitor_hash for v in visits_all if v.created_at and v.created_at.date() == today})
    today_signups = sum(1 for u in users_all if u.created_at and u.created_at.date() == today)

    conv_base = max(len(period_unique_set), period_signups, 1)
    period_conversion_pct = round((period_signups / conv_base) * 100, 1) if period_signups else 0.0

    top_pages = sorted(
        [{"path": p, "visits": c} for p, c in path_counts.items()],
        key=lambda x: x["visits"],
        reverse=True,
    )[:8]

    dev_total = sum(device_counts.values()) or 1
    devices = [
        {
            "device": d,
            "count": device_counts[d],
            "pct": round((device_counts[d] / dev_total) * 100, 1) if visits_all else 0.0,
        }
        for d in ("desktop", "mobile", "tablet")
    ]

    return {
        "range_days": days,
        "summary": {
            "total_visits_all_time": total_visits_all_time,
            "unique_visitors_all_time": unique_visitors_all_time,
            "total_accounts_all_time": total_accounts_all_time,
            "period_visits": period_visits,
            "period_unique_visitors": len(period_unique_set),
            "period_accounts_created": period_signups,
            "period_conversion_pct": period_conversion_pct,
            "today_visits": today_visits,
            "today_unique_visitors": today_unique,
            "today_signups": today_signups,
        },
        "timeseries": buckets,
        "top_pages": top_pages,
        "devices": devices,
    }


# ==============================================================================
# 2. TERMS & CONDITIONS, PRIVACY POLICY & USER CONSENTS MANAGEMENT
# ==============================================================================


class LegalDocUpdateRequest(BaseModel):
    title: str = Field(min_length=4, max_length=180)
    version: str = Field(min_length=1, max_length=32)
    summary: str = Field(min_length=5, max_length=600)
    content: str = Field(min_length=20, max_length=20000)
    requires_consent: bool = True
    is_active: bool = True


@router.get("/legal")
async def list_public_legal_documents(
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    await ensure_default_legal_docs(db)
    docs = (
        await db.execute(select(LegalDocument).where(LegalDocument.is_active.is_(True)).order_by(LegalDocument.slug))
    ).scalars().all()

    accepted_map: dict[str, str] = {}
    if current_user:
        consents = (
            await db.execute(select(UserConsent).where(UserConsent.user_id == current_user.id))
        ).scalars().all()
        for c in consents:
            accepted_map[f"{c.document_slug}:{c.document_version}"] = c.accepted_at.isoformat()

    return [
        {
            "id": str(d.id),
            "slug": d.slug,
            "title": d.title,
            "version": d.version,
            "summary": d.summary,
            "content": d.content,
            "requires_consent": d.requires_consent,
            "effective_at": d.effective_at.isoformat() if d.effective_at else None,
            "accepted_at": accepted_map.get(f"{d.slug}:{d.version}"),
            "user_accepted": f"{d.slug}:{d.version}" in accepted_map,
        }
        for d in docs
    ]


@router.post("/legal/{slug}/accept")
async def accept_legal_document(
    slug: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await ensure_default_legal_docs(db)
    doc = (await db.execute(select(LegalDocument).where(LegalDocument.slug == slug))).scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail="Legal document not found")

    existing = (
        await db.execute(
            select(UserConsent).where(
                UserConsent.user_id == current_user.id,
                UserConsent.document_slug == doc.slug,
                UserConsent.document_version == doc.version,
            )
        )
    ).scalar_one_or_none()
    if existing:
        return {"accepted": True, "version": doc.version, "accepted_at": existing.accepted_at.isoformat()}

    ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")).split(",")[0].strip()[:64]
    ua = (request.headers.get("user-agent") or "")[:255]
    consent = UserConsent(
        user_id=current_user.id,
        document_id=doc.id,
        document_slug=doc.slug,
        document_version=doc.version,
        ip_address=ip,
        user_agent=ua,
    )
    db.add(consent)
    await db.commit()
    await db.refresh(consent)
    await publish_admin_event(
        "consent_accepted",
        {"user_id": str(current_user.id), "slug": doc.slug, "version": doc.version},
    )
    return {"accepted": True, "version": doc.version, "accepted_at": consent.accepted_at.isoformat()}


@router.get("/admin/legal")
async def admin_list_legal_and_consents(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    await ensure_default_legal_docs(db)
    docs = (await db.execute(select(LegalDocument).order_by(LegalDocument.slug))).scalars().all()
    total_users = (await db.execute(select(func.count(User.id)))).scalar_one() or 0
    consents_all = (
        await db.execute(
            select(UserConsent).options(selectinload(UserConsent.user)).order_by(desc(UserConsent.accepted_at)).limit(100)
        )
    ).scalars().all()

    counts_by_slug_ver: dict[str, int] = defaultdict(int)
    all_consent_pairs = (
        await db.execute(select(UserConsent.document_slug, UserConsent.document_version, UserConsent.user_id))
    ).all()
    seen_pairs: set[tuple] = set()
    for slug, ver, uid in all_consent_pairs:
        key = (slug, ver, str(uid))
        if key not in seen_pairs:
            seen_pairs.add(key)
            counts_by_slug_ver[f"{slug}:{ver}"] += 1

    return {
        "total_users": total_users,
        "documents": [
            {
                "id": str(d.id),
                "slug": d.slug,
                "title": d.title,
                "version": d.version,
                "summary": d.summary,
                "content": d.content,
                "requires_consent": d.requires_consent,
                "is_active": d.is_active,
                "updated_by_name": d.updated_by_name,
                "effective_at": d.effective_at.isoformat() if d.effective_at else None,
                "updated_at": d.updated_at.isoformat() if d.updated_at else None,
                "accepted_count": counts_by_slug_ver.get(f"{d.slug}:{d.version}", 0),
                "acceptance_pct": round(
                    (counts_by_slug_ver.get(f"{d.slug}:{d.version}", 0) / total_users) * 100, 1
                )
                if total_users > 0
                else 0.0,
            }
            for d in docs
        ],
        "recent_consents": [
            {
                "id": str(c.id),
                "user_name": c.user.full_name if c.user else "Unknown",
                "user_email": c.user.email if c.user else "",
                "document_slug": c.document_slug,
                "document_version": c.document_version,
                "ip_address": c.ip_address,
                "accepted_at": c.accepted_at.isoformat() if c.accepted_at else None,
            }
            for c in consents_all[:25]
        ],
    }


@router.put("/admin/legal/{slug}")
async def admin_upsert_legal_document(
    slug: str,
    payload: LegalDocUpdateRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    await ensure_default_legal_docs(db)
    clean_slug = slug.strip().lower().replace(" ", "_")[:60]
    doc = (await db.execute(select(LegalDocument).where(LegalDocument.slug == clean_slug))).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    clean_title = sanitize_text(payload.title, max_len=180) or payload.title.strip()
    clean_version = sanitize_text(payload.version, max_len=32) or payload.version.strip()
    clean_summary = sanitize_text(payload.summary, max_len=600) or payload.summary.strip()
    clean_content = sanitize_text(payload.content, max_len=20000) or payload.content.strip()

    if doc:
        doc.title = clean_title
        doc.version = clean_version
        doc.summary = clean_summary
        doc.content = clean_content
        doc.requires_consent = payload.requires_consent
        doc.is_active = payload.is_active
        doc.updated_by_id = admin.id
        doc.updated_by_name = admin.full_name
        doc.effective_at = now
        doc.updated_at = now
    else:
        doc = LegalDocument(
            slug=clean_slug,
            title=clean_title,
            version=clean_version,
            summary=clean_summary,
            content=clean_content,
            requires_consent=payload.requires_consent,
            is_active=payload.is_active,
            updated_by_id=admin.id,
            updated_by_name=admin.full_name,
            effective_at=now,
            updated_at=now,
        )
        db.add(doc)

    await record_audit(
        db,
        admin,
        action="LEGAL_DOCUMENT_PUBLISHED",
        entity_type="settings",
        entity_id=clean_slug,
        summary=f"Published {clean_title} ({clean_version}) · requires_consent={payload.requires_consent}",
        meta={"slug": clean_slug, "version": clean_version},
    )
    await db.commit()
    return {"status": "ok", "slug": clean_slug, "version": clean_version}


# ==============================================================================
# 3. OWASP SECURITY CENTER, THREAT MONITORING & RBAC/ABAC/DAC POSTURE
# ==============================================================================


@router.get("/admin/security/overview")
async def admin_security_overview(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    now = datetime.now(timezone.utc)
    since_24h = now - timedelta(hours=24)
    since_7d = now - timedelta(days=7)

    events = (
        await db.execute(select(SecurityEvent).order_by(desc(SecurityEvent.created_at)).limit(150))
    ).scalars().all()
    users_all = (await db.execute(select(User))).scalars().all()
    docs_all = (await db.execute(select(VerificationDocument))).scalars().all()

    blocked_24h = sum(1 for e in events if e.blocked and e.created_at and e.created_at >= since_24h)
    blocked_7d = sum(1 for e in events if e.blocked and e.created_at and e.created_at >= since_7d)
    critical_7d = sum(
        1 for e in events if e.severity in ("HIGH", "CRITICAL") and e.created_at and e.created_at >= since_7d
    )

    by_type: dict[str, int] = defaultdict(int)
    for e in events:
        by_type[e.event_type] += 1

    # Password hashing telemetry
    scrypt_users = sum(1 for u in users_all if (u.password_hash or "").startswith("scrypt$"))
    pbkdf2_users = sum(1 for u in users_all if (u.password_hash or "").startswith("pbkdf2_sha256$"))

    # Encrypted files telemetry
    priv_dir = Path("/app/private_verifications")
    total_files = 0
    encrypted_files = 0
    if priv_dir.exists():
        for p in priv_dir.iterdir():
            if p.is_file():
                total_files += 1
                try:
                    if p.read_bytes()[:6] == b"RVENC1":
                        encrypted_files += 1
                except Exception:
                    pass

    # Staff role distribution
    role_counts: dict[str, int] = defaultdict(int)
    for u in users_all:
        role_counts[effective_staff_role(u)] += 1

    redis_ok = False
    try:
        redis_ok = bool(await redis_client.ping())
    except Exception:
        pass

    owasp_controls = [
        {
            "id": "A01",
            "name": "Broken Access Control (RBAC + ABAC + DAC)",
            "status": "ACTIVE",
            "control": "5-tier RBAC roles, ABAC suspended/sensitivity checks, DAC owner-scoped private KYC & support tickets",
        },
        {
            "id": "A02",
            "name": "Cryptographic Failures (Encryption & scrypt)",
            "status": "ACTIVE",
            "control": f"Memory-hard scrypt (N=32768) with auto-upgrade ({scrypt_users} scrypt / {pbkdf2_users} legacy PBKDF2); RVENC1 Encrypt-then-MAC at rest for private KYC images",
        },
        {
            "id": "A03",
            "name": "Injection & XSS Protection",
            "status": "ACTIVE",
            "control": "Parameterized SQLAlchemy ORM + WAF SQLi/XSS query inspector + HTML/script input sanitization",
        },
        {
            "id": "A04",
            "name": "Insecure Design & Real-Time Privacy",
            "status": "ACTIVE",
            "control": "Short-lived scoped ephemeral SSE/image tickets (zero JWT in URL logs) + masked PII on real-time channels",
        },
        {
            "id": "A05",
            "name": "Security Misconfiguration & MITM Defense",
            "status": "ACTIVE",
            "control": "HSTS preload, CSP frame-ancestors 'none', X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy, Permissions-Policy",
        },
        {
            "id": "A07",
            "name": "Auth & Session Security (Brute-Force + Timeout)",
            "status": "ACTIVE",
            "control": "5-min idle Redis-revoked sessions, 20 req/min auth rate limiter, password complexity enforcement",
        },
        {
            "id": "A08",
            "name": "CSRF & Integrity Protection",
            "status": "ACTIVE",
            "control": "Null-origin mutation blocking, Bearer-token auth isolation, SHA-256 digital contracts & HMAC file tags",
        },
        {
            "id": "A09",
            "name": "Security Logging & Monitoring",
            "status": "ACTIVE",
            "control": "Immutable AuditLog + real-time SecurityEvent feed streaming threats live to Admin Security Center",
        },
        {
            "id": "A10",
            "name": "SSRF & Anti-DDoS Protection",
            "status": "ACTIVE",
            "control": f"Private/metadata IP URL validator (SSRF) + Redis sliding-window DDoS burst limiter (360 req/min, Redis={'Online' if redis_ok else 'Fallback'}) + 12 MB payload guard",
        },
    ]

    # Compute security posture score
    score = 92
    if not redis_ok:
        score -= 8
    if total_files > 0 and encrypted_files < total_files:
        score -= 4
    if critical_7d > 10:
        score -= 5
    score = max(55, min(100, score))

    return {
        "posture_score": score,
        "summary": {
            "blocked_24h": blocked_24h,
            "blocked_7d": blocked_7d,
            "high_critical_7d": critical_7d,
            "total_events": len(events),
            "scrypt_users": scrypt_users,
            "legacy_pbkdf2_users": pbkdf2_users,
            "encrypted_kyc_files": encrypted_files,
            "total_kyc_files": total_files,
            "total_verification_docs": len(docs_all),
            "redis_rate_limiter_active": redis_ok,
        },
        "events_by_type": [{"type": k, "count": v} for k, v in sorted(by_type.items(), key=lambda x: x[1], reverse=True)],
        "owasp_controls": owasp_controls,
        "rbac_matrix": [
            {
                "role": role,
                "users_count": role_counts.get(role, 0),
                "permissions": sorted(list(perms)),
            }
            for role, perms in ROLE_PERMISSIONS.items()
        ],
        "recent_events": [
            {
                "id": str(e.id),
                "event_type": e.event_type,
                "severity": e.severity,
                "ip_address": e.ip_address,
                "method": e.method,
                "path": e.path,
                "summary": e.summary,
                "blocked": e.blocked,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events[:40]
        ],
    }


@router.post("/admin/security/encrypt-legacy-files")
async def admin_encrypt_legacy_kyc_files(
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """One-click Admin remediation: encrypts any legacy unencrypted verification images on disk with RVENC1."""
    from app.security import encrypt_file_bytes

    docs = (
        await db.execute(select(VerificationDocument).where(VerificationDocument.image_path.is_not(None)))
    ).scalars().all()
    priv_dir = Path("/app/private_verifications")
    upgraded = 0
    for d in docs:
        fp = priv_dir / Path(d.image_path).name
        if fp.exists():
            raw = fp.read_bytes()
            if not raw.startswith(b"RVENC1"):
                fp.write_bytes(encrypt_file_bytes(raw, aad=f"kyc:{d.user_id}:{d.doc_type}"))
                upgraded += 1

    await record_audit(
        db,
        admin,
        action="SECURITY_FILE_ENCRYPTION_SWEEP",
        entity_type="settings",
        entity_id="security",
        summary=f"Encrypted {upgraded} legacy KYC file(s) at rest with RVENC1 Encrypt-then-MAC.",
    )
    await db.commit()
    return {"encrypted_count": upgraded}


# ==============================================================================
# 4. EXECUTIVE REPORT GENERATOR (CSV & JSON)
# ==============================================================================


@router.get("/admin/reports/generate")
async def admin_generate_report(
    report_type: str = Query(
        default="growth_visitors",
        pattern="^(growth_visitors|users_kyc|financial_bookings|security_audit)$",
    ),
    days: int = Query(default=30, ge=7, le=365),
    export_format: str = Query(default="json", pattern="^(json|csv)$"),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    now = datetime.now(timezone.utc)
    rows: list[dict] = []
    title = ""
    summary_kpis: dict = {}

    if report_type == "growth_visitors":
        title = f"MyRydeLink Visitor Traffic & Account Creation Report ({days}D)"
        traffic = await admin_traffic_and_signups(days=days, db=db, _admin=admin)
        summary_kpis = traffic["summary"]
        rows = [
            {
                "Date": pt["date"],
                "Page_Visits": pt["visits"],
                "Unique_Visitors": pt["unique_visitors"],
                "Accounts_Created": pt["accounts_created"],
                "Authenticated_Visits": pt["authenticated_visits"],
            }
            for pt in traffic["timeseries"]
        ]
    elif report_type == "users_kyc":
        title = "MyRydeLink Users & KYC Compliance Verification Report"
        users = (await db.execute(select(User).order_by(desc(User.created_at)))).scalars().all()
        docs = (await db.execute(select(VerificationDocument))).scalars().all()
        docs_by_user: dict[str, list[VerificationDocument]] = defaultdict(list)
        for d in docs:
            docs_by_user[str(d.user_id)].append(d)
        summary_kpis = {
            "total_users": len(users),
            "verified_users": sum(1 for u in users if u.verification_status == "VERIFIED"),
            "pending_users": sum(1 for u in users if u.verification_status == "PENDING_REVIEW"),
            "total_verification_documents": len(docs),
            "pending_documents": sum(1 for d in docs if d.status == "PENDING_REVIEW"),
        }
        rows = [
            {
                "Full_Name": u.full_name,
                "Email": u.email,
                "Account_Type": u.account_type,
                "Staff_Role": effective_staff_role(u),
                "City": u.city or "",
                "Verification_Status": u.verification_status,
                "Has_NIDA": "Yes" if u.nida_or_passport else "No",
                "Has_Driving_Licence": "Yes" if u.driving_licence_no else "No",
                "Docs_Submitted": len(docs_by_user[str(u.id)]),
                "Joined_At": u.created_at.isoformat() if u.created_at else "",
            }
            for u in users
        ]
    elif report_type == "financial_bookings":
        title = f"MyRydeLink Financial GMV & Bookings Audit Report ({days}D)"
        cfg = await get_platform_settings(db)
        comm_pct = float(cfg.get("fleet_pro_commission_pct", 6.0)) / 100.0
        bookings = (
            await db.execute(
                select(Booking)
                .options(selectinload(Booking.vehicle), selectinload(Booking.renter), selectinload(Booking.owner))
                .order_by(desc(Booking.created_at))
            )
        ).scalars().all()
        total_gmv = sum(b.base_amount_tzs + b.addons_amount_tzs + b.one_way_fee_tzs for b in bookings if b.status != "CANCELLED")
        summary_kpis = {
            "total_bookings": len(bookings),
            "active_bookings": sum(1 for b in bookings if b.status == "ACTIVE"),
            "completed_bookings": sum(1 for b in bookings if b.status == "COMPLETED"),
            "disputed_bookings": sum(1 for b in bookings if b.status == "DISPUTED"),
            "gross_gmv_tzs": total_gmv,
            "estimated_commission_tzs": int(round(total_gmv * comm_pct)),
        }
        rows = [
            {
                "Booking_Ref": b.booking_ref,
                "Vehicle": b.vehicle.title if b.vehicle else "",
                "Plate": b.vehicle.plate_number if b.vehicle else "",
                "Renter": b.renter.full_name if b.renter else "",
                "Owner": (b.owner.business_name or b.owner.full_name) if b.owner else "",
                "Status": b.status,
                "Payment_Method": b.payment_method,
                "Total_TZS": b.total_amount_tzs,
                "Deposit_TZS": b.deposit_tzs,
                "Deposit_Status": b.deposit_status,
                "Start_Date": b.start_date.isoformat(),
                "End_Date": b.end_date.isoformat(),
            }
            for b in bookings
        ]
    else:
        title = "MyRydeLink OWASP Security & Threat Mitigation Audit Report"
        sec = await admin_security_overview(db=db, _admin=admin)
        summary_kpis = {"posture_score": sec["posture_score"], **sec["summary"]}
        rows = [
            {
                "Timestamp": e["created_at"] or "",
                "Event_Type": e["event_type"],
                "Severity": e["severity"],
                "Blocked": "YES" if e["blocked"] else "NO",
                "IP_Address": e["ip_address"] or "",
                "Method": e["method"] or "",
                "Path": e["path"] or "",
                "Summary": e["summary"],
            }
            for e in sec["recent_events"]
        ]

    await record_audit(
        db,
        admin,
        action="EXECUTIVE_REPORT_GENERATED",
        entity_type="report",
        entity_id=report_type,
        summary=f"Generated {title} ({export_format.upper()}, {len(rows)} rows)",
    )
    await db.commit()

    if export_format == "csv":
        buf = io.StringIO()
        if rows:
            writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        else:
            writer = csv.writer(buf)
            writer.writerow(["Info"])
            writer.writerow(["No records in selected range"])
        filename = f"rovanta_{report_type}_{now.strftime('%Y%m%d_%H%M')}.csv"
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return {
        "title": title,
        "report_type": report_type,
        "generated_at": now.isoformat(),
        "generated_by": admin.full_name,
        "range_days": days,
        "summary": summary_kpis,
        "row_count": len(rows),
        "rows": rows,
    }
