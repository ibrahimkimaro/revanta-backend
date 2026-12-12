from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timezone
from pathlib import Path
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user, get_user_from_token_str
from app.config import settings
from app.database import get_db
from app.models import AuditLog, Notification, SecurityEvent, User, Vehicle, VerificationDocument
from app.routers.admin import record_audit, require_admin
from app.routers.uploads import _matches_magic
from app.schemas import UserPublic
from app.security import (
    decrypt_file_bytes,
    encrypt_file_bytes,
    evaluate_abac_policy,
    mask_sensitive,
    sanitize_text,
    validate_ephemeral_ticket,
)
from app.services.email_service import fire_and_forget_email
from app.services.realtime_sync import publish_admin_event, publish_user_event

router = APIRouter(prefix="/api/verifications", tags=["verifications"])

PRIVATE_VERIFICATIONS_DIR = Path("/app/private_verifications")
ALLOWED_IMAGE_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
}
MAX_FILE_BYTES = 8 * 1024 * 1024  # 8 MB

# Extensible registry of verification categories (add more submenus here anytime)
VERIFICATION_DOC_REGISTRY: dict[str, dict] = {
    "nida": {
        "key": "nida",
        "label": "NIDA / National ID",
        "short_label": "NIDA",
        "description": "Tanzania National Identification Authority (NIDA) number & ID card image",
        "number_label": "NIDA / Passport Number",
        "number_placeholder": "19920415-14102-00018-22",
        "requires_expiry": False,
        "vehicle_optional": False,
    },
    "driving_licence": {
        "key": "driving_licence",
        "label": "Driving Licence",
        "short_label": "Driving Licence",
        "description": "Valid Tanzania or International Driving Licence number & card photo",
        "number_label": "Driving Licence Number",
        "number_placeholder": "TZ-DL-4001829301",
        "requires_expiry": True,
        "vehicle_optional": False,
    },
    "insurance": {
        "key": "insurance",
        "label": "Motor Insurance",
        "short_label": "Insurance",
        "description": "Commercial Hire & Reward motor insurance policy number & certificate image",
        "number_label": "Insurance Policy / Sticker Number",
        "number_placeholder": "TIRA-INS-2026-884210",
        "requires_expiry": True,
        "vehicle_optional": True,
    },
    "latra": {
        "key": "latra",
        "label": "LATRA Licence",
        "short_label": "LATRA",
        "description": "Land Transport Regulatory Authority (LATRA) commercial permit number & document photo",
        "number_label": "LATRA Licence / Permit Number",
        "number_placeholder": "LATRA-TZ-2026-004912",
        "requires_expiry": True,
        "vehicle_optional": True,
    },
}


class AdminVerificationReviewRequest(BaseModel):
    status: str = Field(pattern="^(VERIFIED|REJECTED|PENDING_REVIEW|EXPIRED)$")
    admin_note: str | None = Field(default=None, max_length=1000)


def _serialize_doc(doc: VerificationDocument) -> dict:
    meta = VERIFICATION_DOC_REGISTRY.get(doc.doc_type, {})
    u = doc.user
    v = doc.vehicle
    return {
        "id": str(doc.id),
        "user_id": str(doc.user_id),
        "vehicle_id": str(doc.vehicle_id) if doc.vehicle_id else None,
        "doc_type": doc.doc_type,
        "doc_label": meta.get("label", doc.doc_type.replace("_", " ").title()),
        "document_number": doc.document_number,
        "has_image": bool(doc.image_path),
        "image_filename": doc.image_filename,
        "image_mime": doc.image_mime,
        "image_endpoint": f"/api/verifications/{doc.id}/image" if doc.image_path else None,
        "expires_at": doc.expires_at.isoformat() if doc.expires_at else None,
        "status": doc.status,
        "admin_note": doc.admin_note,
        "reviewed_by_name": doc.reviewed_by_name,
        "submitted_at": doc.submitted_at.isoformat() if doc.submitted_at else None,
        "reviewed_at": doc.reviewed_at.isoformat() if doc.reviewed_at else None,
        "updated_at": doc.updated_at.isoformat() if doc.updated_at else None,
        "user_name": u.full_name if u else "Unknown",
        "user_business_name": u.business_name if u else None,
        "user_email": u.email if u else "",
        "user_phone": u.phone if u else None,
        "user_city": u.city if u else None,
        "user_account_type": u.account_type if u else "individual",
        "user_verification_status": u.verification_status if u else "UNVERIFIED",
        "vehicle_title": v.title if v else None,
        "vehicle_plate": v.plate_number if v else None,
    }


@router.get("/types")
async def list_verification_types():
    return list(VERIFICATION_DOC_REGISTRY.values())


@router.get("/me")
async def list_my_verification_documents(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        await db.execute(
            select(VerificationDocument)
            .options(selectinload(VerificationDocument.user), selectinload(VerificationDocument.vehicle))
            .where(VerificationDocument.user_id == current_user.id)
            .order_by(desc(VerificationDocument.updated_at))
        )
    ).scalars().all()
    return [_serialize_doc(r) for r in rows]


@router.post("/submit")
async def submit_verification_document(
    doc_type: str = Form(...),
    document_number: str = Form(...),
    expires_at: str | None = Form(default=None),
    vehicle_id: str | None = Form(default=None),
    file: UploadFile | None = File(default=None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    clean_type = doc_type.strip().lower()
    if clean_type not in VERIFICATION_DOC_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported verification document type: {doc_type}",
        )

    clean_number = document_number.strip()
    if len(clean_number) < 3:
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid document number (at least 3 characters).",
        )

    parsed_expiry: date | None = None
    if expires_at and expires_at.strip():
        try:
            parsed_expiry = date.fromisoformat(expires_at.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid expiry date format (expected YYYY-MM-DD).")

    parsed_vehicle_id: UUID | None = None
    linked_vehicle: Vehicle | None = None
    if vehicle_id and vehicle_id.strip():
        try:
            parsed_vehicle_id = UUID(vehicle_id.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid vehicle_id.")
        linked_vehicle = (
            await db.execute(
                select(Vehicle).where(
                    Vehicle.id == parsed_vehicle_id,
                    Vehicle.owner_id == current_user.id,
                )
            )
        ).scalar_one_or_none()
        if not linked_vehicle:
            raise HTTPException(status_code=404, detail="Selected vehicle not found in your fleet.")

    # Look for existing document for this user + doc_type (+ vehicle_id)
    stmt = select(VerificationDocument).where(
        VerificationDocument.user_id == current_user.id,
        VerificationDocument.doc_type == clean_type,
    )
    if parsed_vehicle_id:
        stmt = stmt.where(VerificationDocument.vehicle_id == parsed_vehicle_id)
    else:
        stmt = stmt.where(VerificationDocument.vehicle_id.is_(None))
    existing = (await db.execute(stmt)).scalar_one_or_none()

    stored_name: str | None = existing.image_path if existing else None
    stored_filename: str | None = existing.image_filename if existing else None
    stored_mime: str | None = existing.image_mime if existing else None

    if file is not None and file.filename:
        content_type = (file.content_type or "").split(";")[0].strip().lower()
        ext = ALLOWED_IMAGE_TYPES.get(content_type)
        if not ext:
            raise HTTPException(
                status_code=400,
                detail="Document file must be a JPG, PNG, WEBP image, or PDF.",
            )
        data = await file.read()
        if not data or len(data) > MAX_FILE_BYTES:
            raise HTTPException(status_code=400, detail="Document file must be smaller than 8 MB.")
        if not _matches_magic(data, ext):
            raise HTTPException(
                status_code=400,
                detail="Uploaded file bytes do not match the declared image/PDF format.",
            )
        PRIVATE_VERIFICATIONS_DIR.mkdir(parents=True, exist_ok=True)
        stored_name = f"kyc_{clean_type}_{secrets.token_hex(14)}{ext}"
        # Encrypt sensitive verification image/PDF at rest with Encrypt-then-MAC (RVENC1)
        encrypted_blob = encrypt_file_bytes(data, aad=f"kyc:{current_user.id}:{clean_type}")
        (PRIVATE_VERIFICATIONS_DIR / stored_name).write_bytes(encrypted_blob)
        stored_filename = sanitize_text(file.filename or stored_name, max_len=220) or stored_name
        stored_mime = content_type

    if not stored_name:
        raise HTTPException(
            status_code=400,
            detail="Please upload a clear photo or PDF image of the document for admin verification.",
        )

    now = datetime.now(timezone.utc)
    if existing:
        existing.document_number = clean_number
        existing.image_path = stored_name
        existing.image_filename = stored_filename
        existing.image_mime = stored_mime
        existing.expires_at = parsed_expiry
        existing.status = "PENDING_REVIEW"
        existing.admin_note = None
        existing.submitted_at = now
        existing.updated_at = now
        doc = existing
    else:
        doc = VerificationDocument(
            user_id=current_user.id,
            vehicle_id=parsed_vehicle_id,
            doc_type=clean_type,
            document_number=clean_number,
            image_path=stored_name,
            image_filename=stored_filename,
            image_mime=stored_mime,
            expires_at=parsed_expiry,
            status="PENDING_REVIEW",
            submitted_at=now,
            updated_at=now,
        )
        db.add(doc)
        await db.flush()

    # Keep User & Vehicle fields synchronized with submitted credentials
    if clean_type == "nida":
        current_user.nida_or_passport = clean_number
    elif clean_type == "driving_licence":
        current_user.driving_licence_no = clean_number
    elif clean_type == "insurance" and linked_vehicle and parsed_expiry:
        linked_vehicle.insurance_expires_at = parsed_expiry
    elif clean_type == "latra" and linked_vehicle and parsed_expiry:
        linked_vehicle.latra_expires_at = parsed_expiry

    if not current_user.is_admin and clean_type in ("nida", "driving_licence"):
        current_user.verification_status = "PENDING_REVIEW"
        current_user.kyc_submitted_at = now
        current_user.kyc_review_note = None

    doc_label = VERIFICATION_DOC_REGISTRY[clean_type]["label"]

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="VERIFICATION_DOC_SUBMITTED",
            entity_type="user",
            entity_id=str(current_user.id),
            summary=f"{current_user.full_name} submitted {doc_label} (#{clean_number}) with document image for Admin verification",
            meta={
                "doc_id": str(doc.id),
                "doc_type": clean_type,
                "document_number": clean_number,
                "has_image": True,
                "vehicle_id": str(parsed_vehicle_id) if parsed_vehicle_id else None,
            },
        )
    )

    # Notify all admins in-app
    admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
    for adm in admins:
        db.add(
            Notification(
                user_id=adm.id,
                kind="kyc_submitted",
                title=f"{doc_label} Verification Required · {current_user.full_name}",
                body=f"{current_user.full_name} uploaded {doc_label} (#{clean_number}) with image for verification.",
                link=f"/admin?tab=verification&doc={clean_type}",
            )
        )

    await db.commit()
    await db.refresh(doc)
    await db.refresh(current_user)
    doc.user = current_user
    doc.vehicle = linked_vehicle

    serialized = _serialize_doc(doc)
    user_public = UserPublic.model_validate(current_user).model_dump(mode="json")

    await publish_admin_event(
        "kyc_submitted",
        {
            "doc_id": str(doc.id),
            "doc_type": clean_type,
            "doc_label": doc_label,
            "document_number": mask_sensitive(clean_number),
            "has_image": True,
            "user_id": str(current_user.id),
            "full_name": current_user.full_name,
            "email": current_user.email,
            "nida_or_passport": mask_sensitive(current_user.nida_or_passport),
            "driving_licence_no": mask_sensitive(current_user.driving_licence_no),
            "submitted_fields": [f"{doc_label} (Number + Encrypted Image)"],
        },
    )
    await publish_user_event(
        str(current_user.id),
        "kyc_status_changed",
        {
            "verification_status": current_user.verification_status,
            "doc_type": clean_type,
            "doc_status": doc.status,
            "user": user_public,
        },
    )

    return serialized


@router.get("/{doc_id}/image")
async def get_verification_document_image(
    doc_id: UUID,
    ticket: str | None = Query(default=None),
    token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """
    Protected encrypted document image/PDF endpoint (DAC + ABAC + RBAC enforced).
    Prefers short-lived scoped ephemeral ticket (`?ticket=...`) to prevent JWT-in-URL leakage.
    """
    requester: User | None = None
    if ticket:
        t_data = await validate_ephemeral_ticket(ticket, expected_scope="doc_image", expected_resource_id=str(doc_id))
        if not t_data:
            raise HTTPException(status_code=401, detail="Invalid or expired document access ticket.")
        requester = (
            await db.execute(select(User).where(User.id == UUID(t_data["user_id"])))
        ).scalar_one_or_none()
    elif token:
        requester = await get_user_from_token_str(token, db)
    if not requester:
        raise HTTPException(status_code=401, detail="Authentication required to view verification document.")

    doc = (
        await db.execute(select(VerificationDocument).where(VerificationDocument.id == doc_id))
    ).scalar_one_or_none()
    if not doc or not doc.image_path:
        raise HTTPException(status_code=404, detail="Verification document image not found")

    allowed, reason = evaluate_abac_policy(
        requester,
        "pii:decrypt",
        {"sensitivity": "restricted_pii", "owner_id": str(doc.user_id)},
    )
    if not allowed:
        db.add(
            SecurityEvent(
                event_type="ABAC_DENY",
                severity="HIGH",
                user_id=requester.id,
                method="GET",
                path=f"/api/verifications/{doc_id}/image",
                summary=f"Blocked unauthorized KYC image access by {requester.email}: {reason}",
                blocked=True,
            )
        )
        await db.commit()
        raise HTTPException(status_code=403, detail="Not authorized to view this private verification document")

    file_path = PRIVATE_VERIFICATIONS_DIR / Path(doc.image_path).name
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Stored verification file not found on server")

    raw_bytes = file_path.read_bytes()
    try:
        plain_bytes = decrypt_file_bytes(raw_bytes, aad=f"kyc:{doc.user_id}:{doc.doc_type}")
    except ValueError:
        raise HTTPException(status_code=500, detail="Verification file integrity check failed.")

    return Response(
        content=plain_bytes,
        media_type=doc.image_mime or "application/octet-stream",
        headers={
            "Cache-Control": "private, no-store, max-age=0",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'inline; filename="{(doc.image_filename or file_path.name).replace(chr(34), "")}"',
        },
    )


@router.get("/admin/list")
async def admin_list_verification_documents(
    doc_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    # Compute live counts across ALL doc types for sidebar submenu badges
    all_rows = (
        await db.execute(
            select(VerificationDocument.doc_type, VerificationDocument.status)
        )
    ).all()

    counts_by_type: dict[str, dict[str, int]] = {}
    for k in VERIFICATION_DOC_REGISTRY:
        counts_by_type[k] = {"total": 0, "pending": 0, "verified": 0, "rejected": 0}

    total_pending_all = 0
    for dtype, st in all_rows:
        if dtype not in counts_by_type:
            counts_by_type[dtype] = {"total": 0, "pending": 0, "verified": 0, "rejected": 0}
        counts_by_type[dtype]["total"] += 1
        if st == "PENDING_REVIEW":
            counts_by_type[dtype]["pending"] += 1
            total_pending_all += 1
        elif st == "VERIFIED":
            counts_by_type[dtype]["verified"] += 1
        elif st in ("REJECTED", "EXPIRED"):
            counts_by_type[dtype]["rejected"] += 1

    priority = case(
        (VerificationDocument.status == "PENDING_REVIEW", 0),
        (VerificationDocument.status == "REJECTED", 1),
        (VerificationDocument.status == "EXPIRED", 2),
        else_=3,
    )
    stmt = (
        select(VerificationDocument)
        .options(selectinload(VerificationDocument.user), selectinload(VerificationDocument.vehicle))
        .order_by(priority, desc(VerificationDocument.submitted_at))
    )
    if doc_type and doc_type != "ALL":
        stmt = stmt.where(VerificationDocument.doc_type == doc_type.strip().lower())
    if status_filter and status_filter != "ALL":
        stmt = stmt.where(VerificationDocument.status == status_filter)

    rows = (await db.execute(stmt)).scalars().all()
    items = [_serialize_doc(r) for r in rows]

    if q and q.strip():
        needle = q.strip().lower()
        items = [
            it
            for it in items
            if needle
            in (
                f"{it['user_name']} {it['user_business_name'] or ''} {it['user_email']} "
                f"{it['user_phone'] or ''} {it['document_number']} {it['vehicle_title'] or ''} "
                f"{it['vehicle_plate'] or ''} {it['user_city'] or ''}"
            ).lower()
        ]

    return {
        "total_pending_all": total_pending_all,
        "counts_by_type": counts_by_type,
        "doc_types": list(VERIFICATION_DOC_REGISTRY.values()),
        "items": items,
    }


@router.patch("/admin/{doc_id}/review")
async def admin_review_verification_document(
    doc_id: UUID,
    payload: AdminVerificationReviewRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    doc = (
        await db.execute(
            select(VerificationDocument)
            .options(selectinload(VerificationDocument.user), selectinload(VerificationDocument.vehicle))
            .where(VerificationDocument.id == doc_id)
        )
    ).scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail="Verification document not found")

    now = datetime.now(timezone.utc)
    old_status = doc.status
    doc.status = payload.status
    doc.admin_note = payload.admin_note.strip() if payload.admin_note and payload.admin_note.strip() else None
    doc.reviewed_by_id = admin.id
    doc.reviewed_by_name = admin.full_name
    doc.reviewed_at = now
    doc.updated_at = now

    doc_label = VERIFICATION_DOC_REGISTRY.get(doc.doc_type, {}).get(
        "label", doc.doc_type.replace("_", " ").title()
    )

    target_user = doc.user
    if target_user:
        # Synchronize User overall verification status when NIDA or Driving Licence is reviewed
        if doc.doc_type in ("nida", "driving_licence"):
            if payload.status == "VERIFIED":
                # Check if user has any other pending/rejected core identity doc
                other_core_docs = (
                    await db.execute(
                        select(VerificationDocument).where(
                            VerificationDocument.user_id == target_user.id,
                            VerificationDocument.doc_type.in_(["nida", "driving_licence"]),
                            VerificationDocument.id != doc.id,
                        )
                    )
                ).scalars().all()
                has_rejected = any(d.status == "REJECTED" for d in other_core_docs)
                has_pending = any(d.status == "PENDING_REVIEW" for d in other_core_docs)
                if not has_rejected and not has_pending:
                    target_user.verification_status = "VERIFIED"
                    target_user.kyc_reviewed_at = now
                    target_user.kyc_review_note = doc.admin_note
            elif payload.status in ("REJECTED", "EXPIRED"):
                target_user.verification_status = payload.status
                target_user.kyc_reviewed_at = now
                target_user.kyc_review_note = doc.admin_note or f"{doc_label} was {payload.status.lower()}."
            elif payload.status == "PENDING_REVIEW":
                target_user.verification_status = "PENDING_REVIEW"

        # If insurance or LATRA is tied to a vehicle and rejected/expired, flag compliance lock
        if doc.vehicle and doc.doc_type in ("insurance", "latra"):
            if payload.status == "VERIFIED":
                doc.vehicle.is_verified = True
                if doc.vehicle.auto_locked_reason and doc.doc_type in doc.vehicle.auto_locked_reason.lower():
                    doc.vehicle.auto_locked_reason = None
                    doc.vehicle.is_available = True
            elif payload.status in ("REJECTED", "EXPIRED"):
                doc.vehicle.auto_locked_reason = (
                    doc.admin_note or f"{doc_label} {payload.status.lower()} by admin"
                )
                doc.vehicle.is_available = False

        portal_link = "/owner" if target_user.account_type == "business" else "/renter"
        db.add(
            Notification(
                user_id=target_user.id,
                kind=f"verification_{doc.doc_type}_{payload.status.lower()}",
                title=f"{doc_label} {payload.status.replace('_', ' ').title()}",
                body=(
                    f"Your {doc_label} (#{doc.document_number}) was {payload.status.replace('_', ' ').lower()} by {admin.full_name}."
                    + (f" Note: {doc.admin_note}" if doc.admin_note else "")
                ),
                link=portal_link,
            )
        )

    await record_audit(
        db,
        admin,
        action=f"VERIFICATION_{doc.doc_type.upper()}_{payload.status}",
        entity_type="user",
        entity_id=str(doc.user_id),
        summary=(
            f"{doc_label} (#{doc.document_number}) for {target_user.full_name if target_user else doc.user_id}: "
            f"{old_status} -> {payload.status}"
            + (f" | Note: {doc.admin_note}" if doc.admin_note else "")
        ),
        meta={
            "doc_id": str(doc.id),
            "doc_type": doc.doc_type,
            "old_status": old_status,
            "new_status": payload.status,
            "admin_note": doc.admin_note,
        },
    )

    await db.commit()
    await db.refresh(doc)
    if target_user:
        await db.refresh(target_user)

    serialized = _serialize_doc(doc)

    # Push instant real-time updates to Admin Panel + affected User
    await publish_admin_event(
        "verification_doc_updated",
        {
            "doc_id": str(doc.id),
            "doc_type": doc.doc_type,
            "status": doc.status,
            "document": serialized,
            "reviewed_by": admin.full_name,
        },
    )
    if target_user:
        user_public = UserPublic.model_validate(target_user).model_dump(mode="json")
        await publish_user_event(
            str(target_user.id),
            "kyc_status_changed",
            {
                "verification_status": target_user.verification_status,
                "doc_type": doc.doc_type,
                "doc_label": doc_label,
                "doc_status": doc.status,
                "kyc_review_note": doc.admin_note or f"{doc_label} {doc.status.replace('_', ' ').lower()}",
                "kyc_reviewed_at": now.isoformat(),
                "reviewed_by": admin.full_name,
                "user": user_public,
            },
        )
        if payload.status in ("VERIFIED", "REJECTED", "EXPIRED"):
            fire_and_forget_email(
                to_email=target_user.email,
                subject=f"ROVANTA {doc_label} Verification · {payload.status.replace('_', ' ')}",
                headline=f"{doc_label}: {payload.status.replace('_', ' ')}",
                badge=f"{doc_label} Verification",
                body_lines=[
                    f"Hi {target_user.full_name}, your submitted {doc_label} (#{doc.document_number}) has been marked as {payload.status.replace('_', ' ')}.",
                    doc.admin_note
                    or (
                        "Thank you for keeping your ROVANTA compliance credentials up to date."
                        if payload.status == "VERIFIED"
                        else "Please upload a clearer photo or corrected number in your Account Settings."
                    ),
                ],
                details=[
                    ("Document Type", doc_label),
                    ("Document Number", doc.document_number),
                    ("Status", payload.status.replace("_", " ")),
                    ("Reviewed By", admin.full_name),
                ],
                cta_label="Open ROVANTA Settings",
                cta_url=f"{settings.app_public_url}/{'owner' if target_user.account_type == 'business' else 'renter'}",
            )

    return serialized
