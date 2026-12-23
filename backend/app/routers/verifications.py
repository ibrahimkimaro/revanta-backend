from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import hashlib
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import case, desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import get_current_user, get_user_from_token_str
from app.config import settings
from app.database import get_db
from app.models import (
    AuditLog,
    DriverProfile,
    Notification,
    PlatformSetting,
    SecurityEvent,
    User,
    Vehicle,
    VerificationDocument,
)
from app.routers.admin import record_audit, require_admin
from app.routers.uploads import _matches_magic
from app.schemas import UserPublic
from app.security import (
    decrypt_file_bytes,
    encrypt_file_bytes,
    evaluate_abac_policy,
    hmac_document_fingerprint,
    issue_ephemeral_ticket,
    mask_sensitive,
    sanitize_text,
    scan_upload_for_threats,
    validate_ephemeral_ticket,
    validate_tanzania_nida,
)
from app.services.email_service import fire_and_forget_email
from app.services.realtime_sync import publish_admin_event, publish_user_event
from app.services.storage_service import storage_service

router = APIRouter(prefix="/api/verifications", tags=["verifications"])

ALLOWED_IMAGE_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB hard cap (recommended <= 500 KB; photos auto-optimize client-side)
DEFAULT_RETENTION_DAYS = 30
PDPC_GUIDE_URL = "https://pdpc.go.tz/data-subject-rights/"

VERIFICATION_DOC_REGISTRY: dict[str, dict] = {
    "nida": {
        "key": "nida",
        "label": "NIDA / National ID",
        "short_label": "NIDA",
        "description": "Tanzania National Identification Authority (NIDA) number (YYYYMMDD-XXXXX-XXXXX-XX) & front/back ID card photos",
        "number_label": "NIDA Number (YYYYMMDD-XXXXX-XXXXX-XX)",
        "number_placeholder": "20030228-15129-00001-10",
        "requires_expiry": False,
        "supports_back_image": True,
        "vehicle_optional": False,
    },
    "driving_licence": {
        "key": "driving_licence",
        "label": "Driving Licence",
        "short_label": "Driving Licence",
        "description": "Valid Tanzania Driving Licence number, categories, expiry date & front/back card photos",
        "number_label": "Driving Licence Number",
        "number_placeholder": "TZ-DL-4001829301",
        "requires_expiry": True,
        "supports_back_image": True,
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
        "supports_back_image": False,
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
        "supports_back_image": False,
        "vehicle_optional": True,
    },
}


class AdminVerificationReviewRequest(BaseModel):
    status: str = Field(
        pattern="^(PENDING_REVIEW|UNDER_REVIEW|ADDITIONAL_INFORMATION_REQUIRED|VERIFIED|REJECTED|SUSPENDED|EXPIRED)$"
    )
    admin_note: str | None = Field(default=None, max_length=1000)
    verification_checklist: dict[str, bool] | None = None


class DeletionRequestPayload(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class RetentionPolicyUpdate(BaseModel):
    retention_days: int = Field(ge=7, le=365)
    auto_purge_on_verify: bool = False
    policy_note: str | None = Field(default=None, max_length=500)


async def _get_retention_policy(db: AsyncSession) -> dict:
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "kyc_retention_policy"))
    ).scalar_one_or_none()
    val = row.value if row and isinstance(row.value, dict) else {}
    return {
        "retention_days": int(val.get("retention_days", DEFAULT_RETENTION_DAYS)),
        "auto_purge_on_verify": bool(val.get("auto_purge_on_verify", False)),
        "policy_note": val.get(
            "policy_note",
            "Encrypted identity document images are retained strictly for manual compliance verification and automatically scheduled for secure deletion after the approved retention window under Tanzania's Personal Data Protection Act, 2022.",
        ),
        "pdpc_guide_url": PDPC_GUIDE_URL,
    }


async def _secure_delete_file(stored_name: str | None) -> bool:
    """Overwrite encrypted object before deletion from private storage."""
    if not stored_name:
        return False
    safe_name = stored_name.rsplit("/", 1)[-1]
    key = (
        stored_name
        if stored_name.startswith("private_verifications/")
        else f"private_verifications/{safe_name}"
    )
    try:
        content = await storage_service.get(key)
    except FileNotFoundError:
        return False
    await storage_service.put(
        key,
        secrets.token_bytes(len(content)),
        "application/octet-stream",
        "identity_verification",
    )
    await storage_service.delete(key, "identity_verification")
    return True


def _serialize_doc(doc: VerificationDocument, *, mask_for_owner: bool = False) -> dict:
    meta = VERIFICATION_DOC_REGISTRY.get(doc.doc_type, {})
    u = doc.user
    v = doc.vehicle
    display_num = mask_sensitive(doc.document_number) if (mask_for_owner and doc.files_purged_at) else doc.document_number
    return {
        "id": str(doc.id),
        "user_id": str(doc.user_id),
        "vehicle_id": str(doc.vehicle_id) if doc.vehicle_id else None,
        "doc_type": doc.doc_type,
        "doc_label": meta.get("label", doc.doc_type.replace("_", " ").title()),
        "document_number": display_num,
        "document_number_masked": mask_sensitive(doc.document_number),
        "has_image": bool(doc.image_path) and not bool(doc.files_purged_at),
        "image_filename": doc.image_filename if not doc.files_purged_at else None,
        "image_mime": doc.image_mime if not doc.files_purged_at else None,
        "image_endpoint": f"/api/verifications/{doc.id}/image" if (doc.image_path and not doc.files_purged_at) else None,
        "has_back_image": bool(doc.back_image_path) and not bool(doc.files_purged_at),
        "back_image_filename": doc.back_image_filename if not doc.files_purged_at else None,
        "back_image_mime": doc.back_image_mime if not doc.files_purged_at else None,
        "licence_categories": doc.licence_categories or [],
        "verification_checklist": doc.verification_checklist or {},
        "duplicate_flag": bool(doc.duplicate_flag),
        "expires_at": doc.expires_at.isoformat() if doc.expires_at else None,
        "status": doc.status,
        "admin_note": doc.admin_note,
        "reviewed_by_name": doc.reviewed_by_name,
        "consent_accepted_at": doc.consent_accepted_at.isoformat() if doc.consent_accepted_at else None,
        "retention_expires_at": doc.retention_expires_at.isoformat() if doc.retention_expires_at else None,
        "deletion_requested_at": doc.deletion_requested_at.isoformat() if doc.deletion_requested_at else None,
        "deletion_request_reason": doc.deletion_request_reason,
        "files_purged_at": doc.files_purged_at.isoformat() if doc.files_purged_at else None,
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


async def _validate_and_encrypt_upload(
    upload: UploadFile,
    *,
    user_id: UUID,
    doc_type: str,
    side: str,
) -> tuple[str, str, str, str]:
    content_type = (upload.content_type or "").split(";")[0].strip().lower()
    ext = ALLOWED_IMAGE_TYPES.get(content_type)
    if not ext:
        raise HTTPException(
            status_code=400,
            detail=f"{side.title()} document file must be a JPG, PNG, WEBP image, or PDF.",
        )
    data = await upload.read()
    if not data or len(data) > MAX_FILE_BYTES:
        raise HTTPException(status_code=400, detail=f"{side.title()} document file must be smaller than 8 MB.")
    if not _matches_magic(data, ext):
        raise HTTPException(
            status_code=400,
            detail=f"Uploaded {side} file signature does not match the declared image/PDF format.",
        )
    is_safe, threat_reason = scan_upload_for_threats(data, ext)
    if not is_safe:
        raise HTTPException(status_code=400, detail=threat_reason or "Uploaded file failed security scan.")

    file_sha256 = hashlib.sha256(data).hexdigest()
    stored_name = f"kyc_{doc_type}_{side}_{secrets.token_hex(16)}{ext}"
    encrypted_blob = encrypt_file_bytes(data, aad=f"kyc:{user_id}:{doc_type}:{side}")
    await storage_service.put(
        f"private_verifications/{stored_name}",
        encrypted_blob,
        "application/octet-stream",
        "identity_verification",
    )
    stored_filename = sanitize_text(upload.filename or stored_name, max_len=220) or stored_name
    return stored_name, stored_filename, content_type, file_sha256


@router.get("/types")
async def list_verification_types(db: AsyncSession = Depends(get_db)):
    policy = await _get_retention_policy(db)
    return {
        "types": list(VERIFICATION_DOC_REGISTRY.values()),
        "retention_policy": policy,
    }


@router.get("/policy")
async def get_public_privacy_retention_policy(db: AsyncSession = Depends(get_db)):
    return await _get_retention_policy(db)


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
    return [_serialize_doc(r, mask_for_owner=True) for r in rows]


@router.post("/submit")
async def submit_verification_document(
    doc_type: str = Form(...),
    document_number: str = Form(...),
    expires_at: str | None = Form(default=None),
    vehicle_id: str | None = Form(default=None),
    licence_categories: str | None = Form(default=None),
    consent_accepted: bool = Form(default=False),
    file: UploadFile | None = File(default=None),
    back_file: UploadFile | None = File(default=None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    clean_type = doc_type.strip().lower()
    if clean_type not in VERIFICATION_DOC_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported verification document type: {doc_type}",
        )

    if not consent_accepted:
        raise HTTPException(
            status_code=400,
            detail="Please confirm your Personal Data Protection Act (2022) privacy & retention consent before uploading identity documents.",
        )

    clean_number = document_number.strip()
    if clean_type == "nida":
        valid_nida, formatted_nida, nida_err = validate_tanzania_nida(clean_number)
        if not valid_nida:
            raise HTTPException(status_code=400, detail=nida_err)
        clean_number = formatted_nida
    elif len(clean_number) < 4:
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid document number (at least 4 characters).",
        )

    parsed_expiry: date | None = None
    if expires_at and expires_at.strip():
        try:
            parsed_expiry = date.fromisoformat(expires_at.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid expiry date format (expected YYYY-MM-DD).")
        if parsed_expiry < date.today():
            raise HTTPException(
                status_code=400,
                detail="This document appears to be expired. Please upload a currently valid document.",
            )
    elif clean_type == "driving_licence":
        raise HTTPException(status_code=400, detail="Driving licence expiry date is required.")

    parsed_categories: list[str] = []
    if licence_categories and licence_categories.strip():
        allowed_cats = {"A", "A1", "A2", "B", "C", "C1", "C2", "C3", "D", "E", "F", "G"}
        parsed_categories = [
            c.strip().upper()
            for c in licence_categories.split(",")
            if c.strip().upper() in allowed_cats
        ]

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

    stored_name: str | None = existing.image_path if (existing and not existing.files_purged_at) else None
    stored_filename: str | None = existing.image_filename if (existing and not existing.files_purged_at) else None
    stored_mime: str | None = existing.image_mime if (existing and not existing.files_purged_at) else None
    stored_sha256: str | None = existing.image_sha256 if existing else None

    back_stored_name: str | None = existing.back_image_path if (existing and not existing.files_purged_at) else None
    back_stored_filename: str | None = existing.back_image_filename if (existing and not existing.files_purged_at) else None
    back_stored_mime: str | None = existing.back_image_mime if (existing and not existing.files_purged_at) else None

    if file is not None and file.filename:
        old_front = stored_name
        stored_name, stored_filename, stored_mime, stored_sha256 = await _validate_and_encrypt_upload(
            file, user_id=current_user.id, doc_type=clean_type, side="front"
        )
        if old_front and old_front != stored_name:
            await _secure_delete_file(old_front)

    if back_file is not None and back_file.filename:
        old_back = back_stored_name
        back_stored_name, back_stored_filename, back_stored_mime, _ = await _validate_and_encrypt_upload(
            back_file, user_id=current_user.id, doc_type=clean_type, side="back"
        )
        if old_back and old_back != back_stored_name:
            await _secure_delete_file(old_back)

    if not stored_name:
        raise HTTPException(
            status_code=400,
            detail="Please upload a clear front photo or PDF of the document for manual admin verification.",
        )

    # Anti-fraud duplicate document & image fingerprint detection across DIFFERENT user accounts
    fingerprint = hmac_document_fingerprint(clean_type, clean_number)
    dup_num = (
        await db.execute(
            select(VerificationDocument.id).where(
                VerificationDocument.doc_type == clean_type,
                VerificationDocument.doc_fingerprint == fingerprint,
                VerificationDocument.user_id != current_user.id,
            ).limit(1)
        )
    ).scalar_one_or_none()
    dup_img = None
    if stored_sha256:
        dup_img = (
            await db.execute(
                select(VerificationDocument.id).where(
                    VerificationDocument.image_sha256 == stored_sha256,
                    VerificationDocument.user_id != current_user.id,
                ).limit(1)
            )
        ).scalar_one_or_none()
    is_duplicate = bool(dup_num or dup_img)

    policy = await _get_retention_policy(db)
    now = datetime.now(timezone.utc)
    retention_until = now + timedelta(days=policy["retention_days"])

    if existing:
        existing.document_number = clean_number
        existing.image_path = stored_name
        existing.image_filename = stored_filename
        existing.image_mime = stored_mime
        existing.back_image_path = back_stored_name
        existing.back_image_filename = back_stored_filename
        existing.back_image_mime = back_stored_mime
        existing.doc_fingerprint = fingerprint
        existing.image_sha256 = stored_sha256
        existing.duplicate_flag = is_duplicate
        if parsed_categories:
            existing.licence_categories = parsed_categories
        existing.expires_at = parsed_expiry
        existing.status = "PENDING_REVIEW"
        existing.admin_note = None
        existing.consent_accepted_at = now
        existing.retention_expires_at = retention_until
        existing.deletion_requested_at = None
        existing.deletion_request_reason = None
        existing.files_purged_at = None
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
            back_image_path=back_stored_name,
            back_image_filename=back_stored_filename,
            back_image_mime=back_stored_mime,
            doc_fingerprint=fingerprint,
            image_sha256=stored_sha256,
            duplicate_flag=is_duplicate,
            licence_categories=parsed_categories,
            expires_at=parsed_expiry,
            status="PENDING_REVIEW",
            consent_accepted_at=now,
            retention_expires_at=retention_until,
            submitted_at=now,
            updated_at=now,
        )
        db.add(doc)
        await db.flush()

    if is_duplicate:
        db.add(
            SecurityEvent(
                event_type="DUPLICATE_KYC_DOCUMENT",
                severity="HIGH",
                user_id=current_user.id,
                method="POST",
                path="/api/verifications/submit",
                summary=f"Duplicate {clean_type.upper()} document fingerprint or image detected for {current_user.email}",
                blocked=False,
            )
        )

    # Keep User & Vehicle fields synchronized with submitted credentials
    if clean_type == "nida":
        current_user.nida_or_passport = clean_number
    elif clean_type == "driving_licence":
        current_user.driving_licence_no = clean_number
    elif clean_type == "insurance" and linked_vehicle and parsed_expiry:
        linked_vehicle.insurance_expires_at = parsed_expiry
    elif clean_type == "latra" and linked_vehicle and parsed_expiry:
        linked_vehicle.latra_expires_at = parsed_expiry

    # Never auto-verify on upload; always require manual admin review
    if not current_user.is_admin and clean_type in ("nida", "driving_licence"):
        current_user.verification_status = "PENDING_REVIEW"
        current_user.kyc_submitted_at = now
        current_user.kyc_review_note = None

    doc_label = VERIFICATION_DOC_REGISTRY[clean_type]["label"]
    masked_num = mask_sensitive(clean_number)

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="VERIFICATION_DOC_SUBMITTED",
            entity_type="user",
            entity_id=str(current_user.id),
            summary=(
                f"{current_user.full_name} submitted encrypted {doc_label} ({masked_num}) for manual Admin review"
                + (" [DUPLICATE ALERT]" if is_duplicate else "")
            ),
            meta={
                "doc_id": str(doc.id),
                "doc_type": clean_type,
                "document_number_masked": masked_num,
                "has_front_image": True,
                "has_back_image": bool(back_stored_name),
                "duplicate_flag": is_duplicate,
                "consent_accepted": True,
                "vehicle_id": str(parsed_vehicle_id) if parsed_vehicle_id else None,
            },
        )
    )

    admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
    for adm in admins:
        db.add(
            Notification(
                user_id=adm.id,
                kind="kyc_submitted",
                title=f"{doc_label} Review Required · {current_user.full_name}"
                + (" (Duplicate Flag)" if is_duplicate else ""),
                body=f"{current_user.full_name} uploaded encrypted {doc_label} ({masked_num}) for manual verification.",
                link=f"/admin?tab=verification&doc={clean_type}",
            )
        )

    await db.commit()
    await db.refresh(doc)
    await db.refresh(current_user)
    doc.user = current_user
    doc.vehicle = linked_vehicle

    serialized = _serialize_doc(doc, mask_for_owner=True)
    user_public = UserPublic.model_validate(current_user).model_dump(mode="json")

    await publish_admin_event(
        "kyc_submitted",
        {
            "doc_id": str(doc.id),
            "doc_type": clean_type,
            "doc_label": doc_label,
            "document_number": masked_num,
            "has_image": True,
            "duplicate_flag": is_duplicate,
            "user_id": str(current_user.id),
            "full_name": current_user.full_name,
            "email": current_user.email,
            "submitted_fields": [f"{doc_label} (Encrypted Vault)"],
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


@router.post("/{doc_id}/access-ticket")
async def create_document_access_ticket(
    doc_id: UUID,
    side: str = Query(default="front", pattern="^(front|back)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Issue a short-lived (60s) scoped signed URL ticket for viewing an encrypted KYC document.
    Logs every sensitive administrative document view in the AuditLog.
    """
    doc = (
        await db.execute(select(VerificationDocument).where(VerificationDocument.id == doc_id))
    ).scalar_one_or_none()
    if not doc or doc.files_purged_at:
        raise HTTPException(status_code=404, detail="Verification document image is not available or has been purged.")

    target_path = doc.back_image_path if side == "back" else doc.image_path
    if not target_path:
        raise HTTPException(status_code=404, detail=f"No {side} image uploaded for this document.")

    allowed, reason = evaluate_abac_policy(
        current_user,
        "pii:decrypt",
        {"sensitivity": "restricted_pii", "owner_id": str(doc.user_id)},
    )
    if not allowed:
        db.add(
            SecurityEvent(
                event_type="ABAC_DENY",
                severity="HIGH",
                user_id=current_user.id,
                method="POST",
                path=f"/api/verifications/{doc_id}/access-ticket",
                summary=f"Blocked unauthorized document access ticket request by {current_user.email}: {reason}",
                blocked=True,
            )
        )
        await db.commit()
        raise HTTPException(status_code=403, detail="Not authorized to access this private verification document.")

    if current_user.id != doc.user_id:
        db.add(
            AuditLog(
                actor_id=current_user.id,
                actor_name=current_user.full_name,
                action="SENSITIVE_DOC_VIEWED",
                entity_type="verification_document",
                entity_id=str(doc.id),
                summary=f"Admin {current_user.full_name} requested secure view ticket for {doc.doc_type.upper()} ({side} side)",
                meta={"doc_id": str(doc.id), "doc_type": doc.doc_type, "side": side, "target_user_id": str(doc.user_id)},
            )
        )
        await db.commit()

    ticket_obj = await issue_ephemeral_ticket(
        user_id=str(current_user.id),
        scope="doc_image",
        resource_id=str(doc.id),
        ttl_seconds=60,
        single_use=False,
    )
    return {
        "ticket": ticket_obj["ticket"],
        "expires_in": ticket_obj["expires_in"],
        "url": f"/api/verifications/{doc.id}/image?side={side}&ticket={ticket_obj['ticket']}",
    }


@router.get("/{doc_id}/image")
async def get_verification_document_image(
    doc_id: UUID,
    side: str = Query(default="front", pattern="^(front|back)$"),
    ticket: str | None = Query(default=None),
    token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """
    Protected encrypted document image/PDF endpoint (DAC + ABAC + RBAC enforced).
    Uses short-lived scoped ephemeral ticket (`?ticket=...`) to prevent JWT-in-URL leakage.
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
    if not doc or doc.files_purged_at:
        raise HTTPException(status_code=404, detail="Verification document image not found or already purged")

    rel_path = doc.back_image_path if side == "back" else doc.image_path
    mime_type = doc.back_image_mime if side == "back" else doc.image_mime
    filename = doc.back_image_filename if side == "back" else doc.image_filename
    if not rel_path:
        raise HTTPException(status_code=404, detail=f"Verification document {side} image not found")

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

    safe_name = rel_path.rsplit("/", 1)[-1]
    key = (
        rel_path
        if rel_path.startswith("private_verifications/")
        else f"private_verifications/{safe_name}"
    )
    try:
        raw_bytes = await storage_service.get(key, "identity_verification")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Stored verification file not found on server")

    # Try side-scoped AAD first, fallback to legacy AAD for older uploads
    plain_bytes: bytes | None = None
    for aad_candidate in (f"kyc:{doc.user_id}:{doc.doc_type}:{side}", f"kyc:{doc.user_id}:{doc.doc_type}"):
        try:
            plain_bytes = decrypt_file_bytes(raw_bytes, aad=aad_candidate)
            break
        except ValueError:
            continue
    if plain_bytes is None:
        raise HTTPException(status_code=500, detail="Verification file integrity check failed.")

    return Response(
        content=plain_bytes,
        media_type=mime_type or "application/octet-stream",
        headers={
            "Cache-Control": "private, no-store, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'inline; filename="{(filename or safe_name).replace(chr(34), "")}"',
        },
    )


@router.post("/{doc_id}/request-deletion")
async def request_document_deletion(
    doc_id: UUID,
    payload: DeletionRequestPayload,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    PDPC 2022 Data Subject Right to Erasure request.
    Users may request deletion of their uploaded identity document images once verification is completed or withdrawn.
    """
    doc = (
        await db.execute(
            select(VerificationDocument).where(
                VerificationDocument.id == doc_id,
                VerificationDocument.user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail="Verification document not found.")
    if doc.files_purged_at:
        return {
            "ok": True,
            "message": "Your raw document images have already been securely deleted. Only the minimal verification status remains.",
        }

    now = datetime.now(timezone.utc)
    doc.deletion_requested_at = now
    doc.deletion_request_reason = sanitize_text(payload.reason or "User requested erasure under PDPC Data Subject Rights", max_len=480)
    doc.updated_at = now

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_name=current_user.full_name,
            action="VERIFICATION_DELETION_REQUESTED",
            entity_type="verification_document",
            entity_id=str(doc.id),
            summary=f"{current_user.full_name} requested erasure of {doc.doc_type.upper()} document images (PDPC 2022)",
            meta={"doc_id": str(doc.id), "doc_type": doc.doc_type},
        )
    )

    admins = (await db.execute(select(User).where(User.is_admin.is_(True)))).scalars().all()
    for adm in admins:
        db.add(
            Notification(
                user_id=adm.id,
                kind="kyc_deletion_request",
                title=f"Document Deletion Request · {current_user.full_name}",
                body=f"{current_user.full_name} requested deletion of their {doc.doc_type.upper()} files under PDPC Data Subject Rights.",
                link=f"/admin?tab=verification&doc={doc.doc_type}",
            )
        )

    await db.commit()
    return {
        "ok": True,
        "message": "Your deletion request has been logged for compliance review. Where no lawful retention obligation remains, your uploaded files will be securely purged while retaining only your verification status.",
    }


@router.get("/admin/retention-policy")
async def admin_get_retention_policy(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    return await _get_retention_policy(db)


@router.put("/admin/retention-policy")
async def admin_update_retention_policy(
    payload: RetentionPolicyUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "kyc_retention_policy"))
    ).scalar_one_or_none()
    new_val = {
        "retention_days": payload.retention_days,
        "auto_purge_on_verify": payload.auto_purge_on_verify,
        "policy_note": (payload.policy_note or "").strip()
        or f"Encrypted verification documents are retained for {payload.retention_days} days and purged automatically under Tanzania PDPA 2022.",
    }
    if row:
        row.value = new_val
        row.updated_by = admin.id
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(PlatformSetting(key="kyc_retention_policy", value=new_val, updated_by=admin.id))

    await record_audit(
        db,
        admin,
        action="KYC_RETENTION_POLICY_UPDATED",
        entity_type="platform_setting",
        entity_id="kyc_retention_policy",
        summary=f"Updated KYC document retention policy to {payload.retention_days} days (auto_purge_on_verify={payload.auto_purge_on_verify})",
        meta=new_val,
    )
    await db.commit()
    return {**new_val, "pdpc_guide_url": PDPC_GUIDE_URL}


@router.post("/admin/retention-sweep")
async def admin_run_retention_and_expiry_sweep(
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """
    1. Securely purge raw document files whose retention_expires_at has passed.
    2. Mark VERIFIED driving licences / insurance / LATRA whose expires_at < today as EXPIRED and notify users.
    """
    now = datetime.now(timezone.utc)
    today = date.today()

    # 1. Retention purge
    expired_retention_docs = (
        await db.execute(
            select(VerificationDocument).where(
                VerificationDocument.retention_expires_at.is_not(None),
                VerificationDocument.retention_expires_at <= now,
                VerificationDocument.files_purged_at.is_(None),
                VerificationDocument.status.in_(["VERIFIED", "REJECTED", "EXPIRED"]),
            )
        )
    ).scalars().all()

    purged_count = 0
    for doc in expired_retention_docs:
        await _secure_delete_file(doc.image_path)
        await _secure_delete_file(doc.back_image_path)
        doc.image_path = None
        doc.image_filename = None
        doc.back_image_path = None
        doc.back_image_filename = None
        doc.document_number = mask_sensitive(doc.document_number)
        doc.files_purged_at = now
        doc.updated_at = now
        purged_count += 1

    # 2. Expired driving licences / compliance docs
    expired_cred_docs = (
        await db.execute(
            select(VerificationDocument)
            .options(selectinload(VerificationDocument.user))
            .where(
                VerificationDocument.expires_at.is_not(None),
                VerificationDocument.expires_at < today,
                VerificationDocument.status == "VERIFIED",
            )
        )
    ).scalars().all()

    expired_count = 0
    for doc in expired_cred_docs:
        doc.status = "EXPIRED"
        doc.admin_note = "Document passed its expiry date. Re-verification is required."
        doc.updated_at = now
        expired_count += 1
        if doc.user and doc.doc_type == "driving_licence":
            doc.user.verification_status = "EXPIRED"
            drv = (
                await db.execute(select(DriverProfile).where(DriverProfile.user_id == doc.user.id))
            ).scalar_one_or_none()
            if drv:
                drv.application_status = "EXPIRED"
                drv.is_available = False
            db.add(
                Notification(
                    user_id=doc.user.id,
                    kind="verification_expired",
                    title="Driving Licence Expired — Re-verification Required",
                    body="Your driving licence has reached its expiry date. Please upload a renewed licence in Settings to continue receiving requests.",
                    link="/driver" if doc.user.account_type == "driver" else "/renter",
                )
            )

    await record_audit(
        db,
        admin,
        action="KYC_RETENTION_EXPIRY_SWEEP",
        entity_type="system",
        entity_id="kyc_vault",
        summary=f"Retention & Expiry Sweep completed: {purged_count} document file sets securely purged, {expired_count} expired credentials flagged",
        meta={"purged_count": purged_count, "expired_count": expired_count},
    )
    await db.commit()
    return {"ok": True, "purged_count": purged_count, "expired_count": expired_count}


@router.delete("/admin/{doc_id}/purge-files")
async def admin_purge_document_files(
    doc_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """
    Securely overwrite and delete raw encrypted identity images for a document,
    minimizing the stored number while preserving the lawful verification result and audit trail.
    """
    doc = (
        await db.execute(
            select(VerificationDocument)
            .options(selectinload(VerificationDocument.user))
            .where(VerificationDocument.id == doc_id)
        )
    ).scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail="Verification document not found.")

    now = datetime.now(timezone.utc)
    await _secure_delete_file(doc.image_path)
    await _secure_delete_file(doc.back_image_path)

    doc.image_path = None
    doc.image_filename = None
    doc.back_image_path = None
    doc.back_image_filename = None
    doc.document_number = mask_sensitive(doc.document_number)
    doc.files_purged_at = now
    doc.updated_at = now

    if doc.user:
        db.add(
            Notification(
                user_id=doc.user.id,
                kind="kyc_files_purged",
                title="Identity Document Images Securely Deleted",
                body=f"Your uploaded {doc.doc_type.upper()} images have been securely deleted from temporary storage in accordance with Tanzania PDPA 2022. Your verification status remains preserved.",
                link="/owner" if doc.user.account_type == "business" else "/renter",
            )
        )

    await record_audit(
        db,
        admin,
        action="VERIFICATION_FILES_PURGED",
        entity_type="verification_document",
        entity_id=str(doc.id),
        summary=f"Securely purged raw encrypted {doc.doc_type.upper()} files for record {doc.id} (PII minimized)",
        meta={"doc_id": str(doc.id), "doc_type": doc.doc_type},
    )
    await db.commit()
    return {"ok": True, "doc_id": str(doc.id), "files_purged_at": now.isoformat()}


@router.get("/admin/list")
async def admin_list_verification_documents(
    doc_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    all_rows = (
        await db.execute(select(VerificationDocument.doc_type, VerificationDocument.status))
    ).all()

    counts_by_type: dict[str, dict[str, int]] = {}
    for k in VERIFICATION_DOC_REGISTRY:
        counts_by_type[k] = {"total": 0, "pending": 0, "verified": 0, "rejected": 0}

    total_pending_all = 0
    for dtype, st in all_rows:
        if dtype not in counts_by_type:
            counts_by_type[dtype] = {"total": 0, "pending": 0, "verified": 0, "rejected": 0}
        counts_by_type[dtype]["total"] += 1
        if st in ("PENDING_REVIEW", "UNDER_REVIEW", "ADDITIONAL_INFORMATION_REQUIRED"):
            counts_by_type[dtype]["pending"] += 1
            total_pending_all += 1
        elif st == "VERIFIED":
            counts_by_type[dtype]["verified"] += 1
        elif st in ("REJECTED", "EXPIRED", "SUSPENDED"):
            counts_by_type[dtype]["rejected"] += 1

    priority = case(
        (VerificationDocument.status == "PENDING_REVIEW", 0),
        (VerificationDocument.status == "UNDER_REVIEW", 1),
        (VerificationDocument.status == "ADDITIONAL_INFORMATION_REQUIRED", 2),
        (VerificationDocument.status == "REJECTED", 3),
        (VerificationDocument.status == "EXPIRED", 4),
        (VerificationDocument.status == "SUSPENDED", 5),
        else_=6,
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

    policy = await _get_retention_policy(db)
    return {
        "total_pending_all": total_pending_all,
        "counts_by_type": counts_by_type,
        "doc_types": list(VERIFICATION_DOC_REGISTRY.values()),
        "retention_policy": policy,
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

    if payload.status in ("REJECTED", "ADDITIONAL_INFORMATION_REQUIRED", "SUSPENDED") and not (
        payload.admin_note and payload.admin_note.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Please provide a clear reason/note when rejecting, suspending, or requesting additional information.",
        )

    now = datetime.now(timezone.utc)
    policy = await _get_retention_policy(db)
    old_status = doc.status
    doc.status = payload.status
    doc.admin_note = payload.admin_note.strip() if payload.admin_note and payload.admin_note.strip() else None
    if payload.verification_checklist is not None:
        doc.verification_checklist = payload.verification_checklist
    doc.reviewed_by_id = admin.id
    doc.reviewed_by_name = admin.full_name
    doc.reviewed_at = now
    doc.updated_at = now
    doc.retention_expires_at = now + timedelta(days=policy["retention_days"])

    # Optional auto-purge on verify if configured in retention policy
    if payload.status == "VERIFIED" and policy.get("auto_purge_on_verify"):
        await _secure_delete_file(doc.image_path)
        await _secure_delete_file(doc.back_image_path)
        doc.image_path = None
        doc.image_filename = None
        doc.back_image_path = None
        doc.back_image_filename = None
        doc.document_number = mask_sensitive(doc.document_number)
        doc.files_purged_at = now

    doc_label = VERIFICATION_DOC_REGISTRY.get(doc.doc_type, {}).get(
        "label", doc.doc_type.replace("_", " ").title()
    )
    masked_num = mask_sensitive(doc.document_number)

    target_user = doc.user
    if target_user:
        if doc.doc_type in ("nida", "driving_licence"):
            if payload.status == "VERIFIED":
                other_core_docs = (
                    await db.execute(
                        select(VerificationDocument).where(
                            VerificationDocument.user_id == target_user.id,
                            VerificationDocument.doc_type.in_(["nida", "driving_licence"]),
                            VerificationDocument.id != doc.id,
                        )
                    )
                ).scalars().all()
                has_blocker = any(
                    d.status in ("REJECTED", "SUSPENDED", "EXPIRED", "PENDING_REVIEW", "UNDER_REVIEW", "ADDITIONAL_INFORMATION_REQUIRED")
                    for d in other_core_docs
                )
                if not has_blocker:
                    target_user.verification_status = "VERIFIED"
                    target_user.owner_verification_status = "VERIFIED"
                    target_user.kyc_reviewed_at = now
                    target_user.kyc_review_note = doc.admin_note
                if doc.doc_type == "nida" and doc.document_number and "*" not in doc.document_number:
                    target_user.nida_or_passport = doc.document_number
                if doc.doc_type == "driving_licence" and doc.document_number and "*" not in doc.document_number:
                    target_user.driving_licence_no = doc.document_number
            elif payload.status in ("REJECTED", "EXPIRED", "SUSPENDED"):
                target_user.verification_status = payload.status
                target_user.kyc_reviewed_at = now
                target_user.kyc_review_note = doc.admin_note or f"{doc_label} was {payload.status.lower()}."
            elif payload.status in ("PENDING_REVIEW", "UNDER_REVIEW", "ADDITIONAL_INFORMATION_REQUIRED"):
                target_user.verification_status = "PENDING_REVIEW"
                target_user.kyc_review_note = doc.admin_note

            # Synchronize DriverProfile eligibility & details if user has a professional driver profile
            drv = (
                await db.execute(select(DriverProfile).where(DriverProfile.user_id == target_user.id))
            ).scalar_one_or_none()
            if drv:
                if payload.status == "VERIFIED":
                    if doc.doc_type == "nida":
                        drv.identity_verified = True
                        drv.identity_doc_type = "NIDA"
                        if doc.document_number and "*" not in doc.document_number:
                            drv.identity_doc_number = doc.document_number
                        if doc.image_path and not drv.identity_doc_front_path:
                            drv.identity_doc_front_path = doc.image_path
                        if doc.back_image_path and not drv.identity_doc_back_path:
                            drv.identity_doc_back_path = doc.back_image_path
                    if doc.doc_type == "driving_licence":
                        if doc.document_number and "*" not in doc.document_number:
                            drv.licence_number = doc.document_number
                        if doc.licence_categories:
                            drv.licence_categories = doc.licence_categories
                        if doc.expires_at:
                            drv.licence_expiry_date = doc.expires_at
                        if doc.image_path and not drv.licence_photo_path:
                            drv.licence_photo_path = doc.image_path
                    # If both NIDA & Driving Licence are verified, mark DriverProfile APPROVED
                    verified_types = {doc.doc_type}
                    other_verified = (
                        await db.execute(
                            select(VerificationDocument.doc_type).where(
                                VerificationDocument.user_id == target_user.id,
                                VerificationDocument.doc_type.in_(["nida", "driving_licence"]),
                                VerificationDocument.status == "VERIFIED",
                            )
                        )
                    ).scalars().all()
                    verified_types.update(other_verified)
                    if "nida" in verified_types and "driving_licence" in verified_types:
                        if drv.application_status in ("DRAFT", "SUBMITTED", "UNDER_REVIEW", "ADDITIONAL_INFORMATION_REQUIRED"):
                            drv.application_status = "APPROVED"
                            drv.verified_at = now
                elif payload.status in ("REJECTED", "SUSPENDED", "EXPIRED"):
                    drv.application_status = payload.status
                    drv.is_available = False
                elif payload.status == "ADDITIONAL_INFORMATION_REQUIRED":
                    drv.application_status = "ADDITIONAL_INFORMATION_REQUIRED"
                    drv.is_available = False

        if doc.vehicle and doc.doc_type in ("insurance", "latra"):
            if payload.status == "VERIFIED":
                doc.vehicle.is_verified = True
                if doc.vehicle.auto_locked_reason and doc.doc_type in doc.vehicle.auto_locked_reason.lower():
                    doc.vehicle.auto_locked_reason = None
                    doc.vehicle.is_available = True
            elif payload.status in ("REJECTED", "EXPIRED", "SUSPENDED"):
                doc.vehicle.auto_locked_reason = (
                    doc.admin_note or f"{doc_label} {payload.status.lower()} by admin"
                )
                doc.vehicle.is_available = False

        portal_link = "/owner" if target_user.account_type == "business" else "/driver" if target_user.account_type == "driver" else "/renter"
        db.add(
            Notification(
                user_id=target_user.id,
                kind=f"verification_{doc.doc_type}_{payload.status.lower()}",
                title=f"{doc_label} · {payload.status.replace('_', ' ').title()}",
                body=(
                    f"Your {doc_label} ({masked_num}) was marked {payload.status.replace('_', ' ').lower()} by {admin.full_name}."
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
            f"{doc_label} ({masked_num}) for {target_user.full_name if target_user else doc.user_id}: "
            f"{old_status} -> {payload.status}"
            + (f" | Note: {doc.admin_note}" if doc.admin_note else "")
        ),
        meta={
            "doc_id": str(doc.id),
            "doc_type": doc.doc_type,
            "old_status": old_status,
            "new_status": payload.status,
            "checklist": doc.verification_checklist,
            "admin_note": doc.admin_note,
        },
    )

    await db.commit()
    await db.refresh(doc)
    if target_user:
        await db.refresh(target_user)

    serialized = _serialize_doc(doc)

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
        if payload.status in ("VERIFIED", "REJECTED", "EXPIRED", "ADDITIONAL_INFORMATION_REQUIRED", "SUSPENDED"):
            fire_and_forget_email(
                to_email=target_user.email,
                subject=f"MyRydeLink {doc_label} Verification · {payload.status.replace('_', ' ')}",
                headline=f"{doc_label}: {payload.status.replace('_', ' ')}",
                badge=f"{doc_label} Verification",
                body_lines=[
                    f"Hi {target_user.full_name}, your submitted {doc_label} ({masked_num}) has been updated to {payload.status.replace('_', ' ')}.",
                    doc.admin_note
                    or (
                        "Thank you for completing MyRydeLink identity verification."
                        if payload.status == "VERIFIED"
                        else "Please open your MyRydeLink Account Settings to review the details and resubmit."
                    ),
                ],
                details=[
                    ("Document Type", doc_label),
                    ("Reference", masked_num),
                    ("Status", payload.status.replace("_", " ")),
                    ("Reviewed By", admin.full_name),
                ],
                cta_label="Open MyRydeLink Settings",
                cta_url=f"{settings.frontend_base_url}/{'owner' if target_user.account_type == 'business' else 'driver' if target_user.account_type == 'driver' else 'renter'}",
            )

    return serialized


@router.post("/liveness-check")
async def submit_selfie_liveness_check(
    challenge_prompt: str = Form(...),
    frame_1: UploadFile = File(...),
    frame_2: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    2-step guided live selfie liveness check with encrypted private storage
    and automated Gemini Vision AI pre-screening (Green / Yellow / Red triage).
    """
    import base64
    import json
    import re
    import httpx
    from app.ai.engine import load_ai_config

    raw_1 = await frame_1.read()
    raw_2 = await frame_2.read()
    if not raw_1 or not raw_2:
        raise HTTPException(status_code=400, detail="Both selfie frames are required.")
    if len(raw_1) > MAX_FILE_BYTES or len(raw_2) > MAX_FILE_BYTES:
        raise HTTPException(status_code=400, detail="Selfie image exceeds 2 MB limit.")

    mime_1 = (frame_1.content_type or "image/jpeg").lower()
    mime_2 = (frame_2.content_type or "image/jpeg").lower()
    if mime_1 not in ("image/jpeg", "image/jpg", "image/png", "image/webp") or mime_2 not in (
        "image/jpeg",
        "image/jpg",
        "image/png",
        "image/webp",
    ):
        raise HTTPException(status_code=400, detail="Selfie frames must be JPEG, PNG, or WebP.")

    # Encrypt and store both liveness frames privately under PDPA 2022
    ts = int(datetime.now(timezone.utc).timestamp())
    evidence_id = f"liveness-{current_user.id}-{ts}-{secrets.token_hex(4)}"
    key_1 = f"private_verifications/{evidence_id}_f1.enc"
    key_2 = f"private_verifications/{evidence_id}_f2.enc"
    await storage_service.put(key_1, encrypt_file_bytes(raw_1), "application/octet-stream", "identity_verification")
    await storage_service.put(key_2, encrypt_file_bytes(raw_2), "application/octet-stream", "identity_verification")

    # Look up the user's latest KYC document (for optional ID face comparison & triage attachment)
    latest_doc = (
        await db.execute(
            select(VerificationDocument)
            .where(VerificationDocument.user_id == current_user.id)
            .order_by(desc(VerificationDocument.updated_at))
            .limit(1)
        )
    ).scalar_one_or_none()

    id_bytes: bytes | None = None
    id_mime = "image/jpeg"
    if latest_doc and latest_doc.image_path and not latest_doc.files_purged_at:
        doc_mime = (latest_doc.image_mime or "").lower()
        if doc_mime.startswith("image/"):
            id_mime = doc_mime
            try:
                enc_id = await storage_service.get(latest_doc.image_path)
                id_bytes = decrypt_file_bytes(enc_id)
            except Exception:
                id_bytes = None

    # Default graceful fallback if Gemini is not configured or unreachable
    triage = "YELLOW"
    confidence = 65
    checks = {
        "live_person": True,
        "challenge_matched": True,
        "clear_lighting": True,
        "no_spoof_detected": True,
        "id_match": None,
    }
    summary = "Selfie liveness captured and encrypted. Queued for admin review."

    try:
        ai_cfg = await load_ai_config(db)
        gemini_cfg = ai_cfg.get("gemini") or {}
        api_key = (gemini_cfg.get("api_key") or getattr(settings, "gemini_api_key", "") or "").strip()
        model_name = (gemini_cfg.get("model") or "gemini-2.5-flash").strip()

        if api_key:
            parts: list[dict] = [
                {
                    "text": (
                        "You are MyRydeLink Tanzania's KYC anti-spoofing pre-screener. "
                        "Inspect Image 1 (user looking straight) and Image 2 (user performing challenge: "
                        f'"{sanitize_text(challenge_prompt, 120)}"). '
                        + (
                            "Image 3 is the user's submitted identity document photo; also check if the same person appears. "
                            if id_bytes
                            else ""
                        )
                        + "Check for: (1) real live human face, (2) challenge pose difference between Image 1 and Image 2, "
                        "(3) clear lighting / not blurry, (4) no screen replay / printed photo glare / spoof. "
                        "Reply ONLY with valid JSON (no markdown) matching: "
                        '{"triage":"GREEN"|"YELLOW"|"RED","confidence_score":0-100,'
                        '"live_person":true|false,"challenge_matched":true|false,'
                        '"clear_lighting":true|false,"no_spoof_detected":true|false,'
                        '"id_match":true|false|null,"summary":"one short clear sentence"}'
                    )
                },
                {
                    "inline_data": {
                        "mime_type": "image/jpeg" if mime_1 == "image/jpg" else mime_1,
                        "data": base64.b64encode(raw_1).decode("ascii"),
                    }
                },
                {
                    "inline_data": {
                        "mime_type": "image/jpeg" if mime_2 == "image/jpg" else mime_2,
                        "data": base64.b64encode(raw_2).decode("ascii"),
                    }
                },
            ]
            if id_bytes:
                parts.append(
                    {
                        "inline_data": {
                            "mime_type": "image/jpeg" if id_mime == "image/jpg" else id_mime,
                            "data": base64.b64encode(id_bytes).decode("ascii"),
                        }
                    }
                )

            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
            async with httpx.AsyncClient(timeout=22.0) as client:
                resp = await client.post(
                    url,
                    json={
                        "contents": [{"parts": parts}],
                        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 320},
                    },
                )
            if resp.status_code == 200:
                body = resp.json()
                text_out = (
                    body.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
                json_match = re.search(r"\{[\s\S]*\}", text_out)
                if json_match:
                    parsed = json.loads(json_match.group(0))
                    raw_triage = str(parsed.get("triage", "YELLOW")).upper()
                    triage = raw_triage if raw_triage in ("GREEN", "YELLOW", "RED") else "YELLOW"
                    confidence = max(0, min(100, int(parsed.get("confidence_score", 70))))
                    checks = {
                        "live_person": bool(parsed.get("live_person", True)),
                        "challenge_matched": bool(parsed.get("challenge_matched", True)),
                        "clear_lighting": bool(parsed.get("clear_lighting", True)),
                        "no_spoof_detected": bool(parsed.get("no_spoof_detected", True)),
                        "id_match": parsed.get("id_match") if isinstance(parsed.get("id_match"), bool) else None,
                    }
                    summary = sanitize_text(str(parsed.get("summary") or summary), 240)
    except Exception:
        # Keep graceful YELLOW fallback so user can still complete KYC
        pass

    # Persist AI triage badge onto latest VerificationDocument for 1-click Admin triage
    now_iso = datetime.now(timezone.utc).isoformat()
    if latest_doc is not None:
        checklist = dict(latest_doc.verification_checklist or {})
        checklist.update(
            {
                "liveness_verified": triage == "GREEN",
                "ai_triage": triage,
                "ai_confidence": confidence,
                "ai_summary": summary,
                "liveness_challenge": sanitize_text(challenge_prompt, 120),
                "liveness_checked_at": now_iso,
                "liveness_evidence_id": evidence_id,
            }
        )
        latest_doc.verification_checklist = checklist
        await db.commit()
        await publish_admin_event(
            "kyc_liveness_scored",
            {
                "doc_id": str(latest_doc.id),
                "user_id": str(current_user.id),
                "triage": triage,
                "confidence": confidence,
            },
        )

    return {
        "triage": triage,
        "confidence_score": confidence,
        "checks": checks,
        "summary": summary,
        "stored_evidence_id": evidence_id,
        "checked_at": now_iso,
    }
