from pathlib import Path
import secrets
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import Response
import mimetypes
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user
from app.database import get_db
from app.models import DriverProfile, Profile, User
from sqlalchemy import select
from datetime import datetime, timezone
from app.services.payment_service import enforce_payment_rate_limit
from app.services.storage_service import storage_service

router = APIRouter(prefix="/api/uploads", tags=["uploads"])

EVIDENCE_ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
}
EVIDENCE_MAX_BYTES = 5 * 1024 * 1024  # 5 MB


def _matches_magic(data: bytes, ext: str) -> bool:
    if ext == ".jpg":
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == ".pdf":
        return data.startswith(b"%PDF-")
    return False


@router.post("/payment-evidence")
async def upload_payment_evidence(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    await enforce_payment_rate_limit(current_user.id, "upload_evidence", max_calls=12, window_seconds=180)
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    ext = EVIDENCE_ALLOWED_TYPES.get(content_type)
    if not ext:
        raise HTTPException(
            status_code=400,
            detail="Payment evidence must be a JPG, PNG, WEBP image, or PDF document.",
        )

    data = await file.read()
    if not data or len(data) > EVIDENCE_MAX_BYTES:
        raise HTTPException(status_code=400, detail="Payment evidence must be smaller than 5 MB.")
    if not _matches_magic(data, ext):
        raise HTTPException(
            status_code=400,
            detail="File content does not match the declared image or PDF format.",
        )

    stored_name = f"ev_{current_user.id.hex[:8]}_{secrets.token_hex(16)}{ext}"
    await storage_service.put(
        f"private_evidence/{stored_name}",
        data,
        content_type,
        "payment_evidence",
    )

    return {
        "evidence_path": stored_name,
        "evidence_filename": (file.filename or stored_name)[:200],
        "evidence_mime": content_type,
        "evidence_size": len(data),
    }

@router.post("/profile-photo")
async def upload_profile_photo(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    ext = ALLOWED_TYPES.get(content_type)
    if not ext:
        raise HTTPException(status_code=400, detail="Only JPG, PNG, or WEBP profile images are supported")

    data = await file.read()
    if not data or len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Profile image must be smaller than 5 MB")
    if not _matches_magic(data, ext):
        raise HTTPException(status_code=400, detail="File content does not match the declared image format")

    filename = f"avatar_{current_user.username}_{secrets.token_hex(6)}{ext}"
    object_key = f"uploads/avatars/{filename}"
    await storage_service.put(object_key, data, content_type, "avatar")
    url = storage_service.public_url(object_key, "avatar")

    # Persist immediately to User, Profile, and DriverProfile (if any) so photo is never lost
    current_user.avatar_url = url
    prof = (await db.execute(select(Profile).where(Profile.user_id == current_user.id))).scalar_one_or_none()
    if prof:
        prof.avatar_url = url
        prof.updated_at = datetime.now(timezone.utc)
    drv = (await db.execute(select(DriverProfile).where(DriverProfile.user_id == current_user.id))).scalar_one_or_none()
    if drv:
        drv.profile_photo_url = url
        drv.updated_at = datetime.now(timezone.utc)
    await db.commit()

    return {
        "filename": filename,
        "url": url,
    }


ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
}


@router.post("/vehicle-photo")
async def upload_vehicle_photo(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    ext = ALLOWED_TYPES.get(content_type)
    if not ext:
        raise HTTPException(status_code=400, detail="Only JPG, PNG, or WEBP images are supported")

    data = await file.read()
    if not data or len(data) > 8 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image must be smaller than 8 MB")
    if not _matches_magic(data, ext):
        raise HTTPException(status_code=400, detail="File content does not match the declared image format")

    filename = f"{current_user.username}_{secrets.token_hex(6)}{ext}"
    object_key = f"uploads/vehicles/{filename}"
    await storage_service.put(object_key, data, content_type, "vehicle_image")
    url = storage_service.public_url(object_key, "vehicle_image")

    return {
        "filename": filename,
        "url": url,
        "path": url,
    }


@router.post("/admin/migrate-local-storage")
async def migrate_local_storage(
    current_user: User = Depends(get_current_user),
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only administrators can migrate stored files.")
    return await storage_service.migrate_local_files()


@router.get("/public/{object_key:path}")
async def serve_public_media_proxy(object_key: str):
    """
    Fast cached public media proxy for R2/local public assets (uploads/vehicles/*, uploads/avatars/*, uploads/chat/*).
    Guarantees images display even if a bucket's S3 API URL was stored instead of pub-xxx.r2.dev.
    """
    clean_key = object_key.lstrip("/")
    if clean_key.startswith("uploads/vehicles/"):
        purpose = "vehicle_image"
    elif clean_key.startswith("uploads/avatars/"):
        purpose = "avatar"
    elif clean_key.startswith("uploads/chat/"):
        purpose = "chat_attachment"
    else:
        raise HTTPException(status_code=403, detail="Only public media prefixes are served here.")

    try:
        data = await storage_service.get(clean_key, purpose)  # type: ignore[arg-type]
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Media file not found")

    mime = mimetypes.guess_type(clean_key)[0] or "application/octet-stream"
    return Response(
        content=data,
        media_type=mime,
        headers={
            "Cache-Control": "public, max-age=31536000, immutable",
            "X-Content-Type-Options": "nosniff",
        },
    )


CHAT_ALLOWED_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/heic": ".heic",
    "image/heif": ".heif",
    "video/mp4": ".mp4",
    "video/webm": ".webm",
    "video/quicktime": ".mov",
    "audio/webm": ".webm",
    "audio/ogg": ".ogg",
    "audio/mp4": ".m4a",
    "audio/x-m4a": ".m4a",
    "audio/aac": ".aac",
    "audio/mpeg": ".mp3",
    "audio/wav": ".wav",
    "audio/3gpp": ".3gp",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/csv": ".csv",
}

CHAT_EXT_TO_MIME = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".mp3": "audio/mpeg",
    ".ogg": "audio/ogg",
    ".wav": "audio/wav",
    ".3gp": "audio/3gpp",
    ".pdf": "application/pdf",
    ".txt": "text/plain",
    ".csv": "text/csv",
}


@router.post("/chat-file")
async def upload_chat_file(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    content_type = (file.content_type or "application/octet-stream").split(";")[0].strip().lower()
    ext = CHAT_ALLOWED_TYPES.get(content_type)
    if not ext:
        # Fallback to original filename extension when mobile browsers omit MIME type
        orig_ext = Path(file.filename or "").suffix.lower()
        if orig_ext in CHAT_EXT_TO_MIME:
            ext = orig_ext
            content_type = CHAT_EXT_TO_MIME[orig_ext]
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported file type: {content_type}")

    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File must be smaller than 25 MB")

    # Keep `name` <= 64 chars for Phoenix Messages.attachment/2 validation
    stored_name = f"chat_{secrets.token_hex(12)}{ext}"
    await storage_service.put(
        f"uploads/chat/{stored_name}",
        data,
        content_type,
        "chat_attachment",
    )

    # Register in PostgreSQL `uploads` table so Elixir Phoenix Messages.attachment/2 accepts it!
    await db.execute(
        text(
            """
            INSERT INTO uploads (id, name, owner_id, content_type)
            VALUES (gen_random_uuid(), :name, CAST(:owner_id AS uuid), :content_type)
            """
        ),
        {
            "name": stored_name,
            "owner_id": str(current_user.id),
            "content_type": content_type,
        },
    )
    await db.commit()

    kind = (
        "image"
        if content_type.startswith("image/")
        else "video"
        if content_type.startswith("video/")
        else "audio"
        if content_type.startswith("audio/")
        else "file"
    )
    return {
        "name": stored_name,
        "filename": (file.filename or stored_name)[:200],
        "url": storage_service.public_url(f"uploads/chat/{stored_name}", "chat_attachment"),
        "content_type": content_type,
        "mime": content_type,
        "size": len(data),
        "kind": kind,
    }
