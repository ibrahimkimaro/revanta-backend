from __future__ import annotations

import asyncio
import mimetypes
from pathlib import Path, PurePosixPath
import secrets
from typing import Literal
from urllib.parse import quote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.config import settings

StoragePurpose = Literal[
    "avatar",
    "vehicle_image",
    "chat_attachment",
    "driver_verification",
    "identity_verification",
    "payment_evidence",
    "payment_receipt",
    "rental_agreement",
]
PRIVATE_LOCAL_PREFIXES = (
    "private_evidence",
    "private_driver_docs",
    "private_verifications",
    "private_agreements",
    "private_receipts",
)
PURPOSE_VISIBILITY: dict[StoragePurpose, Literal["public", "private"]] = {
    "avatar": "public",
    "vehicle_image": "public",
    "chat_attachment": "public",
    "driver_verification": "private",
    "identity_verification": "private",
    "payment_evidence": "private",
    "payment_receipt": "private",
    "rental_agreement": "private",
}


class StorageError(RuntimeError):
    """Raised when a configured storage provider cannot complete an operation."""


class StorageService:
    """Central object-storage adapter for public and private MyRydeLink files."""

    def __init__(self) -> None:
        self._r2_client = None

    def validate_config(self) -> None:
        if settings.storage_backend == "local":
            return
        if settings.storage_backend != "r2":
            raise StorageError(f"Unsupported storage backend: {settings.storage_backend}")
        missing = [
            name
            for name, value in (
                ("R2_ACCOUNT_ID", settings.r2_account_id),
                ("R2_ACCESS_KEY_ID", settings.r2_access_key_id),
                ("R2_SECRET_ACCESS_KEY", settings.r2_secret_access_key),
                ("R2_PUBLIC_BUCKET", settings.r2_public_bucket),
                ("R2_PRIVATE_BUCKET", settings.r2_private_bucket),
                ("R2_PUBLIC_BASE_URL", settings.r2_public_base_url),
            )
            if not value
        ]
        if missing:
            raise StorageError(f"R2 storage is missing configuration: {', '.join(missing)}")
        if settings.r2_public_bucket == settings.r2_private_bucket:
            pub_p = self._prefix("public")
            priv_p = self._prefix("private")
            if not pub_p or not priv_p or pub_p == priv_p:
                raise StorageError(
                    "When sharing one R2 bucket, R2_PUBLIC_PREFIX and R2_PRIVATE_PREFIX must be distinct folders (e.g. public-media and private-media)."
                )
        if not settings.r2_public_base_url.startswith("https://"):
            raise StorageError("R2_PUBLIC_BASE_URL must use HTTPS")

    def _visibility(self, purpose: StoragePurpose) -> Literal["public", "private"]:
        try:
            return PURPOSE_VISIBILITY[purpose]
        except KeyError as exc:
            raise ValueError("Unsupported storage purpose") from exc

    def _bucket(self, visibility: Literal["public", "private"]) -> str:
        return settings.r2_public_bucket if visibility == "public" else settings.r2_private_bucket

    def _prefix(self, visibility: Literal["public", "private"]) -> str:
        raw = settings.r2_public_prefix if visibility == "public" else settings.r2_private_prefix
        cleaned = raw.strip().strip("/")
        if cleaned:
            return cleaned
        # Default folder isolation automatically when both buckets point to the same single bucket
        if settings.r2_public_bucket and settings.r2_public_bucket == settings.r2_private_bucket:
            return "public-media" if visibility == "public" else "private-media"
        return ""

    def _r2_key(self, key: str, visibility: Literal["public", "private"]) -> str:
        prefix = self._prefix(visibility)
        if not prefix:
            return key
        if key == prefix or key.startswith(f"{prefix}/"):
            return key
        return f"{prefix}/{key}"

    def _validated_key(self, key: str) -> str:
        path = PurePosixPath(key)
        if (
            not key
            or "\\" in key
            or "\x00" in key
            or path.is_absolute()
            or any(part in ("", ".", "..") for part in path.parts)
        ):
            raise ValueError("Invalid storage object key")
        return path.as_posix()

    def _client(self):
        if self._r2_client is None:
            missing = [
                name
                for name, value in (
                    ("R2_ACCOUNT_ID", settings.r2_account_id),
                    ("R2_ACCESS_KEY_ID", settings.r2_access_key_id),
                    ("R2_SECRET_ACCESS_KEY", settings.r2_secret_access_key),
                )
                if not value
            ]
            if missing:
                raise StorageError(f"R2 storage is missing configuration: {', '.join(missing)}")
            self._r2_client = boto3.client(
                "s3",
                endpoint_url=f"https://{settings.r2_account_id}.r2.cloudflarestorage.com",
                aws_access_key_id=settings.r2_access_key_id,
                aws_secret_access_key=settings.r2_secret_access_key,
                region_name="auto",
            )
        return self._r2_client

    def _local_path(self, key: str) -> Path:
        root = Path(settings.storage_local_root).resolve()
        local_key = (
            f"uploads/{key}"
            if any(key == prefix or key.startswith(f"{prefix}/") for prefix in PRIVATE_LOCAL_PREFIXES)
            else key
        )
        destination = (root / local_key).resolve()
        if not destination.is_relative_to(root):
            raise ValueError("Invalid storage object key")
        return destination

    def _legacy_local_paths(self, key: str) -> list[Path]:
        paths = [self._local_path(key)]
        if any(key.startswith(f"{prefix}/") for prefix in PRIVATE_LOCAL_PREFIXES):
            old_path = (Path(settings.storage_local_root).resolve() / key).resolve()
            if old_path not in paths:
                paths.append(old_path)
        return paths

    def _remove_local_path(self, path: Path, *, secure: bool) -> None:
        if not path.exists():
            return
        try:
            if path.is_symlink():
                path.unlink()
                return
            if secure:
                size = path.stat().st_size
                with path.open("r+b") as local_file:
                    local_file.write(secrets.token_bytes(size))
                    local_file.flush()
            path.unlink()
        except OSError as exc:
            raise StorageError("Legacy local file could not be removed after migration") from exc

    def _remove_local_legacy_copy(self, key: str, *, secure: bool) -> None:
        for path in self._legacy_local_paths(key):
            self._remove_local_path(path, secure=secure)

    def _get_r2(self, key: str, purpose: StoragePurpose) -> bytes:
        visibility = self._visibility(purpose)
        r2_key = self._r2_key(key, visibility)
        try:
            response = self._client().get_object(Bucket=self._bucket(visibility), Key=r2_key)
            return response["Body"].read()
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in ("NoSuchKey", "404", "NotFound"):
                raise FileNotFoundError(key) from exc
            raise StorageError("R2 could not retrieve the file") from exc
        except BotoCoreError as exc:
            raise StorageError("R2 could not retrieve the file") from exc

    def _copy_local_file_to_r2(
        self,
        key: str,
        content: bytes,
        content_type: str,
        purpose: StoragePurpose,
        source_path: Path,
    ) -> None:
        self._put(key, content, content_type, purpose)
        stored_content = self._get_r2(key, purpose)
        if stored_content != content:
            raise StorageError("R2 file verification failed; the local copy was kept")
        self._remove_local_path(source_path, secure=PURPOSE_VISIBILITY[purpose] == "private")

    def _put(
        self,
        key: str,
        content: bytes,
        content_type: str,
        purpose: StoragePurpose,
    ) -> None:
        visibility = self._visibility(purpose)
        if settings.storage_backend == "local":
            path = self._local_path(key)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            return
        if settings.storage_backend != "r2":
            raise StorageError(f"Unsupported storage backend: {settings.storage_backend}")
        try:
            self._client().put_object(
                Bucket=self._bucket(visibility),
                Key=self._r2_key(key, visibility),
                Body=content,
                ContentType=content_type,
                CacheControl=(
                    "public, max-age=31536000, immutable"
                    if visibility == "public"
                    else "private, no-store"
                ),
            )
        except BotoCoreError as exc:
            raise StorageError("R2 could not store the uploaded file") from exc

    async def put(
        self,
        key: str,
        content: bytes,
        content_type: str,
        purpose: StoragePurpose,
    ) -> str:
        safe_key = self._validated_key(key)
        await asyncio.to_thread(self._put, safe_key, content, content_type, purpose)
        return safe_key

    def _get(self, key: str, purpose: StoragePurpose) -> bytes:
        if settings.storage_backend == "local":
            try:
                return self._local_path(key).read_bytes()
            except FileNotFoundError:
                raise
            except OSError as exc:
                raise StorageError("Local storage could not read the file") from exc
        if settings.storage_backend != "r2":
            raise StorageError(f"Unsupported storage backend: {settings.storage_backend}")
        try:
            return self._get_r2(key, purpose)
        except FileNotFoundError:
            for legacy_path in self._legacy_local_paths(key):
                try:
                    content = legacy_path.read_bytes()
                except FileNotFoundError:
                    continue
                content_type = mimetypes.guess_type(key)[0] or "application/octet-stream"
                self._copy_local_file_to_r2(
                    key,
                    content,
                    content_type,
                    purpose,
                    legacy_path,
                )
                return content
            raise FileNotFoundError(key)

    async def get(self, key: str, purpose: StoragePurpose) -> bytes:
        safe_key = self._validated_key(key)
        return await asyncio.to_thread(self._get, safe_key, purpose)

    def _delete(self, key: str, purpose: StoragePurpose) -> None:
        visibility = self._visibility(purpose)
        if settings.storage_backend == "local":
            try:
                self._local_path(key).unlink(missing_ok=True)
            except OSError as exc:
                raise StorageError("Local storage could not delete the file") from exc
            return
        if settings.storage_backend != "r2":
            raise StorageError(f"Unsupported storage backend: {settings.storage_backend}")
        try:
            self._client().delete_object(Bucket=self._bucket(visibility), Key=self._r2_key(key, visibility))
        except BotoCoreError as exc:
            raise StorageError("R2 could not delete the file") from exc
        self._remove_local_legacy_copy(key, secure=visibility == "private")

    async def delete(self, key: str, purpose: StoragePurpose) -> None:
        safe_key = self._validated_key(key)
        await asyncio.to_thread(self._delete, safe_key, purpose)

    def public_url(self, key: str, purpose: StoragePurpose) -> str:
        if self._visibility(purpose) != "public":
            raise ValueError("Private files cannot be exposed through a public URL")
        safe_key = self._validated_key(key)
        if settings.storage_backend == "local":
            return f"/{quote(safe_key, safe='/')}"
        if settings.storage_backend != "r2":
            raise StorageError(f"Unsupported storage backend: {settings.storage_backend}")
        if not settings.r2_public_base_url:
            raise StorageError("R2_PUBLIC_BASE_URL is required for public files")
        base = settings.r2_public_base_url.rstrip("/")
        # Guard against private S3 API endpoints (*.r2.cloudflarestorage.com) which fail in browser <img> tags with CORB/403
        if ".r2.cloudflarestorage.com" in base.lower():
            return f"/api/uploads/public/{quote(safe_key, safe='/')}"
        r2_key = self._r2_key(safe_key, "public")
        return f"{base}/{quote(r2_key, safe='/')}"

    async def migrate_local_files(self) -> dict[str, int]:
        """Copy legacy files to their configured buckets, then securely remove local copies."""
        self.validate_config()
        if settings.storage_backend != "r2":
            raise StorageError("Set STORAGE_BACKEND=r2 before migrating local files")

        folders: tuple[tuple[str, StoragePurpose], ...] = (
            ("uploads/vehicles", "vehicle_image"),
            ("uploads/avatars", "avatar"),
            ("uploads/chat", "chat_attachment"),
            ("private_evidence", "payment_evidence"),
            ("private_driver_docs", "driver_verification"),
            ("private_verifications", "identity_verification"),
        )
        migrated_files = 0
        migrated_bytes = 0
        root = Path(settings.storage_local_root).resolve()
        for prefix, purpose in folders:
            folders_to_scan = [self._local_path(prefix)]
            if any(prefix.startswith(f"{private}/") or prefix == private for private in PRIVATE_LOCAL_PREFIXES):
                old_path = (root / prefix).resolve()
                if old_path not in folders_to_scan:
                    folders_to_scan.append(old_path)
            for folder in folders_to_scan:
                if not folder.exists():
                    continue
                for path in folder.rglob("*"):
                    if path.is_symlink() or not path.is_file():
                        continue
                    relative_name = path.relative_to(folder).as_posix()
                    key = self._validated_key(f"{prefix}/{relative_name}")
                    content = await asyncio.to_thread(path.read_bytes)
                    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
                    await asyncio.to_thread(
                        self._copy_local_file_to_r2,
                        key,
                        content,
                        content_type,
                        purpose,
                        path,
                    )
                    migrated_files += 1
                    migrated_bytes += len(content)
        return {"files": migrated_files, "bytes": migrated_bytes}


storage_service = StorageService()
