import asyncio
from io import BytesIO

import pytest

from app.config import settings
from app.services.storage_service import StorageService


def test_local_storage_round_trip_and_public_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "storage_backend", "local")
    monkeypatch.setattr(settings, "storage_local_root", str(tmp_path))
    storage = StorageService()
    key = "uploads/vehicles/car.jpg"

    asyncio.run(storage.put(key, b"vehicle image", "image/jpeg", "vehicle_image"))

    assert asyncio.run(storage.get(key, "vehicle_image")) == b"vehicle image"
    assert storage.public_url(key, "vehicle_image") == f"/{key}"
    with pytest.raises(ValueError, match="Private files"):
        storage.public_url("private_evidence/proof.pdf", "payment_evidence")
    with pytest.raises(ValueError, match="Invalid storage object key"):
        asyncio.run(storage.get("../outside", "vehicle_image"))

    asyncio.run(storage.delete(key, "vehicle_image"))
    with pytest.raises(FileNotFoundError):
        asyncio.run(storage.get(key, "vehicle_image"))


def test_r2_storage_uses_bucket_for_file_purpose(monkeypatch):
    class FakeS3:
        def __init__(self):
            self.objects = {}

        def put_object(self, **kwargs):
            self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

        def get_object(self, **kwargs):
            try:
                body = self.objects[(kwargs["Bucket"], kwargs["Key"])]
            except KeyError as exc:
                raise FileNotFoundError(kwargs["Key"]) from exc
            return {"Body": BytesIO(body)}

        def delete_object(self, **kwargs):
            self.objects.pop((kwargs["Bucket"], kwargs["Key"]), None)

    monkeypatch.setattr(settings, "storage_backend", "r2")
    monkeypatch.setattr(settings, "r2_public_bucket", "public-media")
    monkeypatch.setattr(settings, "r2_private_bucket", "private-files")
    monkeypatch.setattr(settings, "r2_public_base_url", "https://media.example.test")
    storage = StorageService()
    fake_s3 = FakeS3()
    storage._r2_client = fake_s3
    key = "private_agreements/booking.pdf"

    asyncio.run(storage.put(key, b"pdf", "application/pdf", "rental_agreement"))

    assert fake_s3.objects[("private-files", key)] == b"pdf"
    assert asyncio.run(storage.get(key, "rental_agreement")) == b"pdf"
    with pytest.raises(ValueError, match="Private files"):
        storage.public_url(key, "rental_agreement")
    asyncio.run(storage.delete(key, "rental_agreement"))
    assert not fake_s3.objects


def test_private_legacy_file_is_verified_in_r2_before_removal(tmp_path, monkeypatch):
    class FakeS3:
        def __init__(self):
            self.objects = {}

        def put_object(self, **kwargs):
            self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

        def get_object(self, **kwargs):
            try:
                body = self.objects[(kwargs["Bucket"], kwargs["Key"])]
            except KeyError as exc:
                raise FileNotFoundError(kwargs["Key"]) from exc
            return {"Body": BytesIO(body)}

    monkeypatch.setattr(settings, "storage_backend", "r2")
    monkeypatch.setattr(settings, "storage_local_root", str(tmp_path))
    monkeypatch.setattr(settings, "r2_public_bucket", "public-media")
    monkeypatch.setattr(settings, "r2_private_bucket", "private-files")
    key = "private_evidence/ev_test.pdf"
    local_path = tmp_path / key
    local_path.parent.mkdir(parents=True)
    local_path.write_bytes(b"legacy private evidence")
    storage = StorageService()
    fake_s3 = FakeS3()
    storage._r2_client = fake_s3

    assert asyncio.run(storage.get(key, "payment_evidence")) == b"legacy private evidence"
    assert fake_s3.objects[("private-files", key)] == b"legacy private evidence"
    assert not local_path.exists()


def test_migration_includes_existing_private_directories(tmp_path, monkeypatch):
    class FakeS3:
        def __init__(self):
            self.objects = {}

        def put_object(self, **kwargs):
            self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

        def get_object(self, **kwargs):
            return {"Body": BytesIO(self.objects[(kwargs["Bucket"], kwargs["Key"])])}

    monkeypatch.setattr(settings, "storage_backend", "r2")
    monkeypatch.setattr(settings, "storage_local_root", str(tmp_path))
    monkeypatch.setattr(settings, "r2_account_id", "account")
    monkeypatch.setattr(settings, "r2_access_key_id", "key")
    monkeypatch.setattr(settings, "r2_secret_access_key", "secret")
    monkeypatch.setattr(settings, "r2_public_bucket", "public-media")
    monkeypatch.setattr(settings, "r2_private_bucket", "private-files")
    monkeypatch.setattr(settings, "r2_public_base_url", "https://media.example.test")
    legacy_path = tmp_path / "private_verifications" / "id.enc"
    legacy_path.parent.mkdir()
    legacy_path.write_bytes(b"encrypted identity document")
    storage = StorageService()
    fake_s3 = FakeS3()
    storage._r2_client = fake_s3

    result = asyncio.run(storage.migrate_local_files())

    assert result == {"files": 1, "bytes": len(b"encrypted identity document")}
    assert (
        fake_s3.objects[("private-files", "private_verifications/id.enc")]
        == b"encrypted identity document"
    )
    assert not legacy_path.exists()
