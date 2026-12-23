from pathlib import Path
from contextlib import asynccontextmanager
import logging
import mimetypes

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.config import settings
from app.database import AsyncSessionLocal, Base, engine, redis_client
from app.middleware.security_middleware import SecurityDefenseMiddleware
from app.routers import (
    admin,
    ai,
    auth,
    bookings,
    businesses,
    chat,
    driver_bookings,
    drivers,
    governance,
    locations,
    monetization,
    notifications,
    payments,
    support,
    uploads,
    vehicles,
    verifications,
)
from app.seed import seed_demo_data
from app.services.monetization_service import ensure_default_monetization_data
from app.services.storage_service import StorageError, StoragePurpose, storage_service
from app.services.tenant_service import backfill_legacy_owner_businesses

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    storage_service.validate_config()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        migrations = [
            'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"',
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS account_verified BOOLEAN NOT NULL DEFAULT TRUE",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS account_verification_channel VARCHAR(12) NOT NULL DEFAULT 'email'",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS account_verification_expires_at TIMESTAMPTZ",
            "ALTER TABLE delivery_logs ADD COLUMN IF NOT EXISTS otp_ref VARCHAR(64)",
            """
            CREATE TABLE IF NOT EXISTS email_verification_tokens (
                id UUID PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash VARCHAR(64) NOT NULL UNIQUE,
                expires_at TIMESTAMPTZ NOT NULL,
                used_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """,
            "CREATE INDEX IF NOT EXISTS ix_email_verification_tokens_user_id ON email_verification_tokens (user_id)",
            "CREATE INDEX IF NOT EXISTS ix_email_verification_tokens_token_hash ON email_verification_tokens (token_hash)",
            # Ensure Phoenix Realtime Chat & Uploads tables exist on fresh Render / Neon PostgreSQL
            """
            CREATE TABLE IF NOT EXISTS chat_groups (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                slug VARCHAR(64) NOT NULL UNIQUE,
                name VARCHAR(120) NOT NULL,
                topic VARCHAR(200) NOT NULL DEFAULT '',
                avatar_url VARCHAR(300),
                created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS chat_group_members (
                group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                role VARCHAR(10) NOT NULL DEFAULT 'member',
                status VARCHAR(10) NOT NULL DEFAULT 'invited',
                invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                joined_at TIMESTAMPTZ,
                PRIMARY KEY (group_id, user_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS chat_messages (
                id BIGSERIAL PRIMARY KEY,
                client_id VARCHAR(64) NOT NULL,
                topic VARCHAR(200) NOT NULL,
                author_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                author_name VARCHAR(255) NOT NULL,
                author_username VARCHAR(50) NOT NULL,
                body TEXT NOT NULL,
                reply_to JSONB,
                recipient_id UUID REFERENCES users(id) ON DELETE CASCADE,
                read_at TIMESTAMPTZ,
                attachment JSONB,
                edited_at TIMESTAMPTZ,
                deleted_at TIMESTAMPTZ,
                inserted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_chat_messages_author_client UNIQUE (author_id, client_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS chat_clears (
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                topic VARCHAR(200) NOT NULL,
                up_to BIGINT NOT NULL,
                cleared_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (user_id, topic)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS uploads (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                name VARCHAR(255) NOT NULL,
                owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content_type VARCHAR(100) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """,
            "CREATE INDEX IF NOT EXISTS ix_chat_messages_topic_id ON chat_messages(topic, id)",
            "CREATE INDEX IF NOT EXISTS ix_chat_messages_unread ON chat_messages(recipient_id) WHERE read_at IS NULL",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS driving_licence_no VARCHAR(64)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_submitted_at TIMESTAMPTZ",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_reviewed_at TIMESTAMPTZ",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_review_note TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS staff_role VARCHAR(40) NOT NULL DEFAULT 'user'",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS custom_permissions JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS assigned_support_agent_id UUID",
            "UPDATE users SET staff_role = 'super_admin' WHERE is_admin = TRUE AND staff_role = 'user'",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url VARCHAR(500)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS emergency_contact_name VARCHAR(140)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS emergency_contact_phone VARCHAR(32)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS date_of_birth DATE",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS residential_address VARCHAR(255)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS preferences JSONB NOT NULL DEFAULT '{}'::jsonb",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS enabled_roles JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS owner_verification_status VARCHAR(30) NOT NULL DEFAULT 'UNVERIFIED'",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS owner_onboarding_deadline TIMESTAMPTZ",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS driver_onboarding_deadline TIMESTAMPTZ",
            # PDPC 2022 & Secure KYC Verification Vault migrations
            "ALTER TABLE verification_documents ALTER COLUMN status TYPE VARCHAR(40)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS back_image_path VARCHAR(500)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS back_image_filename VARCHAR(220)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS back_image_mime VARCHAR(100)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS doc_fingerprint VARCHAR(64)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS image_sha256 VARCHAR(64)",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS duplicate_flag BOOLEAN NOT NULL DEFAULT FALSE",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS licence_categories JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS verification_checklist JSONB NOT NULL DEFAULT '{}'::jsonb",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS consent_accepted_at TIMESTAMPTZ",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS retention_expires_at TIMESTAMPTZ",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS deletion_requested_at TIMESTAMPTZ",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS deletion_request_reason TEXT",
            "ALTER TABLE verification_documents ADD COLUMN IF NOT EXISTS files_purged_at TIMESTAMPTZ",
            "CREATE INDEX IF NOT EXISTS ix_verif_docs_fingerprint ON verification_documents(doc_fingerprint)",
            "CREATE INDEX IF NOT EXISTS ix_verif_docs_image_sha256 ON verification_documents(image_sha256)",
            "UPDATE users SET enabled_roles = jsonb_build_array(account_type) WHERE (enabled_roles IS NULL OR enabled_roles = '[]'::jsonb) AND account_type IN ('individual', 'business', 'driver', 'admin')",
            "UPDATE users SET owner_verification_status = 'VERIFIED' WHERE account_type = 'business' AND verification_status = 'VERIFIED' AND owner_verification_status = 'UNVERIFIED'",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS odometer_km INT NOT NULL DEFAULT 0",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS next_service_km INT NOT NULL DEFAULT 5000",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS default_agreement_terms TEXT",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS default_fuel_policy VARCHAR(80) NOT NULL DEFAULT 'Return same fuel level'",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS default_late_fee_tzs BIGINT NOT NULL DEFAULT 50000",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS mileage_limit_km_per_day INT NOT NULL DEFAULT 250",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS cancellation_policy VARCHAR(160) NOT NULL DEFAULT 'Free cancellation up to 24 hours before pickup'",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS travel_scope VARCHAR(30) NOT NULL DEFAULT 'ALL_TANZANIA'",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS allowed_regions JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS excluded_regions JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS pricing_modes JSONB NOT NULL DEFAULT '[\"daily\"]'::jsonb",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS hourly_rate_tzs BIGINT",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS min_hours INT NOT NULL DEFAULT 2",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS per_km_rate_tzs BIGINT",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS base_trip_fee_tzs BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS use_cases JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE vehicles ADD COLUMN IF NOT EXISTS business_id UUID",
            "CREATE INDEX IF NOT EXISTS ix_vehicles_business_id ON vehicles(business_id)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS business_id UUID",
            "CREATE INDEX IF NOT EXISTS ix_bookings_business_id ON bookings(business_id)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS channel VARCHAR(30) NOT NULL DEFAULT 'marketplace'",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS pricing_mode VARCHAR(20) NOT NULL DEFAULT 'daily'",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS estimated_hours INT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS estimated_km DOUBLE PRECISION",
            "ALTER TABLE driver_profiles ADD COLUMN IF NOT EXISTS business_id UUID",
            "CREATE INDEX IF NOT EXISTS ix_driver_profiles_business_id ON driver_profiles(business_id)",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_business_members_biz_user ON business_members(business_id, user_id)",
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS title VARCHAR(200)",
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS body TEXT",
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS booking_id UUID",
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS is_read BOOLEAN NOT NULL DEFAULT FALSE",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS owner_signed_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS renter_signed_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS owner_signature_method VARCHAR(40)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS renter_signature_method VARCHAR(40)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS owner_signature_data TEXT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS renter_signature_data TEXT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS signing_otp_code VARCHAR(6)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS signing_otp_expires_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS agreement_hash VARCHAR(64)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS agreement_pdf_key VARCHAR(500)",
            "ALTER TABLE digital_receipts ADD COLUMN IF NOT EXISTS receipt_pdf_key VARCHAR(500)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS custom_agreement_text TEXT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS invoice_items JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS late_fee_per_day_tzs BIGINT NOT NULL DEFAULT 50000",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS fuel_policy VARCHAR(80) NOT NULL DEFAULT 'Return same fuel level'",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS deposit_status VARCHAR(30) NOT NULL DEFAULT 'HELD'",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS deposit_deducted_tzs BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS dispute_reason TEXT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS dispute_resolution TEXT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS handover_inspection JSONB",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS return_inspection JSONB",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS fines JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS co_driver_name VARCHAR(120)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS co_driver_licence VARCHAR(64)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS payment_status VARCHAR(40) NOT NULL DEFAULT 'UNPAID'",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS receipt_number VARCHAR(40)",
            "ALTER TABLE bookings ALTER COLUMN receipt_number TYPE VARCHAR(40)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS transaction_ref VARCHAR(80)",
            "ALTER TABLE bookings ALTER COLUMN transaction_ref TYPE VARCHAR(80)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS voucher_no VARCHAR(40)",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS original_return_deadline TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS current_return_deadline TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS extension_history JSONB NOT NULL DEFAULT '[]'::jsonb",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS renter_terms_accepted_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS handover_confirmed_at TIMESTAMPTZ",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS rating INT",
            "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS review_text TEXT",
            "CREATE INDEX IF NOT EXISTS ix_booking_payments_owner_status ON booking_payments(owner_id, payment_status)",
            "CREATE INDEX IF NOT EXISTS ix_booking_payments_renter ON booking_payments(renter_id)",
            "CREATE INDEX IF NOT EXISTS ix_payment_submissions_payment ON payment_submissions(payment_id, created_at DESC)",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_submissions_provider_ref ON payment_submissions(mobile_money_provider, transaction_reference) WHERE transaction_reference IS NOT NULL AND status <> 'REJECTED'",
            "CREATE INDEX IF NOT EXISTS ix_payment_adjustments_payment ON payment_adjustments(payment_id)",
            "CREATE INDEX IF NOT EXISTS ix_digital_receipts_token ON digital_receipts(verification_token)",
            "CREATE INDEX IF NOT EXISTS ix_customer_vehicles_user ON customer_vehicles(owner_user_id)",
            "CREATE INDEX IF NOT EXISTS ix_driver_profiles_status_avail ON driver_profiles(application_status, is_available)",
            "CREATE INDEX IF NOT EXISTS ix_driver_bookings_customer ON driver_bookings(customer_id, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS ix_driver_bookings_driver ON driver_bookings(driver_id, status)",
            "CREATE INDEX IF NOT EXISTS ix_driver_location_points_booking ON driver_location_points(booking_id, recorded_at DESC)",
            "CREATE INDEX IF NOT EXISTS ix_driver_incidents_booking ON driver_incidents(booking_id, status)",
            "CREATE INDEX IF NOT EXISTS ix_verification_docs_type_status ON verification_documents(doc_type, status)",
            "CREATE INDEX IF NOT EXISTS ix_verification_docs_user_type ON verification_documents(user_id, doc_type)",
            "CREATE INDEX IF NOT EXISTS ix_site_visits_created ON site_visits(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS ix_site_visits_hash ON site_visits(visitor_hash)",
            "CREATE INDEX IF NOT EXISTS ix_security_events_created ON security_events(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS ix_security_events_type ON security_events(event_type, severity)",
            "CREATE INDEX IF NOT EXISTS ix_user_consents_user_doc ON user_consents(user_id, document_slug)",
            "CREATE INDEX IF NOT EXISTS ix_support_tickets_status ON support_tickets(status, assigned_agent_id)",
            # Backfill existing user NIDA numbers into verification_documents if not already present
            """
            INSERT INTO verification_documents (
                id, user_id, doc_type, document_number, status, submitted_at, created_at, updated_at
            )
            SELECT
                gen_random_uuid(),
                u.id,
                'nida',
                u.nida_or_passport,
                CASE WHEN u.verification_status IN ('VERIFIED', 'PENDING_REVIEW', 'REJECTED', 'EXPIRED')
                     THEN u.verification_status ELSE 'PENDING_REVIEW' END,
                COALESCE(u.kyc_submitted_at, u.created_at, NOW()),
                COALESCE(u.created_at, NOW()),
                NOW()
            FROM users u
            WHERE NULLIF(TRIM(u.nida_or_passport), '') IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM verification_documents d
                  WHERE d.user_id = u.id AND d.doc_type = 'nida'
              )
            """,
            # Backfill existing user Driving Licence numbers into verification_documents
            """
            INSERT INTO verification_documents (
                id, user_id, doc_type, document_number, status, submitted_at, created_at, updated_at
            )
            SELECT
                gen_random_uuid(),
                u.id,
                'driving_licence',
                u.driving_licence_no,
                CASE WHEN u.verification_status IN ('VERIFIED', 'PENDING_REVIEW', 'REJECTED', 'EXPIRED')
                     THEN u.verification_status ELSE 'PENDING_REVIEW' END,
                COALESCE(u.kyc_submitted_at, u.created_at, NOW()),
                COALESCE(u.created_at, NOW()),
                NOW()
            FROM users u
            WHERE NULLIF(TRIM(u.driving_licence_no), '') IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM verification_documents d
                  WHERE d.user_id = u.id AND d.doc_type = 'driving_licence'
              )
            """,
            # Backfill existing vehicle Insurance & LATRA dates into verification_documents for admin management
            """
            INSERT INTO verification_documents (
                id, user_id, vehicle_id, doc_type, document_number, expires_at, status, submitted_at, created_at, updated_at
            )
            SELECT
                gen_random_uuid(),
                v.owner_id,
                v.id,
                'insurance',
                'INS-' || REPLACE(UPPER(v.plate_number), ' ', ''),
                v.insurance_expires_at,
                CASE WHEN v.is_verified THEN 'VERIFIED' ELSE 'PENDING_REVIEW' END,
                COALESCE(v.created_at, NOW()),
                COALESCE(v.created_at, NOW()),
                NOW()
            FROM vehicles v
            WHERE v.insurance_expires_at IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM verification_documents d
                  WHERE d.vehicle_id = v.id AND d.doc_type = 'insurance'
              )
            """,
            """
            INSERT INTO verification_documents (
                id, user_id, vehicle_id, doc_type, document_number, expires_at, status, submitted_at, created_at, updated_at
            )
            SELECT
                gen_random_uuid(),
                v.owner_id,
                v.id,
                'latra',
                'LATRA-' || REPLACE(UPPER(v.plate_number), ' ', ''),
                v.latra_expires_at,
                CASE WHEN v.is_verified THEN 'VERIFIED' ELSE 'PENDING_REVIEW' END,
                COALESCE(v.created_at, NOW()),
                COALESCE(v.created_at, NOW()),
                NOW()
            FROM vehicles v
            WHERE v.latra_expires_at IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM verification_documents d
                  WHERE d.vehicle_id = v.id AND d.doc_type = 'latra'
              )
            """,
            # Seed registered payment profiles for existing verified business owners missing one
            """
            INSERT INTO owner_payment_profiles (
                id, owner_id, account_holder_name, mobile_money_provider,
                mobile_money_number, default_payment_method, verification_status
            )
            SELECT
                gen_random_uuid(),
                u.id,
                COALESCE(NULLIF(u.business_name, ''), u.full_name),
                CASE WHEN u.city = 'Arusha' THEN 'Airtel Money' ELSE 'M-Pesa' END,
                COALESCE(NULLIF(u.phone, ''), '+255754201880'),
                'MOBILE_MONEY',
                CASE WHEN u.verification_status = 'VERIFIED' THEN 'VERIFIED' ELSE 'PENDING_REVIEW' END
            FROM users u
            WHERE u.account_type = 'business'
              AND NOT EXISTS (SELECT 1 FROM owner_payment_profiles p WHERE p.owner_id = u.id)
            """,
        ]
        for sql in migrations:
            await conn.execute(text(sql))
        # Backfill notification for any existing pending REQUESTED bookings without one
        await conn.execute(
            text(
                """
                INSERT INTO notifications (id, user_id, kind, title, body, link, booking_id, is_read)
                SELECT
                    gen_random_uuid(),
                    b.owner_id,
                    'booking_request',
                    'New Car Request · ' || b.booking_ref,
                    u.full_name || ' requested ' || v.title || ' (' || v.plate_number || ') from ' || b.start_date || ' to ' || b.end_date || '.',
                    '/owner?tab=bookings',
                    b.id,
                    FALSE
                FROM bookings b
                JOIN users u ON u.id = b.renter_id
                JOIN vehicles v ON v.id = b.vehicle_id
                WHERE b.status = 'REQUESTED'
                  AND NOT EXISTS (
                      SELECT 1 FROM notifications n WHERE n.booking_id = b.id AND n.user_id = b.owner_id
                  )
                """
            )
        )
    async with AsyncSessionLocal() as db:
        await seed_demo_data(db)
        await governance.ensure_default_legal_docs(db)
        await ensure_default_monetization_data(db)
        await backfill_legacy_owner_businesses(db)
    yield


app = FastAPI(
    title="MyRydeLink Mobility API",
    version="1.2.0",
    description="Tanzania Vehicle Rental Marketplace & Fleet SaaS API (OWASP Hardened)",
    lifespan=lifespan,
)


@app.exception_handler(StorageError)
async def handle_storage_error(_request: Request, exc: StorageError):
    logger.error("Storage operation failed: %s", exc)
    return JSONResponse(
        status_code=503,
        content={"detail": "File storage is temporarily unavailable. Please try again."},
    )

# Defense-in-Depth OWASP Security Middleware (Headers, Rate Limiting, Anti-DDoS, WAF, CSRF)
app.add_middleware(SecurityDefenseMiddleware)

# Hardened CORS: explicit trusted origins from CORS_ORIGINS env (Vercel/custom domain) + LAN/dev regex
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o for o in settings.cors_list if o != "*"],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|([a-z0-9-]+\.)*vercel\.app|([a-z0-9-]+\.)*rovanta\.(tz|com))(:\d+)?$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With", "X-CSRF-Token"],
)

app.include_router(admin.router)
app.include_router(ai.router)
app.include_router(auth.router)
app.include_router(businesses.router)
app.include_router(vehicles.router)
app.include_router(bookings.router)
app.include_router(drivers.router)
app.include_router(driver_bookings.router)
app.include_router(chat.router)
app.include_router(notifications.router)
app.include_router(payments.router)
app.include_router(uploads.router)
app.include_router(verifications.router)
app.include_router(governance.router)
app.include_router(locations.router)
app.include_router(monetization.router)
app.include_router(support.router)


@app.get("/uploads/{file_path:path}")
async def get_public_upload(file_path: str):
    parts = file_path.split("/", 1)
    if len(parts) != 2:
        return JSONResponse(status_code=404, content={"detail": "File not found"})
    category, filename = parts
    purpose_by_category: dict[str, StoragePurpose] = {
        "vehicles": "vehicle_image",
        "avatars": "avatar",
        "chat": "chat_attachment",
    }
    purpose = purpose_by_category.get(category)
    if (
        not purpose
        or not filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
    ):
        return JSONResponse(status_code=404, content={"detail": "File not found"})
    key = f"uploads/{file_path}"
    try:
        content = await storage_service.get(key, purpose)
    except FileNotFoundError:
        return JSONResponse(status_code=404, content={"detail": "File not found"})
    return Response(
        content=content,
        media_type=mimetypes.guess_type(filename)[0] or "application/octet-stream",
        headers={
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
        },
    )


Path("/app/uploads/vehicles").mkdir(parents=True, exist_ok=True)
Path("/app/uploads/avatars").mkdir(parents=True, exist_ok=True)
Path("/app/private_evidence").mkdir(parents=True, exist_ok=True)
Path("/app/private_driver_docs").mkdir(parents=True, exist_ok=True)
Path("/app/private_verifications").mkdir(parents=True, exist_ok=True)
app.mount("/uploads", StaticFiles(directory="/app/uploads"), name="uploads")


@app.get("/")
async def root_status():
    return {"status": "ok", "service": "rovanta-api", "health": "/health"}


@app.get("/health")
@app.get("/heathy")
async def health():
    db_ok = False
    redis_ok = False
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
            db_ok = True
    except Exception:
        pass
    try:
        redis_ok = bool(await redis_client.ping())
    except Exception:
        pass
    return {
        "status": "ok" if (db_ok and redis_ok) else "degraded",
        "service": "rovanta-fastapi",
        "postgres": db_ok,
        "redis": redis_ok,
    }
