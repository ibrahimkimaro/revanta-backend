import uuid
from datetime import date, datetime
from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    account_verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    account_verification_channel: Mapped[str] = mapped_column(String(12), default="email", nullable=False)
    account_verification_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    phone: Mapped[str | None] = mapped_column(String(32))
    account_type: Mapped[str] = mapped_column(String(30), default="individual", nullable=False)
    enabled_roles: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(30), default="VERIFIED", nullable=False)
    owner_verification_status: Mapped[str] = mapped_column(String(30), default="UNVERIFIED", nullable=False)
    owner_onboarding_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    driver_onboarding_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    business_name: Mapped[str | None] = mapped_column(String(255))
    tin_number: Mapped[str | None] = mapped_column(String(64))
    nida_or_passport: Mapped[str | None] = mapped_column(String(64))
    driving_licence_no: Mapped[str | None] = mapped_column(String(64))
    kyc_submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kyc_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kyc_review_note: Mapped[str | None] = mapped_column(Text)
    avatar_url: Mapped[str | None] = mapped_column(String(500))
    emergency_contact_name: Mapped[str | None] = mapped_column(String(140))
    emergency_contact_phone: Mapped[str | None] = mapped_column(String(32))
    date_of_birth: Mapped[date | None] = mapped_column(Date)
    residential_address: Mapped[str | None] = mapped_column(String(255))
    city: Mapped[str | None] = mapped_column(String(80), default="Dar es Salaam")
    preferred_language: Mapped[str] = mapped_column(String(5), default="en", nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    staff_role: Mapped[str] = mapped_column(String(40), default="user", nullable=False)
    custom_permissions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    assigned_support_agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    otp_pending: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    activation_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    preferences: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    vehicles: Mapped[list["Vehicle"]] = relationship(
        "Vehicle", back_populates="owner", passive_deletes=True
    )


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Profile(Base):
    __tablename__ = "profiles"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    avatar_url: Mapped[str | None] = mapped_column(String(500))
    bio: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Vehicle(Base):
    __tablename__ = "vehicles"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    business_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="SET NULL"), index=True
    )
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    make: Mapped[str] = mapped_column(String(60), nullable=False)
    model: Mapped[str] = mapped_column(String(80), nullable=False)
    year: Mapped[int] = mapped_column(Integer, nullable=False)
    plate_number: Mapped[str] = mapped_column(String(30), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    transmission: Mapped[str] = mapped_column(String(20), default="Automatic", nullable=False)
    fuel_type: Mapped[str] = mapped_column(String(20), default="Diesel", nullable=False)
    seats: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    city: Mapped[str] = mapped_column(String(80), default="Dar es Salaam", nullable=False)
    operating_zone: Mapped[str] = mapped_column(String(60), default="Upcountry Paved Roads", nullable=False)
    cross_border_allowed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    travel_scope: Mapped[str] = mapped_column(String(30), default="ALL_TANZANIA", nullable=False)
    allowed_regions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    excluded_regions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    rental_mode: Mapped[str] = mapped_column(String(30), default="both", nullable=False)
    pricing_modes: Mapped[list] = mapped_column(JSONB, default=lambda: ["daily"], nullable=False)
    daily_rate_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    hourly_rate_tzs: Mapped[int | None] = mapped_column(BigInteger)
    min_hours: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    per_km_rate_tzs: Mapped[int | None] = mapped_column(BigInteger)
    base_trip_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    use_cases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    weekly_rate_tzs: Mapped[int | None] = mapped_column(BigInteger)
    monthly_rate_tzs: Mapped[int | None] = mapped_column(BigInteger)
    deposit_tzs: Mapped[int] = mapped_column(BigInteger, default=300000, nullable=False)
    one_way_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    chauffeur_daily_tzs: Mapped[int] = mapped_column(BigInteger, default=60000, nullable=False)
    image_url: Mapped[str] = mapped_column(String(500), nullable=False)
    gallery_urls: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    features: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    description_en: Mapped[str] = mapped_column(Text, nullable=False)
    description_sw: Mapped[str] = mapped_column(Text, nullable=False)
    insurance_type: Mapped[str] = mapped_column(String(40), default="Commercial Hire & Reward", nullable=False)
    insurance_expires_at: Mapped[date | None] = mapped_column(Date)
    latra_expires_at: Mapped[date | None] = mapped_column(Date)
    roadworthiness_expires_at: Mapped[date | None] = mapped_column(Date)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auto_locked_reason: Mapped[str | None] = mapped_column(String(200))
    odometer_km: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_service_km: Mapped[int] = mapped_column(Integer, default=5000, nullable=False)
    default_agreement_terms: Mapped[str | None] = mapped_column(Text)
    default_fuel_policy: Mapped[str] = mapped_column(String(80), default="Return same fuel level", nullable=False)
    default_late_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=50000, nullable=False)
    mileage_limit_km_per_day: Mapped[int] = mapped_column(Integer, default=250, nullable=False)
    cancellation_policy: Mapped[str] = mapped_column(
        String(160), default="Free cancellation up to 24 hours before pickup", nullable=False
    )
    views_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rating_avg: Mapped[float] = mapped_column(Numeric(3, 2), default=4.90, nullable=False)
    trips_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    owner: Mapped["User"] = relationship("User", back_populates="vehicles")
    addons: Mapped[list["VehicleAddon"]] = relationship(
        "VehicleAddon", back_populates="vehicle", cascade="all, delete-orphan"
    )


class VehicleAddon(Base):
    __tablename__ = "vehicle_addons"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vehicle_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vehicles.id", ondelete="CASCADE"), nullable=False
    )
    name_en: Mapped[str] = mapped_column(String(120), nullable=False)
    name_sw: Mapped[str] = mapped_column(String(120), nullable=False)
    price_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    pricing_type: Mapped[str] = mapped_column(String(20), default="daily", nullable=False)

    vehicle: Mapped["Vehicle"] = relationship("Vehicle", back_populates="addons")


class Booking(Base):
    __tablename__ = "bookings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    booking_ref: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    vehicle_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vehicles.id", ondelete="CASCADE"), nullable=False
    )
    renter_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    business_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="SET NULL"), index=True
    )
    channel: Mapped[str] = mapped_column(String(30), default="marketplace", nullable=False)
    pricing_mode: Mapped[str] = mapped_column(String(20), default="daily", nullable=False)
    estimated_hours: Mapped[int | None] = mapped_column(Integer)
    estimated_km: Mapped[float | None] = mapped_column(Float)
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    pickup_city: Mapped[str] = mapped_column(String(80), nullable=False)
    dropoff_city: Mapped[str] = mapped_column(String(80), nullable=False)
    rental_mode: Mapped[str] = mapped_column(String(30), default="self_drive", nullable=False)
    intended_zone: Mapped[str] = mapped_column(String(60), default="City Only", nullable=False)
    cross_border_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    selected_addons: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    base_amount_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    addons_amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    one_way_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    deposit_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    total_amount_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payment_method: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    corporate_lpo_ref: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30), default="REQUESTED", nullable=False)
    handover_pin: Mapped[str | None] = mapped_column(String(6))
    owner_signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    renter_signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_signature_method: Mapped[str | None] = mapped_column(String(40))
    renter_signature_method: Mapped[str | None] = mapped_column(String(40))
    owner_signature_data: Mapped[str | None] = mapped_column(Text)
    renter_signature_data: Mapped[str | None] = mapped_column(Text)
    signing_otp_code: Mapped[str | None] = mapped_column(String(6))
    signing_otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agreement_hash: Mapped[str | None] = mapped_column(String(64))
    agreement_pdf_key: Mapped[str | None] = mapped_column(String(500))
    custom_agreement_text: Mapped[str | None] = mapped_column(Text)
    invoice_items: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    late_fee_per_day_tzs: Mapped[int] = mapped_column(BigInteger, default=50000, nullable=False)
    fuel_policy: Mapped[str] = mapped_column(String(80), default="Return same fuel level", nullable=False)
    deposit_status: Mapped[str] = mapped_column(String(30), default="HELD", nullable=False)
    handover_inspection: Mapped[dict | None] = mapped_column(JSONB)
    return_inspection: Mapped[dict | None] = mapped_column(JSONB)
    fines: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    co_driver_name: Mapped[str | None] = mapped_column(String(120))
    co_driver_licence: Mapped[str | None] = mapped_column(String(64))
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    payment_status: Mapped[str] = mapped_column(String(40), default="UNPAID", nullable=False)
    receipt_number: Mapped[str | None] = mapped_column(String(40))
    transaction_ref: Mapped[str | None] = mapped_column(String(80))
    voucher_no: Mapped[str | None] = mapped_column(String(40))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    original_return_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    current_return_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    extension_history: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    renter_terms_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    handover_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rating: Mapped[int | None] = mapped_column(Integer)
    review_text: Mapped[str | None] = mapped_column(Text)
    deposit_deducted_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    dispute_reason: Mapped[str | None] = mapped_column(Text)
    dispute_resolution: Mapped[str | None] = mapped_column(Text)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    vehicle: Mapped["Vehicle"] = relationship("Vehicle")
    renter: Mapped["User"] = relationship("User", foreign_keys=[renter_id])
    owner: Mapped["User"] = relationship("User", foreign_keys=[owner_id])


class PlatformSetting(Base):
    __tablename__ = "platform_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AiUsageRecord(Base):
    __tablename__ = "ai_usage_records"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    model: Mapped[str] = mapped_column(String(160), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    succeeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    actor_name: Mapped[str] = mapped_column(String(160), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(80), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DeliveryLog(Base):
    __tablename__ = "delivery_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    channel: Mapped[str] = mapped_column(String(20), nullable=False)
    recipient_masked: Mapped[str] = mapped_column(String(255), nullable=False)
    purpose: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    failure_code: Mapped[str | None] = mapped_column(String(50))
    otp_ref: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str | None] = mapped_column(String(200))
    body: Mapped[str | None] = mapped_column(Text)
    link: Mapped[str | None] = mapped_column(String(255))
    booking_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class OwnerPaymentProfile(Base):
    __tablename__ = "owner_payment_profiles"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    account_holder_name: Mapped[str] = mapped_column(String(160), nullable=False)
    mobile_money_provider: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    mobile_money_number: Mapped[str] = mapped_column(String(32), nullable=False)
    bank_name: Mapped[str | None] = mapped_column(String(120))
    bank_account_name: Mapped[str | None] = mapped_column(String(160))
    bank_account_number: Mapped[str | None] = mapped_column(String(64))
    default_payment_method: Mapped[str] = mapped_column(String(30), default="MOBILE_MONEY", nullable=False)
    verification_status: Mapped[str] = mapped_column(String(30), default="VERIFIED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    owner: Mapped["User"] = relationship("User")


class BookingPayment(Base):
    __tablename__ = "booking_payments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("bookings.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    renter_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    payment_method: Mapped[str] = mapped_column(String(30), default="MOBILE_MONEY", nullable=False)
    mobile_money_provider: Mapped[str | None] = mapped_column(String(40))
    owner_account_name_snapshot: Mapped[str | None] = mapped_column(String(160))
    owner_mobile_number_snapshot: Mapped[str | None] = mapped_column(String(32))
    owner_provider_snapshot: Mapped[str | None] = mapped_column(String(40))
    amount_due_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    amount_paid_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="TZS", nullable=False)
    payment_status: Mapped[str] = mapped_column(String(40), default="UNPAID", nullable=False)
    verification_source: Mapped[str] = mapped_column(String(30), default="MANUAL_OWNER", nullable=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    confirmed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    confirmed_by_name: Mapped[str | None] = mapped_column(String(160))
    rejection_reason: Mapped[str | None] = mapped_column(Text)
    dispute_reason: Mapped[str | None] = mapped_column(Text)
    locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    booking: Mapped["Booking"] = relationship("Booking")
    submissions: Mapped[list["PaymentSubmission"]] = relationship(
        "PaymentSubmission", back_populates="payment", cascade="all, delete-orphan"
    )
    adjustments: Mapped[list["PaymentAdjustment"]] = relationship(
        "PaymentAdjustment", back_populates="payment", cascade="all, delete-orphan"
    )
    receipt: Mapped["DigitalReceipt | None"] = relationship(
        "DigitalReceipt", back_populates="payment", uselist=False, cascade="all, delete-orphan"
    )


class PaymentSubmission(Base):
    __tablename__ = "payment_submissions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    payment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("booking_payments.id", ondelete="CASCADE"), nullable=False
    )
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("bookings.id", ondelete="CASCADE"), nullable=False
    )
    submitted_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    payment_method: Mapped[str] = mapped_column(String(30), nullable=False)
    mobile_money_provider: Mapped[str | None] = mapped_column(String(40))
    transaction_reference: Mapped[str | None] = mapped_column(String(80))
    amount_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payer_phone: Mapped[str | None] = mapped_column(String(32))
    evidence_path: Mapped[str | None] = mapped_column(String(500))
    evidence_filename: Mapped[str | None] = mapped_column(String(200))
    evidence_mime: Mapped[str | None] = mapped_column(String(100))
    evidence_size: Mapped[int | None] = mapped_column(Integer)
    notes: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(40), default="PENDING_OWNER_CONFIRMATION", nullable=False)
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    payment: Mapped["BookingPayment"] = relationship("BookingPayment", back_populates="submissions")


class PaymentAdjustment(Base):
    __tablename__ = "payment_adjustments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    payment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("booking_payments.id", ondelete="CASCADE"), nullable=False
    )
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("bookings.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    amount_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    reference: Mapped[str | None] = mapped_column(String(80))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by_name: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    payment: Mapped["BookingPayment"] = relationship("BookingPayment", back_populates="adjustments")


class DigitalReceipt(Base):
    __tablename__ = "digital_receipts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    payment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("booking_payments.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("bookings.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    receipt_number: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    verification_token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    booking_ref: Mapped[str] = mapped_column(String(24), nullable=False)
    vehicle_summary: Mapped[str] = mapped_column(String(240), nullable=False)
    owner_name: Mapped[str] = mapped_column(String(160), nullable=False)
    renter_name: Mapped[str] = mapped_column(String(160), nullable=False)
    amount_received_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="TZS", nullable=False)
    payment_method: Mapped[str] = mapped_column(String(30), nullable=False)
    mobile_money_provider: Mapped[str | None] = mapped_column(String(40))
    transaction_reference: Mapped[str | None] = mapped_column(String(80))
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confirmed_by_name: Mapped[str] = mapped_column(String(160), nullable=False)
    statement: Mapped[str] = mapped_column(
        String(240),
        default="Payment received and confirmed by the vehicle owner through MyRydeLink.",
        nullable=False,
    )
    receipt_pdf_key: Mapped[str | None] = mapped_column(String(500))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    payment: Mapped["BookingPayment"] = relationship("BookingPayment", back_populates="receipt")


# ==============================================================================
# PROFESSIONAL DRIVER HIRING MARKETPLACE MODELS
# ==============================================================================


class CustomerVehicle(Base):
    """Customer-owned vehicles registered for Professional Driver Hiring (never listed on rental fleet)."""

    __tablename__ = "customer_vehicles"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    make: Mapped[str] = mapped_column(String(60), nullable=False)
    model: Mapped[str] = mapped_column(String(80), nullable=False)
    year: Mapped[int] = mapped_column(Integer, default=2020, nullable=False)
    plate_number: Mapped[str] = mapped_column(String(32), nullable=False)
    color: Mapped[str] = mapped_column(String(40), default="Silver", nullable=False)
    category: Mapped[str] = mapped_column(String(40), default="SUV", nullable=False)
    transmission: Mapped[str] = mapped_column(String(20), default="Automatic", nullable=False)
    fuel_type: Mapped[str] = mapped_column(String(24), default="Petrol", nullable=False)
    current_fuel_level: Mapped[str] = mapped_column(String(32), default="3/4 (75%)", nullable=False)
    odometer_km: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    photos: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    special_instructions: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    owner_user: Mapped["User"] = relationship("User")


class DriverProfile(Base):
    """Verified Professional Driver profile, KYC documents (private storage), availability & GPS state."""

    __tablename__ = "driver_profiles"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    business_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="SET NULL"), index=True
    )
    application_status: Mapped[str] = mapped_column(String(40), default="DRAFT", nullable=False)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    profile_photo_url: Mapped[str | None] = mapped_column(String(500))
    date_of_birth: Mapped[date | None] = mapped_column(Date)
    residential_address: Mapped[str | None] = mapped_column(String(255))
    emergency_contact_name: Mapped[str | None] = mapped_column(String(140))
    emergency_contact_phone: Mapped[str | None] = mapped_column(String(32))
    phone_otp_code: Mapped[str | None] = mapped_column(String(6))
    phone_otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    phone_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Identity verification (private docs in /app/private_driver_docs — NEVER public!)
    identity_doc_type: Mapped[str] = mapped_column(String(30), default="NIDA", nullable=False)
    identity_doc_number: Mapped[str | None] = mapped_column(String(80))
    identity_doc_front_path: Mapped[str | None] = mapped_column(String(500))
    identity_doc_back_path: Mapped[str | None] = mapped_column(String(500))
    selfie_liveness_path: Mapped[str | None] = mapped_column(String(500))
    identity_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Driving licence
    licence_number: Mapped[str | None] = mapped_column(String(64))
    licence_photo_path: Mapped[str | None] = mapped_column(String(500))
    licence_categories: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    licence_expiry_date: Mapped[date | None] = mapped_column(Date)
    years_experience: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    transmission_capability: Mapped[str] = mapped_column(String(24), default="both", nullable=False)
    vehicle_categories: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)

    # Professional background
    bio: Mapped[str | None] = mapped_column(Text)
    previous_employers: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    languages: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    training_certificates: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    references_list: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)

    # Availability & authorized location
    is_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    working_hours: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    service_areas: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    base_city: Mapped[str] = mapped_column(String(80), default="Dar es Salaam", nullable=False)
    current_lat: Mapped[float | None] = mapped_column(Float)
    current_lng: Mapped[float | None] = mapped_column(Float)
    last_location_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    location_consent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    data_processing_consent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consent_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Direct mobile money payout details (reusing Tanzania payment rails)
    payout_provider: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    payout_number: Mapped[str | None] = mapped_column(String(32))
    payout_account_name: Mapped[str | None] = mapped_column(String(160))

    # Verification audit & reputation
    admin_review_notes: Mapped[str | None] = mapped_column(Text)
    requested_documents_note: Mapped[str | None] = mapped_column(Text)
    verified_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_history: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    rating_avg: Mapped[float] = mapped_column(Numeric(3, 2), default=5.00, nullable=False)
    completed_bookings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])


class DriverBooking(Base):
    """End-to-end Professional Driver booking lifecycle, before/after vehicle inspection, live tracking & payments."""

    __tablename__ = "driver_bookings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    booking_ref: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    customer_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    driver_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    preferred_driver_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    customer_vehicle_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("customer_vehicles.id", ondelete="SET NULL")
    )

    booking_type: Mapped[str] = mapped_column(String(30), default="ONE_WAY", nullable=False)
    discovery_mode: Mapped[str] = mapped_column(String(20), default="MANUAL", nullable=False)
    booking_date: Mapped[date] = mapped_column(Date, nullable=False)
    pickup_time: Mapped[str] = mapped_column(String(16), nullable=False)
    duration_hours: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    estimated_distance_km: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)

    # Pickup coordinates & directions
    pickup_lat: Mapped[float] = mapped_column(Float, nullable=False)
    pickup_lng: Mapped[float] = mapped_column(Float, nullable=False)
    pickup_address: Mapped[str] = mapped_column(String(255), nullable=False)
    pickup_city: Mapped[str] = mapped_column(String(80), default="Dar es Salaam", nullable=False)
    pickup_landmark: Mapped[str | None] = mapped_column(String(200))
    pickup_instructions: Mapped[str | None] = mapped_column(Text)

    # Destination & multi-stops & optional recipient
    dest_lat: Mapped[float] = mapped_column(Float, nullable=False)
    dest_lng: Mapped[float] = mapped_column(Float, nullable=False)
    dest_address: Mapped[str] = mapped_column(String(255), nullable=False)
    dest_city: Mapped[str] = mapped_column(String(80), default="Dar es Salaam", nullable=False)
    dest_instructions: Mapped[str | None] = mapped_column(Text)
    stops: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    handover_to_recipient: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    recipient_name: Mapped[str | None] = mapped_column(String(140))
    recipient_phone: Mapped[str | None] = mapped_column(String(32))

    # Customer vehicle snapshot
    vehicle_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    # State machine & OTP security
    status: Mapped[str] = mapped_column(String(32), default="PENDING_DRIVER", nullable=False)
    declined_driver_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    trip_start_otp: Mapped[str | None] = mapped_column(String(6))
    trip_start_otp_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    trip_start_otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    delivery_confirm_otp: Mapped[str | None] = mapped_column(String(6))
    delivery_otp_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    arrived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    destination_reached_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancellation_reason: Mapped[str | None] = mapped_column(Text)

    # Digital before & after vehicle handover checklists
    pre_trip_inspection: Mapped[dict | None] = mapped_column(JSONB)
    post_trip_inspection: Mapped[dict | None] = mapped_column(JSONB)

    # Configurable pricing & direct payment tracking
    base_fare_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    distance_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    stops_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    waiting_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    overtime_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    cancellation_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    platform_commission_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    driver_earnings_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    total_amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)

    payment_method: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    payment_status: Mapped[str] = mapped_column(String(32), default="UNPAID", nullable=False)
    payer_phone: Mapped[str | None] = mapped_column(String(32))
    payment_reference: Mapped[str | None] = mapped_column(String(80))
    payment_evidence_path: Mapped[str | None] = mapped_column(String(500))
    payment_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    payment_confirmed_by_name: Mapped[str | None] = mapped_column(String(160))
    receipt_number: Mapped[str | None] = mapped_column(String(40))
    receipt_verification_token: Mapped[str | None] = mapped_column(String(64))

    # Authorized live GPS tracking & safety
    location_tracking_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_driver_lat: Mapped[float | None] = mapped_column(Float)
    last_driver_lng: Mapped[float | None] = mapped_column(Float)
    last_driver_heading: Mapped[float | None] = mapped_column(Float)
    last_driver_speed_kmh: Mapped[float | None] = mapped_column(Float)
    last_driver_loc_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    route_deviation_alert: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    delay_alert: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Mutual reviews & disputes
    customer_rating: Mapped[int | None] = mapped_column(Integer)
    customer_review: Mapped[str | None] = mapped_column(Text)
    driver_rating: Mapped[int | None] = mapped_column(Integer)
    driver_review: Mapped[str | None] = mapped_column(Text)
    dispute_reason: Mapped[str | None] = mapped_column(Text)
    dispute_resolution: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    customer: Mapped["User"] = relationship("User", foreign_keys=[customer_id])
    driver: Mapped["User | None"] = relationship("User", foreign_keys=[driver_id])
    customer_vehicle: Mapped["CustomerVehicle | None"] = relationship("CustomerVehicle")


class DriverLocationPoint(Base):
    """Authorized GPS telemetry trail recorded strictly during active driver bookings."""

    __tablename__ = "driver_location_points"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("driver_bookings.id", ondelete="CASCADE"), nullable=False
    )
    driver_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    lat: Mapped[float] = mapped_column(Float, nullable=False)
    lng: Mapped[float] = mapped_column(Float, nullable=False)
    speed_kmh: Mapped[float | None] = mapped_column(Float)
    heading: Mapped[float | None] = mapped_column(Float)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DriverIncident(Base):
    """Emergency SOS, damage reports, route deviation, or disputes tied to a professional driver booking."""

    __tablename__ = "driver_incidents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    booking_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("driver_bookings.id", ondelete="CASCADE"), nullable=False
    )
    reporter_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    reporter_role: Mapped[str] = mapped_column(String(20), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="MEDIUM", nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    lat: Mapped[float | None] = mapped_column(Float)
    lng: Mapped[float | None] = mapped_column(Float)
    photos: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    admin_notes: Mapped[str | None] = mapped_column(Text)
    resolved_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    booking: Mapped["DriverBooking"] = relationship("DriverBooking")
    reporter: Mapped["User"] = relationship("User", foreign_keys=[reporter_id])


class VerificationDocument(Base):
    """Extensible per-category verification records (NIDA, Driving Licence, Insurance, LATRA, etc.) with encrypted vault, anti-fraud & PDPC retention."""

    __tablename__ = "verification_documents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    vehicle_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vehicles.id", ondelete="SET NULL")
    )
    doc_type: Mapped[str] = mapped_column(String(40), nullable=False)  # nida, driving_licence, insurance, latra, ...
    document_number: Mapped[str] = mapped_column(String(120), nullable=False)
    image_path: Mapped[str | None] = mapped_column(String(500))
    image_filename: Mapped[str | None] = mapped_column(String(220))
    image_mime: Mapped[str | None] = mapped_column(String(100))
    back_image_path: Mapped[str | None] = mapped_column(String(500))
    back_image_filename: Mapped[str | None] = mapped_column(String(220))
    back_image_mime: Mapped[str | None] = mapped_column(String(100))
    doc_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    image_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    duplicate_flag: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    licence_categories: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    verification_checklist: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    expires_at: Mapped[date | None] = mapped_column(Date)
    status: Mapped[str] = mapped_column(String(40), default="PENDING_REVIEW", nullable=False)
    admin_note: Mapped[str | None] = mapped_column(Text)
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_by_name: Mapped[str | None] = mapped_column(String(160))
    consent_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retention_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deletion_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deletion_request_reason: Mapped[str | None] = mapped_column(Text)
    files_purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    vehicle: Mapped["Vehicle | None"] = relationship("Vehicle", foreign_keys=[vehicle_id])


class SiteVisit(Base):
    """Privacy-safe visitor telemetry tracking page visits, unique visitors & signup conversion."""

    __tablename__ = "site_visits"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    visitor_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    path: Mapped[str] = mapped_column(String(255), default="/", nullable=False)
    referrer: Mapped[str | None] = mapped_column(String(255))
    device_type: Mapped[str] = mapped_column(String(24), default="desktop", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SecurityEvent(Base):
    """OWASP defense-in-depth security telemetry: blocked DDoS/rate limits, XSS/SQLi/SSRF/CSRF probes & PII audit."""

    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="MEDIUM", nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    method: Mapped[str | None] = mapped_column(String(12))
    path: Mapped[str | None] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    blocked: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class LegalDocument(Base):
    """Versioned Terms & Conditions, Privacy Policy, KYC Consent & Rental Liability terms managed by Admin."""

    __tablename__ = "legal_documents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(60), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    version: Mapped[str] = mapped_column(String(32), default="v1.0", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    requires_consent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_by_name: Mapped[str | None] = mapped_column(String(160))
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UserConsent(Base):
    """Immutable timestamped proof of user acceptance of Terms, Privacy Policy & KYC Data Processing Consent."""

    __tablename__ = "user_consents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("legal_documents.id", ondelete="CASCADE"), nullable=False
    )
    document_slug: Mapped[str] = mapped_column(String(60), nullable=False)
    document_version: Mapped[str] = mapped_column(String(32), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(255))
    accepted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])


class SupportTicket(Base):
    """Customer Support ticketing system with agent assignment, SLA tracking & real-time updates."""

    __tablename__ = "support_tickets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_ref: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    assigned_agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    category: Mapped[str] = mapped_column(String(40), default="general", nullable=False)
    priority: Mapped[str] = mapped_column(String(20), default="MEDIUM", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="OPEN", nullable=False)
    subject: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    resolution_note: Mapped[str | None] = mapped_column(Text)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    assigned_agent: Mapped["User | None"] = relationship("User", foreign_keys=[assigned_agent_id])
    messages: Mapped[list["SupportMessage"]] = relationship(
        "SupportMessage", back_populates="ticket", cascade="all, delete-orphan"
    )


class SupportMessage(Base):
    """Conversation thread on a customer support ticket (including private internal staff notes)."""

    __tablename__ = "support_messages"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("support_tickets.id", ondelete="CASCADE"), nullable=False
    )
    sender_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    sender_name: Mapped[str] = mapped_column(String(160), nullable=False)
    sender_role: Mapped[str] = mapped_column(String(30), default="user", nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    is_internal: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    ticket: Mapped["SupportTicket"] = relationship("SupportTicket", back_populates="messages")


# ==============================================================================
# MARKETPLACE MONETIZATION, COMMISSION LEDGER & SUBSCRIPTION MANAGEMENT
# ==============================================================================


class CommissionRule(Base):
    """Configurable backend pricing rules for Vehicle Rentals and Pro Driver Services."""

    __tablename__ = "commission_rules"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # vehicle_rental | driver_service
    service_type: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)

    # Customer service fee (percentage + fixed, bounded by min/max)
    customer_service_fee_pct: Mapped[float] = mapped_column(Float, default=3.0, nullable=False)
    customer_service_fee_fixed_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    customer_service_fee_min_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    customer_service_fee_max_tzs: Mapped[int] = mapped_column(BigInteger, default=250000, nullable=False)

    # Provider commission (Owner or Pro Driver percentage + fixed, bounded by min/max)
    provider_commission_pct: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    provider_commission_fixed_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    provider_commission_min_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    provider_commission_max_tzs: Mapped[int] = mapped_column(BigInteger, default=500000, nullable=False)

    # Optional explicit cancellation fee (only charged when cancellation policy triggers)
    cancellation_fee_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    currency: Mapped[str] = mapped_column(String(10), default="TZS", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinancialLedgerEntry(Base):
    """Immutable, idempotent financial ledger tracking every commission, fee, settlement, subscription & reversal."""

    __tablename__ = "financial_ledger"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Deterministic unique key prevents duplicate commission deductions or duplicate settlement credits
    idempotency_key: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    # CUSTOMER_SERVICE_FEE | OWNER_COMMISSION | DRIVER_COMMISSION | SUBSCRIPTION_PAYMENT
    # SETTLEMENT_PAYMENT | REFUND_REVERSAL | DISPUTE_HOLD | CANCELLATION_FEE | ADMIN_ADJUSTMENT
    entry_type: Mapped[str] = mapped_column(String(40), nullable=False)
    # vehicle_rental | driver_service | subscription | settlement
    service_type: Mapped[str] = mapped_column(String(40), nullable=False)
    # DEBIT_USER (provider owes MyRydeLink) | CREDIT_USER (provider paid MyRydeLink / reversal) | PLATFORM_REVENUE
    direction: Mapped[str] = mapped_column(String(30), nullable=False)

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    booking_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("bookings.id", ondelete="SET NULL")
    )
    driver_booking_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("driver_bookings.id", ondelete="SET NULL")
    )
    subscription_invoice_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    settlement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    booking_ref: Mapped[str | None] = mapped_column(String(60))
    gross_amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    fee_amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    net_amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    commission_rate_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    currency: Mapped[str] = mapped_column(String(10), default="TZS", nullable=False)
    # POSTED | SETTLED | REVERSED | DISPUTED
    status: Mapped[str] = mapped_column(String(30), default="POSTED", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])


class SubscriptionPlan(Base):
    """Optional subscription plans for Pro Drivers, Individual Owners, and Fleet/Business Owners."""

    __tablename__ = "subscription_plans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    code: Mapped[str] = mapped_column(String(60), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # driver | individual_owner | fleet_owner
    target_role: Mapped[str] = mapped_column(String(30), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    monthly_price_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    annual_price_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    grace_period_days: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    # Structured feature entitlements + display bullets
    features: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    is_default_free: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UserSubscription(Base):
    """Tracks a user's optional subscription lifecycle (upgrade, downgrade, grace period, expiry, cancel)."""

    __tablename__ = "user_subscriptions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    plan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("subscription_plans.id", ondelete="RESTRICT"), nullable=False
    )
    # monthly | annual | free
    billing_cycle: Mapped[str] = mapped_column(String(20), default="monthly", nullable=False)
    # ACTIVE | PENDING_PAYMENT | GRACE_PERIOD | EXPIRED | CANCELLED
    status: Mapped[str] = mapped_column(String(30), default="ACTIVE", nullable=False)
    price_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    grace_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    auto_renew: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    plan: Mapped["SubscriptionPlan"] = relationship("SubscriptionPlan")


class SubscriptionInvoice(Base):
    """Subscription checkout invoice & payment verification history."""

    __tablename__ = "subscription_invoices"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    invoice_number: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    subscription_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user_subscriptions.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    plan_code: Mapped[str] = mapped_column(String(60), nullable=False)
    plan_name: Mapped[str] = mapped_column(String(120), nullable=False)
    billing_cycle: Mapped[str] = mapped_column(String(20), nullable=False)
    amount_tzs: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    payment_method: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    payer_phone: Mapped[str | None] = mapped_column(String(40))
    payment_reference: Mapped[str | None] = mapped_column(String(120))
    # PENDING_VERIFICATION | PAID | REJECTED | REFUNDED
    status: Mapped[str] = mapped_column(String(30), default="PENDING_VERIFICATION", nullable=False)
    verified_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    subscription: Mapped["UserSubscription"] = relationship("UserSubscription")


class CommissionSettlement(Base):
    """Owner / Pro Driver payment submitted to clear their MyRydeLink commission debt balance."""

    __tablename__ = "commission_settlements"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    settlement_ref: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role_scope: Mapped[str] = mapped_column(String(30), default="owner", nullable=False)  # owner | driver
    amount_tzs: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payment_method: Mapped[str] = mapped_column(String(40), default="M-Pesa", nullable=False)
    payer_phone: Mapped[str | None] = mapped_column(String(40))
    payment_reference: Mapped[str | None] = mapped_column(String(120))
    # PENDING_VERIFICATION | CONFIRMED | REJECTED
    status: Mapped[str] = mapped_column(String(30), default="PENDING_VERIFICATION", nullable=False)
    verified_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])


class Business(Base):
    """Multi-tenant business entity (Fleet Operator, Tour Company, Logistics/Moving Provider)."""

    __tablename__ = "businesses"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(60), default="vehicle_rental", nullable=False)
    logo_url: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    contact_email: Mapped[str | None] = mapped_column(String(255))
    contact_phone: Mapped[str | None] = mapped_column(String(32))
    whatsapp_number: Mapped[str | None] = mapped_column(String(32))
    city: Mapped[str] = mapped_column(String(80), default="Dar es Salaam", nullable=False)
    operating_locations: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    marketplace_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    payment_model: Mapped[str] = mapped_column(String(30), default="agency", nullable=False)
    commission_rate_bps: Mapped[int | None] = mapped_column(Integer)
    verification_status: Mapped[str] = mapped_column(String(30), default="UNVERIFIED", nullable=False)
    default_policies: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    website_config: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    custom_domain: Mapped[str | None] = mapped_column(String(255), unique=True, index=True)
    domain_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    members: Mapped[list["BusinessMember"]] = relationship(
        "BusinessMember", back_populates="business", cascade="all, delete-orphan"
    )


class BusinessMember(Base):
    """Tenant staff membership and role-based access control (RBAC) for a Business."""

    __tablename__ = "business_members"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    business_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(30), default="STAFF", nullable=False)
    permissions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    invited_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    business: Mapped["Business"] = relationship("Business", back_populates="members")
    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])


class VehicleBlockedDate(Base):
    """Owner/business maintenance or private unavailability window for a vehicle."""

    __tablename__ = "vehicle_blocked_dates"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vehicle_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vehicles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    business_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="SET NULL"), index=True
    )
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    reason: Mapped[str] = mapped_column(String(200), default="Unavailable / Maintenance", nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BookingHold(Base):
    """Short-lived temporary reservation lock (e.g. 15 min) preventing concurrent double bookings."""

    __tablename__ = "booking_holds"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vehicle_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vehicles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    business_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="SET NULL"), index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    channel: Mapped[str] = mapped_column(String(30), default="marketplace", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE", nullable=False)  # ACTIVE | CONVERTED | EXPIRED | RELEASED
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BusinessApiKey(Base):
    """Scoped partner/business API key (SHA-256 hashed at rest; raw secret shown once on creation)."""

    __tablename__ = "business_api_keys"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    business_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("businesses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    scopes: Mapped[list] = mapped_column(JSONB, default=lambda: ["vehicles:read", "availability:read", "bookings:write"], nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
