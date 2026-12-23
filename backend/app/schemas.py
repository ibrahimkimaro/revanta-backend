from datetime import date, datetime
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field


class UserPublic(BaseModel):
    id: UUID
    email: str
    account_verified: bool = True
    username: str
    full_name: str
    phone: str | None = None
    account_type: str
    enabled_roles: list[str] = Field(default_factory=list)
    verification_status: str
    owner_verification_status: str = "UNVERIFIED"
    owner_onboarding_deadline: datetime | None = None
    driver_onboarding_deadline: datetime | None = None
    business_name: str | None = None
    tin_number: str | None = None
    nida_or_passport: str | None = None
    driving_licence_no: str | None = None
    kyc_submitted_at: datetime | None = None
    kyc_reviewed_at: datetime | None = None
    kyc_review_note: str | None = None
    avatar_url: str | None = None
    emergency_contact_name: str | None = None
    emergency_contact_phone: str | None = None
    date_of_birth: date | None = None
    residential_address: str | None = None
    city: str | None = None
    preferred_language: str = "en"
    is_admin: bool = False
    staff_role: str = "user"
    custom_permissions: list[str] = Field(default_factory=list)
    assigned_support_agent_id: UUID | None = None
    preferences: dict = Field(default_factory=dict)
    created_at: datetime | None = None

    model_config = {"from_attributes": True}


class ProfileUpdateRequest(BaseModel):
    email: EmailStr | None = None
    full_name: str | None = None
    phone: str | None = None
    city: str | None = None
    avatar_url: str | None = None
    emergency_contact_name: str | None = None
    emergency_contact_phone: str | None = None
    date_of_birth: date | None = None
    residential_address: str | None = None
    business_name: str | None = None
    tin_number: str | None = None
    nida_or_passport: str | None = None
    driving_licence_no: str | None = None
    preferred_language: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class PreferencesUpdateRequest(BaseModel):
    preferences: dict


class DeleteAccountRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    confirm: str


class RoleSwitchRequest(BaseModel):
    role: str = Field(pattern="^(individual|business|driver)$")


class RoleActivateRequest(BaseModel):
    role: str = Field(pattern="^(individual|business|driver)$")
    business_name: str | None = Field(default=None, max_length=255)
    tin_number: str | None = Field(default=None, max_length=64)


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    phone: str | None = None
    verification_channel: str = Field(default="email", pattern="^(email|phone)$")
    account_type: str = Field(default="individual", pattern="^(individual|business|driver)$")
    business_name: str | None = None
    tin_number: str | None = None
    city: str = "Dar es Salaam"
    preferred_language: str = Field(default="en", pattern="^(en|sw)$")


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    remember_me: bool = False


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str | None = None
    chat_token: str
    session_timeout_seconds: int = 600
    expires_at: int | None = None
    user: UserPublic


class AccountVerificationChallenge(BaseModel):
    verification_required: bool = True
    verification_method: str = "email_link"
    email: EmailStr
    channel: str = Field(pattern="^(email|phone)$")
    destination_masked: str
    expires_at: datetime
    expired: bool = False
    code_active: bool = True
    delivery_accepted: bool = True
    delivery_error_code: str | None = None
    delivery_error: str | None = None
    message: str
    live_token: str | None = None
    reopened: bool = False
    reopened_at: datetime | None = None
    input_available_at: datetime | None = None


class VerifyAccountRequest(BaseModel):
    email: EmailStr
    code: str = Field(pattern=r"^\d{6}$")
    remember_me: bool = False


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=1, max_length=512)
    remember_me: bool = False


class AddonIn(BaseModel):
    name_en: str
    name_sw: str
    price_tzs: int = Field(ge=0)
    pricing_type: str = Field(default="daily", pattern="^(daily|flat)$")


class AddonOut(AddonIn):
    id: UUID

    model_config = {"from_attributes": True}


class OwnerBadge(BaseModel):
    id: UUID
    username: str
    full_name: str
    business_name: str | None = None
    account_type: str
    verification_status: str
    city: str | None = None
    avatar_url: str | None = None
    phone: str | None = None

    model_config = {"from_attributes": True}


class VehicleCreate(BaseModel):
    business_id: UUID | None = None
    title: str = Field(min_length=3, max_length=160)
    make: str
    model: str
    year: int = Field(ge=1960, le=2028)
    plate_number: str
    category: str
    transmission: str = "Automatic"
    fuel_type: str = "Diesel"
    seats: int = Field(default=5, ge=1, le=200)
    city: str = "Dar es Salaam"
    operating_zone: str = "Upcountry Paved Roads"
    cross_border_allowed: bool = False
    travel_scope: str = Field(
        default="ALL_TANZANIA",
        pattern="^(ALL_TANZANIA|INCLUDE_REGIONS|EXCLUDE_REGIONS|CITY_ONLY)$",
    )
    allowed_regions: list[str] = Field(default_factory=list)
    excluded_regions: list[str] = Field(default_factory=list)
    rental_mode: str = Field(default="both", pattern="^(self_drive|chauffeur|both)$")
    pricing_modes: list[str] = Field(default_factory=lambda: ["daily"])
    daily_rate_tzs: int = Field(gt=0)
    hourly_rate_tzs: int | None = Field(default=None, ge=0)
    min_hours: int = Field(default=2, ge=1, le=24)
    per_km_rate_tzs: int | None = Field(default=None, ge=0)
    base_trip_fee_tzs: int = Field(default=0, ge=0)
    use_cases: list[str] = Field(default_factory=list)
    weekly_rate_tzs: int | None = None
    monthly_rate_tzs: int | None = None
    deposit_tzs: int = Field(default=300000, ge=0)
    one_way_fee_tzs: int = Field(default=0, ge=0)
    chauffeur_daily_tzs: int = Field(default=60000, ge=0)
    image_url: str = "/images/car-prado.jpg"
    gallery_urls: list[str] = Field(default_factory=list)
    features: list[str] = Field(default_factory=list)
    description_en: str
    description_sw: str
    insurance_type: str = "Commercial Hire & Reward"
    insurance_expires_at: date | None = None
    latra_expires_at: date | None = None
    roadworthiness_expires_at: date | None = None
    odometer_km: int = Field(default=0, ge=0)
    next_service_km: int = Field(default=5000, ge=0)
    default_agreement_terms: str | None = None
    default_fuel_policy: str = "Return same fuel level"
    default_late_fee_tzs: int = Field(default=50000, ge=0)
    mileage_limit_km_per_day: int = Field(default=250, ge=0)
    cancellation_policy: str = "Free cancellation up to 24 hours before pickup"
    addons: list[AddonIn] = Field(default_factory=list)


class VehicleUpdate(BaseModel):
    title: str | None = None
    make: str | None = None
    model: str | None = None
    year: int | None = None
    plate_number: str | None = None
    category: str | None = None
    transmission: str | None = None
    fuel_type: str | None = None
    seats: int | None = None
    city: str | None = None
    operating_zone: str | None = None
    cross_border_allowed: bool | None = None
    travel_scope: str | None = None
    allowed_regions: list[str] | None = None
    excluded_regions: list[str] | None = None
    rental_mode: str | None = None
    pricing_modes: list[str] | None = None
    daily_rate_tzs: int | None = None
    hourly_rate_tzs: int | None = None
    min_hours: int | None = None
    per_km_rate_tzs: int | None = None
    base_trip_fee_tzs: int | None = None
    use_cases: list[str] | None = None
    weekly_rate_tzs: int | None = None
    monthly_rate_tzs: int | None = None
    deposit_tzs: int | None = None
    one_way_fee_tzs: int | None = None
    chauffeur_daily_tzs: int | None = None
    image_url: str | None = None
    gallery_urls: list[str] | None = None
    features: list[str] | None = None
    description_en: str | None = None
    description_sw: str | None = None
    insurance_type: str | None = None
    insurance_expires_at: date | None = None
    latra_expires_at: date | None = None
    roadworthiness_expires_at: date | None = None
    odometer_km: int | None = None
    next_service_km: int | None = None
    default_agreement_terms: str | None = None
    default_fuel_policy: str | None = None
    default_late_fee_tzs: int | None = None
    mileage_limit_km_per_day: int | None = None
    cancellation_policy: str | None = None
    addons: list[AddonIn] | None = None


class VehicleOut(BaseModel):
    id: UUID
    slug: str
    owner_id: UUID
    business_id: UUID | None = None
    title: str
    make: str
    model: str
    year: int
    plate_number: str
    category: str
    transmission: str
    fuel_type: str
    seats: int
    city: str
    operating_zone: str
    cross_border_allowed: bool
    travel_scope: str = "ALL_TANZANIA"
    allowed_regions: list[str] = []
    excluded_regions: list[str] = []
    rental_mode: str
    pricing_modes: list[str] = ["daily"]
    daily_rate_tzs: int
    hourly_rate_tzs: int | None = None
    min_hours: int = 2
    per_km_rate_tzs: int | None = None
    base_trip_fee_tzs: int = 0
    use_cases: list[str] = []
    weekly_rate_tzs: int | None = None
    monthly_rate_tzs: int | None = None
    deposit_tzs: int
    one_way_fee_tzs: int
    chauffeur_daily_tzs: int
    image_url: str
    gallery_urls: list[str] = []
    features: list[str] = []
    description_en: str
    description_sw: str
    insurance_type: str
    insurance_expires_at: date | None = None
    latra_expires_at: date | None = None
    roadworthiness_expires_at: date | None = None
    is_verified: bool
    is_available: bool
    auto_locked_reason: str | None = None
    odometer_km: int = 0
    next_service_km: int = 5000
    default_agreement_terms: str | None = None
    default_fuel_policy: str = "Return same fuel level"
    default_late_fee_tzs: int = 50000
    mileage_limit_km_per_day: int = 250
    cancellation_policy: str = "Free cancellation up to 24 hours before pickup"
    requests_count: int = 0
    pending_requests_count: int = 0
    is_currently_rented: bool = False
    current_rental_end_date: date | None = None
    next_available_date: date | None = None
    remaining_rental_days: int | None = None
    booked_ranges: list[dict] = Field(default_factory=list)
    active_booking_id: UUID | None = None
    active_booking_ref: str | None = None
    active_renter_name: str | None = None
    active_renter_phone: str | None = None
    active_renter_avatar: str | None = None
    views_count: int
    rating_avg: float
    trips_count: int
    owner: OwnerBadge
    addons: list[AddonOut] = []

    model_config = {"from_attributes": True}


class BookingCreate(BaseModel):
    vehicle_id: UUID
    start_date: date
    end_date: date
    pickup_city: str
    dropoff_city: str
    rental_mode: str = Field(default="self_drive", pattern="^(self_drive|chauffeur)$")
    pricing_mode: str = Field(default="daily", pattern="^(daily|hourly|per_km)$")
    estimated_hours: int | None = Field(default=None, ge=1, le=240)
    estimated_km: float | None = Field(default=None, ge=1, le=20000)
    channel: str = Field(
        default="marketplace",
        pattern="^(marketplace|white_label_web|mobile_app|widget|api)$",
    )
    hold_id: UUID | None = None
    intended_zone: str = "Upcountry Paved Roads"
    cross_border_requested: bool = False
    addon_ids: list[UUID] = Field(default_factory=list)
    payment_method: str = "MOBILE_MONEY"
    mobile_money_provider: str | None = None
    corporate_lpo_ref: str | None = None
    co_driver_name: str | None = None
    co_driver_licence: str | None = None
    notes: str | None = None


class InspectionSubmitRequest(BaseModel):
    phase: str = Field(pattern="^(handover|return)$")
    odometer_km: int = Field(ge=0)
    fuel_level: str = Field(min_length=1, max_length=40)
    spare_tyre_ok: bool = True
    keys_handed: bool = True
    exterior_ok: bool = True
    interior_ok: bool = True
    notes: str | None = None
    photos: list[str] = Field(default_factory=list)


class TrafficFineCreate(BaseModel):
    reference: str = Field(min_length=2, max_length=64)
    reason: str = Field(min_length=3, max_length=200)
    amount_tzs: int = Field(gt=0)
    infraction_date: str | None = None


class DepositStatusUpdate(BaseModel):
    deposit_status: str = Field(
        pattern="^(HELD|REFUND_PENDING|REFUNDED|PARTIALLY_DEDUCTED|DISPUTE_HOLD)$"
    )


class BookingStatusUpdate(BaseModel):
    status: str
    handover_pin: str | None = None


class BookingSignRequest(BaseModel):
    legal_name: str = Field(min_length=2, max_length=120)
    consent_accepted: bool = True
    method: str = Field(default="otp_canvas", pattern="^(passkey|otp_canvas|canvas|otp)$")
    signature_data: str | None = None
    otp_code: str | None = None
    passkey_assertion: str | None = None


class BookingExtendRequest(BaseModel):
    extra_days: int = Field(ge=1, le=30)


class BookingReviewRequest(BaseModel):
    rating: int = Field(ge=1, le=5)
    review_text: str = Field(min_length=3, max_length=600)


class OwnerCustomAgreementRequest(BaseModel):
    custom_agreement_text: str = Field(min_length=10, max_length=6000)
    fuel_policy: str | None = None
    late_fee_per_day_tzs: int | None = Field(default=None, ge=0)


class OwnerCustomBillingItem(BaseModel):
    label: str = Field(min_length=2, max_length=120)
    amount_tzs: int


class OwnerCustomBillingRequest(BaseModel):
    base_amount_tzs: int | None = Field(default=None, ge=0)
    deposit_tzs: int | None = Field(default=None, ge=0)
    invoice_items: list[OwnerCustomBillingItem] = Field(default_factory=list)
    payment_method: str | None = None
    corporate_lpo_ref: str | None = None


class BookingOut(BaseModel):
    id: UUID
    booking_ref: str
    vehicle_id: UUID
    renter_id: UUID
    owner_id: UUID
    start_date: date
    end_date: date
    pickup_city: str
    dropoff_city: str
    rental_mode: str
    intended_zone: str
    cross_border_requested: bool
    selected_addons: list[dict] = []
    base_amount_tzs: int
    addons_amount_tzs: int
    one_way_fee_tzs: int
    deposit_tzs: int
    total_amount_tzs: int
    payment_method: str
    corporate_lpo_ref: str | None = None
    status: str
    handover_pin: str | None = None
    owner_signed_at: datetime | None = None
    renter_signed_at: datetime | None = None
    owner_signature_method: str | None = None
    renter_signature_method: str | None = None
    owner_signature_data: str | None = None
    renter_signature_data: str | None = None
    agreement_hash: str | None = None
    agreement_pdf_available: bool = False
    custom_agreement_text: str | None = None
    invoice_items: list[dict] = []
    late_fee_per_day_tzs: int = 50000
    fuel_policy: str = "Return same fuel level"
    deposit_status: str = "HELD"
    handover_inspection: dict | None = None
    return_inspection: dict | None = None
    fines: list[dict] = []
    co_driver_name: str | None = None
    co_driver_licence: str | None = None
    paid_at: datetime | None = None
    payment_status: str = "UNPAID"
    receipt_number: str | None = None
    receipt_verification_token: str | None = None
    transaction_ref: str | None = None
    voucher_no: str | None = None
    activated_at: datetime | None = None
    original_return_deadline: datetime | None = None
    current_return_deadline: datetime | None = None
    extension_history: list[dict] = []
    handover_confirmed_at: datetime | None = None
    server_now: datetime | None = None
    rating: int | None = None
    review_text: str | None = None
    notes: str | None = None
    created_at: datetime
    vehicle_title: str | None = None
    vehicle_slug: str | None = None
    vehicle_image: str | None = None
    vehicle_plate: str | None = None
    vehicle_category: str | None = None
    renter_name: str | None = None
    owner_name: str | None = None
    renter_info: dict | None = None
    owner_info: dict | None = None
    role: str | None = None


# =============================================================================
# Direct Mobile Money & Cash Payment Management Schemas
# =============================================================================


class OwnerPaymentProfileUpsert(BaseModel):
    account_holder_name: str = Field(min_length=2, max_length=160)
    mobile_money_provider: str = Field(
        default="M-Pesa",
        pattern="^(M-Pesa|Airtel Money|Mixx by Yas|HaloPesa)$",
    )
    mobile_money_number: str = Field(min_length=9, max_length=32)
    bank_name: str | None = Field(default=None, max_length=120)
    bank_account_name: str | None = Field(default=None, max_length=160)
    bank_account_number: str | None = Field(default=None, max_length=64)
    default_payment_method: str = Field(
        default="MOBILE_MONEY",
        pattern="^(MOBILE_MONEY|CASH)$",
    )


class OwnerPaymentProfileOut(BaseModel):
    id: UUID
    owner_id: UUID
    account_holder_name: str
    mobile_money_provider: str
    mobile_money_number: str
    bank_name: str | None = None
    bank_account_name: str | None = None
    bank_account_number_masked: str | None = None
    has_bank_account: bool = False
    default_payment_method: str
    verification_status: str
    updated_at: datetime | None = None


class PaymentSubmissionCreate(BaseModel):
    mobile_money_provider: str = Field(
        pattern="^(M-Pesa|Airtel Money|Mixx by Yas|HaloPesa)$",
    )
    payer_phone: str = Field(min_length=9, max_length=32)
    transaction_reference: str | None = Field(default=None, max_length=80)
    amount_tzs: int = Field(gt=0)
    evidence_path: str | None = Field(default=None, max_length=500)
    evidence_filename: str | None = Field(default=None, max_length=200)
    evidence_mime: str | None = Field(default=None, max_length=100)
    evidence_size: int | None = Field(default=None, ge=0)
    notes: str | None = Field(default=None, max_length=500)


class PaymentConfirmRequest(BaseModel):
    submission_id: UUID | None = None
    amount_received_tzs: int = Field(gt=0)
    allow_partial: bool = False
    adjustment_reason: str | None = Field(default=None, max_length=500)
    notes: str | None = Field(default=None, max_length=500)


class PaymentRejectRequest(BaseModel):
    submission_id: UUID | None = None
    reason: str = Field(min_length=5, max_length=500)


class PaymentAdjustmentCreate(BaseModel):
    kind: str = Field(pattern="^(REFUND|REVERSAL|ADJUSTMENT|DISPUTE)$")
    amount_tzs: int = Field(ge=0)
    reason: str = Field(min_length=5, max_length=600)
    reference: str | None = Field(default=None, max_length=80)


class PaymentSubmissionOut(BaseModel):
    id: UUID
    payment_id: UUID
    booking_id: UUID
    payment_method: str
    mobile_money_provider: str | None = None
    transaction_reference: str | None = None
    amount_tzs: int
    payer_phone: str | None = None
    has_evidence: bool = False
    evidence_filename: str | None = None
    evidence_mime: str | None = None
    evidence_size: int | None = None
    notes: str | None = None
    status: str
    reviewed_at: datetime | None = None
    review_notes: str | None = None
    created_at: datetime


class PaymentAdjustmentOut(BaseModel):
    id: UUID
    kind: str
    amount_tzs: int
    reason: str
    reference: str | None = None
    created_by_name: str
    created_at: datetime


class DigitalReceiptOut(BaseModel):
    id: UUID
    receipt_number: str
    verification_token: str
    booking_ref: str
    vehicle_summary: str
    owner_name: str
    renter_name: str
    amount_received_tzs: int
    currency: str
    payment_method: str
    mobile_money_provider: str | None = None
    transaction_reference: str | None = None
    confirmed_at: datetime
    confirmed_by_name: str
    statement: str
    pdf_available: bool = False
    generated_at: datetime


class PublicReceiptVerifyOut(BaseModel):
    valid: bool
    status: str
    receipt_number: str
    booking_ref: str
    vehicle_summary: str
    owner_name: str
    renter_masked_name: str
    amount_received_tzs: int
    currency: str
    payment_method: str
    mobile_money_provider: str | None = None
    transaction_reference_masked: str | None = None
    confirmed_at: datetime
    confirmed_by_name: str
    statement: str
    generated_at: datetime


class BookingPaymentDetailOut(BaseModel):
    id: UUID
    booking_id: UUID
    booking_ref: str
    booking_status: str
    vehicle_title: str | None = None
    vehicle_plate: str | None = None
    renter_id: UUID
    renter_name: str | None = None
    owner_id: UUID
    owner_name: str | None = None
    payment_method: str
    mobile_money_provider: str | None = None
    owner_account_name: str | None = None
    owner_mobile_number: str | None = None
    owner_provider: str | None = None
    amount_due_tzs: int
    amount_paid_tzs: int
    remaining_tzs: int
    currency: str
    payment_status: str
    verification_source: str
    confirmed_at: datetime | None = None
    confirmed_by_name: str | None = None
    rejection_reason: str | None = None
    dispute_reason: str | None = None
    locked: bool
    instructions: dict
    submissions: list[PaymentSubmissionOut] = []
    adjustments: list[PaymentAdjustmentOut] = []
    receipt: DigitalReceiptOut | None = None
    created_at: datetime
    updated_at: datetime
