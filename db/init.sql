-- ============================================================================
-- ROVANTA Unified PostgreSQL Schema
-- Shared by Python FastAPI Core API + Elixir Phoenix Realtime Chat Engine
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Users (Compatible with Phoenix Realtime Chat + ROVANTA Identity/Verification)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) UNIQUE NOT NULL,
    username VARCHAR(50) UNIQUE NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255),
    phone VARCHAR(32),
    account_type VARCHAR(30) NOT NULL DEFAULT 'individual', -- 'individual' | 'business' | 'admin'
    verification_status VARCHAR(30) NOT NULL DEFAULT 'VERIFIED', -- 'UNVERIFIED' | 'PENDING_REVIEW' | 'VERIFIED' | 'REJECTED' | 'SUSPENDED' | 'EXPIRED'
    business_name VARCHAR(255),
    tin_number VARCHAR(64),
    nida_or_passport VARCHAR(64),
    city VARCHAR(80) DEFAULT 'Dar es Salaam',
    preferred_language VARCHAR(5) NOT NULL DEFAULT 'en',
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    otp_pending BOOLEAN NOT NULL DEFAULT FALSE,
    activation_deadline TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Profiles (Used by Phoenix Realtime Chat presence/calling + ROVANTA avatars)
CREATE TABLE IF NOT EXISTS profiles (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    avatar_url VARCHAR(500),
    bio TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- Phoenix Realtime Chat & WebRTC Tables (from realtime-chat/init_schema.sql)
-- ============================================================================

CREATE TABLE IF NOT EXISTS chat_groups (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    slug VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(120) NOT NULL,
    topic VARCHAR(200) NOT NULL DEFAULT '',
    avatar_url VARCHAR(300),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS chat_group_members (
    group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(10) NOT NULL DEFAULT 'member',
    status VARCHAR(10) NOT NULL DEFAULT 'invited',
    invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    joined_at TIMESTAMPTZ,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS ix_chat_group_members_user ON chat_group_members(user_id, status);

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
);
CREATE INDEX IF NOT EXISTS ix_chat_messages_topic_id ON chat_messages(topic, id);
CREATE INDEX IF NOT EXISTS ix_chat_messages_unread ON chat_messages(recipient_id) WHERE read_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_chat_messages_topic_attachment ON chat_messages(topic, id) WHERE attachment IS NOT NULL;

CREATE TABLE IF NOT EXISTS chat_clears (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    topic VARCHAR(200) NOT NULL,
    up_to BIGINT NOT NULL,
    cleared_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, topic)
);

CREATE TABLE IF NOT EXISTS uploads (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content_type VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_uploads_name_owner ON uploads(name, owner_id);

CREATE TABLE IF NOT EXISTS discussions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    title VARCHAR(255) NOT NULL,
    live_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS discussion_members (
    discussion_id UUID NOT NULL REFERENCES discussions(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'member',
    role VARCHAR(20) NOT NULL DEFAULT 'member',
    PRIMARY KEY (discussion_id, user_id)
);

CREATE TABLE IF NOT EXISTS notifications (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind VARCHAR(50) NOT NULL,
    link VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_notifications_user_kind_link ON notifications(user_id, kind, link);

-- ============================================================================
-- ROVANTA Marketplace & Fleet SaaS Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS vehicles (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    slug VARCHAR(120) NOT NULL UNIQUE,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(180) NOT NULL,
    make VARCHAR(60) NOT NULL,
    model VARCHAR(80) NOT NULL,
    year INT NOT NULL,
    plate_number VARCHAR(30) NOT NULL,
    category VARCHAR(40) NOT NULL, -- 'SUV' | 'Safari 4x4' | 'Luxury' | 'Sedan' | 'Van' | 'Pickup'
    transmission VARCHAR(20) NOT NULL DEFAULT 'Automatic',
    fuel_type VARCHAR(20) NOT NULL DEFAULT 'Diesel',
    seats INT NOT NULL DEFAULT 5,
    city VARCHAR(80) NOT NULL DEFAULT 'Dar es Salaam',
    operating_zone VARCHAR(60) NOT NULL DEFAULT 'Upcountry Paved Roads', -- 'City Only' | 'Upcountry Paved Roads' | 'Safari & National Parks'
    cross_border_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    rental_mode VARCHAR(30) NOT NULL DEFAULT 'both', -- 'self_drive' | 'chauffeur' | 'both'
    daily_rate_tzs BIGINT NOT NULL,
    weekly_rate_tzs BIGINT,
    monthly_rate_tzs BIGINT,
    deposit_tzs BIGINT NOT NULL DEFAULT 300000,
    one_way_fee_tzs BIGINT NOT NULL DEFAULT 0,
    chauffeur_daily_tzs BIGINT NOT NULL DEFAULT 60000,
    image_url VARCHAR(500) NOT NULL,
    gallery_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    features JSONB NOT NULL DEFAULT '[]'::jsonb,
    description_en TEXT NOT NULL,
    description_sw TEXT NOT NULL,
    insurance_type VARCHAR(40) NOT NULL DEFAULT 'Commercial Hire & Reward',
    insurance_expires_at DATE,
    latra_expires_at DATE,
    roadworthiness_expires_at DATE,
    is_verified BOOLEAN NOT NULL DEFAULT TRUE,
    is_available BOOLEAN NOT NULL DEFAULT TRUE,
    auto_locked_reason VARCHAR(200),
    views_count INT NOT NULL DEFAULT 0,
    rating_avg NUMERIC(3,2) NOT NULL DEFAULT 4.90,
    trips_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_vehicles_city_cat ON vehicles(city, category);
CREATE INDEX IF NOT EXISTS ix_vehicles_owner ON vehicles(owner_id);

CREATE TABLE IF NOT EXISTS vehicle_addons (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vehicle_id UUID NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
    name_en VARCHAR(120) NOT NULL,
    name_sw VARCHAR(120) NOT NULL,
    price_tzs BIGINT NOT NULL,
    pricing_type VARCHAR(20) NOT NULL DEFAULT 'daily' -- 'daily' | 'flat'
);
CREATE INDEX IF NOT EXISTS ix_vehicle_addons_vehicle ON vehicle_addons(vehicle_id);

CREATE TABLE IF NOT EXISTS bookings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    booking_ref VARCHAR(24) NOT NULL UNIQUE,
    vehicle_id UUID NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
    renter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    pickup_city VARCHAR(80) NOT NULL,
    dropoff_city VARCHAR(80) NOT NULL,
    rental_mode VARCHAR(30) NOT NULL DEFAULT 'self_drive',
    intended_zone VARCHAR(60) NOT NULL DEFAULT 'City Only',
    cross_border_requested BOOLEAN NOT NULL DEFAULT FALSE,
    selected_addons JSONB NOT NULL DEFAULT '[]'::jsonb,
    base_amount_tzs BIGINT NOT NULL,
    addons_amount_tzs BIGINT NOT NULL DEFAULT 0,
    one_way_fee_tzs BIGINT NOT NULL DEFAULT 0,
    deposit_tzs BIGINT NOT NULL DEFAULT 0,
    total_amount_tzs BIGINT NOT NULL,
    payment_method VARCHAR(40) NOT NULL DEFAULT 'M-Pesa', -- 'M-Pesa' | 'Mixx by Yas' | 'Airtel Money' | 'Bank Transfer' | 'Corporate LPO'
    corporate_lpo_ref VARCHAR(80),
    status VARCHAR(30) NOT NULL DEFAULT 'REQUESTED',
    handover_pin VARCHAR(6),
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_bookings_renter ON bookings(renter_id);
CREATE INDEX IF NOT EXISTS ix_bookings_owner ON bookings(owner_id);
CREATE INDEX IF NOT EXISTS ix_bookings_vehicle ON bookings(vehicle_id);
