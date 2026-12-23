import os
import uuid
from datetime import date, datetime, timedelta, timezone
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import hash_password
from app.models import (
    CustomerVehicle,
    DriverProfile,
    PlatformSetting,
    Profile,
    User,
    Vehicle,
    VehicleAddon,
)


async def _ensure_driver_seed_data(db: AsyncSession, demo_pw: str, today: date) -> None:
    """Idempotently seed default configurable driver pricing and initial verified/pending professional drivers."""
    pricing_row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "driver_pricing"))
    ).scalar_one_or_none()
    if not pricing_row:
        db.add(
            PlatformSetting(
                key="driver_pricing",
                value={
                    "one_way_base_tzs": 25000,
                    "return_trip_base_tzs": 45000,
                    "hourly_rate_tzs": 18000,
                    "half_day_rate_tzs": 65000,
                    "full_day_rate_tzs": 110000,
                    "long_distance_per_km_tzs": 1500,
                    "per_km_tzs": 1200,
                    "extra_stop_fee_tzs": 5000,
                    "waiting_fee_per_15m_tzs": 5000,
                    "overtime_per_hour_tzs": 20000,
                    "cancellation_fee_tzs": 10000,
                    "commission_pct": 12.0,
                    "cancellation_policy_text": "Free cancellation before driver dispatch; TZS 10,000 dispatch fee once driver is en route.",
                },
            )
        )

    existing_drivers = (await db.execute(select(func.count(DriverProfile.id)))).scalar_one() or 0
    if existing_drivers == 0:
        drivers_seed = [
            {
                "id": uuid.UUID("11111111-1111-4111-8111-111111111201"),
                "email": "hassan.driver@rovanta.tz",
                "username": "hassan_chauffeur",
                "full_name": "Hassan Mwakalinga",
                "phone": "+255 754 881 420",
                "city": "Dar es Salaam",
                "address": "Msasani Peninsula, Dar es Salaam",
                "dob": date(1988, 5, 14),
                "emerg_name": "Salma Mwakalinga",
                "emerg_phone": "+255 754 881 421",
                "doc_type": "PASSPORT",
                "doc_no": "TAE849201",
                "lic_no": "TZ-DL-400981244",
                "lic_cats": ["B", "C1", "D"],
                "lic_exp": today + timedelta(days=540),
                "years": 11,
                "trans": "both",
                "veh_cats": ["SUV", "Sedan", "Luxury", "4x4", "Van"],
                "langs": ["English", "Swahili"],
                "areas": ["Dar es Salaam", "Masaki", "Oysterbay", "Mikocheni", "JNIA Airport", "Bagamoyo"],
                "lat": -6.7546,
                "lng": 39.2775,
                "bio": "Executive defensive driving specialist with 11 years experience operating Land Cruiser Prados, Mercedes-Benz, and Range Rovers for diplomats and corporate executives in Dar es Salaam.",
                "employers": ["Embassy Transport Pool Dar es Salaam (2018-2023)", "Serena Executive Transfers (2015-2018)"],
                "certs": [{"title": "NIT Defensive Driving Level II", "issuer": "National Institute of Transport", "year": 2023}],
                "payout_provider": "M-Pesa",
                "payout_number": "+255754881420",
                "status": "APPROVED",
                "available": True,
                "rating": 4.96,
                "trips": 64,
            },
           
        ]

        now = datetime.now(timezone.utc)
        for d in drivers_seed:
            u = (await db.execute(select(User).where(User.email == d["email"]))).scalar_one_or_none()
            if not u:
                u = User(
                    id=d["id"],
                    email=d["email"],
                    username=d["username"],
                    full_name=d["full_name"],
                    password_hash=demo_pw,
                    phone=d["phone"],
                    account_type="driver",
                    verification_status="VERIFIED" if d["status"] == "APPROVED" else "PENDING_REVIEW",
                    nida_or_passport=d["doc_no"],
                    driving_licence_no=d["lic_no"],
                    date_of_birth=d["dob"],
                    residential_address=d["address"],
                    emergency_contact_name=d["emerg_name"],
                    emergency_contact_phone=d["emerg_phone"],
                    city=d["city"],
                    preferred_language="en",
                )
                db.add(u)
                await db.flush()
                db.add(Profile(user_id=u.id, bio=d["bio"]))

            prof = DriverProfile(
                user_id=u.id,
                application_status=d["status"],
                display_name=d["full_name"],
                date_of_birth=d["dob"],
                residential_address=d["address"],
                emergency_contact_name=d["emerg_name"],
                emergency_contact_phone=d["emerg_phone"],
                phone_verified_at=now,
                identity_doc_type=d["doc_type"],
                identity_doc_number=d["doc_no"],
                identity_verified=(d["status"] == "APPROVED"),
                licence_number=d["lic_no"],
                licence_categories=d["lic_cats"],
                licence_expiry_date=d["lic_exp"],
                years_experience=d["years"],
                transmission_capability=d["trans"],
                vehicle_categories=d["veh_cats"],
                bio=d["bio"],
                previous_employers=d["employers"],
                languages=d["langs"],
                training_certificates=d["certs"],
                is_available=d["available"],
                working_hours={"mon_fri": "06:00-23:00", "sat_sun": "07:00-23:30"},
                service_areas=d["areas"],
                base_city=d["city"],
                current_lat=d["lat"],
                current_lng=d["lng"],
                last_location_at=now,
                location_consent=True,
                data_processing_consent=True,
                consent_accepted_at=now,
                payout_provider=d["payout_provider"],
                payout_number=d["payout_number"],
                payout_account_name=d["full_name"],
                verified_at=now if d["status"] == "APPROVED" else None,
                verification_history=[
                    {
                        "status": d["status"],
                        "actor": "MyRydeLink Compliance Officer" if d["status"] == "APPROVED" else d["full_name"],
                        "notes": "Verified NIDA/Passport & LATRA/NIT Driving Licence" if d["status"] == "APPROVED" else "Application submitted for review",
                        "at": now.isoformat(),
                    }
                ],
                rating_avg=d["rating"],
                completed_bookings_count=d["trips"],
            )
            db.add(prof)

    # Seed one customer-owned vehicle for Juma if missing so Hire a Driver can select or add immediately
    juma = (await db.execute(select(User).where(User.email == "juma@rovanta.tz"))).scalar_one_or_none()
    if juma:
        if not juma.emergency_contact_name:
            juma.emergency_contact_name = "Mariam Mwambene"
            juma.emergency_contact_phone = "+255 713 552 190"
        has_cv = (
            await db.execute(select(func.count(CustomerVehicle.id)).where(CustomerVehicle.owner_user_id == juma.id))
        ).scalar_one() or 0
        if has_cv == 0:
            db.add(
                CustomerVehicle(
                    owner_user_id=juma.id,
                    make="Toyota",
                    model="Harrier Hybrid",
                    year=2020,
                    plate_number="T 614 DWR",
                    color="Pearl White",
                    category="SUV",
                    transmission="Automatic",
                    fuel_type="Hybrid",
                    current_fuel_level="3/4 (75%)",
                    odometer_km=46200,
                    photos=["/images/car-prado.jpg"],
                    special_instructions="Push-start key fob; please engage Parking Brake on hills.",
                )
            )

    await db.commit()


async def seed_demo_data(db: AsyncSession) -> None:
    demo_pw = hash_password("rovanta123")
    today = date.today()

    # Always ensure configurable driver pricing defaults exist (config only, no demo users)
    pricing_row = (
        await db.execute(select(PlatformSetting).where(PlatformSetting.key == "driver_pricing"))
    ).scalar_one_or_none()
    if not pricing_row:
        db.add(
            PlatformSetting(
                key="driver_pricing",
                value={
                    "one_way_base_tzs": 25000,
                    "return_trip_base_tzs": 45000,
                    "hourly_rate_tzs": 18000,
                    "half_day_rate_tzs": 65000,
                    "full_day_rate_tzs": 110000,
                    "long_distance_per_km_tzs": 1500,
                    "per_km_tzs": 1200,
                    "extra_stop_fee_tzs": 5000,
                    "waiting_fee_per_15m_tzs": 5000,
                    "overtime_per_hour_tzs": 20000,
                    "cancellation_fee_tzs": 10000,
                    "commission_pct": 12.0,
                    "cancellation_policy_text": "Free cancellation before driver dispatch; TZS 10,000 dispatch fee once driver is en route.",
                },
            )
        )
        await db.commit()

    # Only bootstrap the initial Super Admin when ZERO admin accounts exist in the database
    admin_count = (
        await db.execute(select(func.count(User.id)).where(User.is_admin.is_(True)))
    ).scalar_one() or 0
    if admin_count == 0:
        admin_id = uuid.UUID("11111111-1111-4111-8111-111111111100")
        admin_exists = (await db.execute(select(User).where(User.email == "admin@rovanta.tz"))).scalar_one_or_none()
        if not admin_exists:
            admin_user = User(
                id=admin_id,
                email="admin@rovanta.tz",
                username="rovanta_admin",
                full_name="MyRydeLink Super Admin",
                password_hash=demo_pw,
                phone="+255 754 000 100",
                account_type="admin",
                verification_status="VERIFIED",
                business_name="MyRydeLink Governance HQ",
                city="Dar es Salaam",
                preferred_language="en",
                is_admin=True,
                staff_role="super_admin",
            )
            db.add(admin_user)
            await db.flush()
            db.add(Profile(user_id=admin_user.id, bio="Platform Administrator & Compliance Officer"))
            await db.commit()

    # Do NOT auto-seed demo users/drivers/vehicles unless SEED_DEMO_DATA=true is explicitly enabled
    if os.getenv("SEED_DEMO_DATA", "false").strip().lower() not in ("1", "true", "yes"):
        return

    await _ensure_driver_seed_data(db, demo_pw, today)

    await db.commit()
