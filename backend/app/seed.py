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
            {
                "id": uuid.UUID("11111111-1111-4111-8111-111111111202"),
                "email": "neema.driver@rovanta.tz",
                "username": "neema_prodriver",
                "full_name": "Neema Kavishe",
                "phone": "+255 765 339 102",
                "city": "Dar es Salaam",
                "address": "Upanga East, Dar es Salaam",
                "dob": date(1992, 9, 22),
                "emerg_name": "Grace Kavishe",
                "emerg_phone": "+255 765 339 109",
                "doc_type": "NIDA",
                "doc_no": "19920922-14108-00044-15",
                "lic_no": "TZ-DL-401122905",
                "lic_cats": ["B", "C1"],
                "lic_exp": today + timedelta(days=420),
                "years": 7,
                "trans": "automatic",
                "veh_cats": ["Sedan", "SUV", "Hatchback", "Luxury"],
                "langs": ["English", "Swahili", "French"],
                "areas": ["Dar es Salaam", "Upanga", "CBD", "Mlimani City", "Kinondoni", "Masaki"],
                "lat": -6.8089,
                "lng": 39.2794,
                "bio": "Punctual corporate and evening-event driver specializing in safe late-night car return, airport pickups, and multi-stop business itineraries across Dar es Salaam.",
                "employers": ["CRDB Executive Fleet Support (2020-2024)"],
                "certs": [{"title": "First Aid & VIP Road Etiquette", "issuer": "Tanzania Red Cross & NIT", "year": 2024}],
                "payout_provider": "Airtel Money",
                "payout_number": "+255765339102",
                "status": "APPROVED",
                "available": True,
                "rating": 4.92,
                "trips": 41,
            },
            {
                "id": uuid.UUID("11111111-1111-4111-8111-111111111203"),
                "email": "elias.driver@rovanta.tz",
                "username": "elias_overland",
                "full_name": "Elias Lema",
                "phone": "+255 784 612 770",
                "city": "Arusha",
                "address": "Njiro Hill, Arusha",
                "dob": date(1985, 11, 3),
                "emerg_name": "Joseph Lema",
                "emerg_phone": "+255 784 612 775",
                "doc_type": "PASSPORT",
                "doc_no": "TAB591042",
                "lic_no": "TZ-DL-300419881",
                "lic_cats": ["B", "C", "C1", "D", "E"],
                "lic_exp": today + timedelta(days=610),
                "years": 14,
                "trans": "both",
                "veh_cats": ["4x4", "SUV", "Pickup", "Van", "Sedan"],
                "langs": ["English", "Swahili"],
                "areas": ["Arusha", "Moshi", "Kilimanjaro Airport (JRO)", "Manyara", "Dodoma", "Dar es Salaam"],
                "lat": -3.3869,
                "lng": 36.6830,
                "bio": "Veteran long-distance highway and 4x4 manual/automatic specialist covering Arusha, Moshi, Dodoma, and cross-regional vehicle relocations.",
                "employers": ["Northern Circuit Overland Logistics (2016-2024)"],
                "certs": [{"title": "4x4 Off-Road & Highway Safety Certification", "issuer": "TATO / NIT", "year": 2022}],
                "payout_provider": "M-Pesa",
                "payout_number": "+255784612770",
                "status": "APPROVED",
                "available": True,
                "rating": 4.98,
                "trips": 89,
            },
            {
                "id": uuid.UUID("11111111-1111-4111-8111-111111111204"),
                "email": "pending.driver@rovanta.tz",
                "username": "kelvin_applicant",
                "full_name": "Kelvin Mushi",
                "phone": "+255 712 440 889",
                "city": "Dar es Salaam",
                "address": "Sinza Mori, Dar es Salaam",
                "dob": date(1995, 2, 18),
                "emerg_name": "Peter Mushi",
                "emerg_phone": "+255 712 440 880",
                "doc_type": "NIDA",
                "doc_no": "19950218-14102-00129-31",
                "lic_no": "TZ-DL-409981200",
                "lic_cats": ["B"],
                "lic_exp": today + timedelta(days=310),
                "years": 4,
                "trans": "both",
                "veh_cats": ["Sedan", "Hatchback", "SUV"],
                "langs": ["English", "Swahili"],
                "areas": ["Dar es Salaam", "Sinza", "Mwenge"],
                "lat": -6.7795,
                "lng": 39.2255,
                "bio": "Applicant awaiting admin verification of NIDA & Class B driving licence.",
                "employers": [],
                "certs": [],
                "payout_provider": "Mixx by Yas",
                "payout_number": "+255712440889",
                "status": "SUBMITTED",
                "available": False,
                "rating": 5.0,
                "trips": 0,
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
                        "actor": "ROVANTA Compliance Officer" if d["status"] == "APPROVED" else d["full_name"],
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
                full_name="ROVANTA Super Admin",
                password_hash=demo_pw,
                phone="+255 754 000 100",
                account_type="admin",
                verification_status="VERIFIED",
                business_name="ROVANTA Governance HQ",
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

    count = (await db.execute(select(func.count(Vehicle.id)))).scalar_one()
    if count and count > 0:
        return

    amina_id = uuid.UUID("11111111-1111-4111-8111-111111111101")
    kili_id = uuid.UUID("11111111-1111-4111-8111-111111111102")
    juma_id = uuid.UUID("11111111-1111-4111-8111-111111111103")

    users_data = [
        User(
            id=amina_id,
            email="amina@rovanta.tz",
            username="masaki_exec",
            full_name="Amina Hassan",
            password_hash=demo_pw,
            phone="+255 754 201 880",
            account_type="business",
            verification_status="VERIFIED",
            business_name="Masaki Executive Mobility",
            tin_number="134-892-410",
            city="Dar es Salaam",
            preferred_language="en",
            is_admin=True,
        ),
        User(
            id=kili_id,
            email="fleet@rovanta.tz",
            username="kili_overland",
            full_name="Baraka Mollel",
            password_hash=demo_pw,
            phone="+255 784 910 342",
            account_type="business",
            verification_status="VERIFIED",
            business_name="Kilimanjaro Overland Fleet",
            tin_number="128-440-901",
            city="Arusha",
            preferred_language="en",
        ),
        User(
            id=juma_id,
            email="juma@rovanta.tz",
            username="juma_m",
            full_name="Juma Mwambene",
            password_hash=demo_pw,
            phone="+255 713 552 109",
            account_type="individual",
            verification_status="VERIFIED",
            nida_or_passport="19920415-14102-00018-22",
            city="Dar es Salaam",
            preferred_language="sw",
        ),
    ]

    for u in users_data:
        exists = (await db.execute(select(User).where(User.email == u.email))).scalar_one_or_none()
        if not exists:
            db.add(u)
            await db.flush()
            db.add(Profile(user_id=u.id, bio=f"Verified ROVANTA member in {u.city}"))

    vehicles_seed = [
        {
            "slug": "toyota-land-cruiser-prado-tx-dar",
            "owner_id": amina_id,
            "title": "Toyota Land Cruiser Prado TX-L",
            "make": "Toyota",
            "model": "Land Cruiser Prado",
            "year": 2021,
            "plate_number": "T 482 DQX",
            "category": "SUV",
            "transmission": "Automatic",
            "fuel_type": "Diesel",
            "seats": 7,
            "city": "Dar es Salaam",
            "operating_zone": "Upcountry Paved Roads",
            "cross_border_allowed": True,
            "rental_mode": "both",
            "daily_rate_tzs": 280000,
            "weekly_rate_tzs": 1750000,
            "monthly_rate_tzs": 6200000,
            "deposit_tzs": 500000,
            "one_way_fee_tzs": 350000,
            "chauffeur_daily_tzs": 70000,
            "image_url": "/images/car-prado.jpg",
            "gallery_urls": ["/images/car-prado.jpg", "/images/hero-tanzania.jpg"],
            "features": ["4WD Full-Time", "Dual Zone A/C", "Leather Seats", "Bluetooth & CarPlay", "Commercial Insurance", "GPS Security"],
            "description_en": "Immaculate 2021 Prado TX-L ideal for corporate missions, embassy travel, and smooth upcountry highways from Dar es Salaam to Morogoro, Dodoma, or Arusha. Full commercial hire cover and LATRA licensed.",
            "description_sw": "Toyota Land Cruiser Prado TX-L safi ya 2021 inayofaa kwa safari za kiofisi, ubalozi, na safari za mikoani kutoka Dar es Salaam kwenda Morogoro, Dodoma, au Arusha. Ina bima kamili ya biashara na leseni ya LATRA.",
            "insurance_type": "Commercial Hire & Reward",
            "insurance_expires_at": today + timedelta(days=240),
            "latra_expires_at": today + timedelta(days=190),
            "roadworthiness_expires_at": today + timedelta(days=150),
            "rating_avg": 4.96,
            "trips_count": 48,
            "addons": [
                ("Child Safety Seat", "Kiti cha Mtoto", 15000, "daily"),
                ("Portable Wi-Fi Hotspot (4G)", "Intaneti ya Wi-Fi Ndani ya Gari", 20000, "daily"),
                ("Airport Meet & Greet (JNIA)", "Kupokewa Uwanja wa Ndege (JNIA)", 40000, "flat"),
            ],
        },
        {
            "slug": "land-cruiser-78-safari-4x4-arusha",
            "owner_id": kili_id,
            "title": "Toyota Land Cruiser 78 Safari 4x4",
            "make": "Toyota",
            "model": "Land Cruiser 78",
            "year": 2020,
            "plate_number": "T 719 EAA",
            "category": "Safari 4x4",
            "transmission": "Manual",
            "fuel_type": "Diesel",
            "seats": 5,
            "city": "Arusha",
            "operating_zone": "Safari & National Parks",
            "cross_border_allowed": True,
            "rental_mode": "both",
            "daily_rate_tzs": 420000,
            "weekly_rate_tzs": 2650000,
            "monthly_rate_tzs": 9500000,
            "deposit_tzs": 800000,
            "one_way_fee_tzs": 450000,
            "chauffeur_daily_tzs": 110000,
            "image_url": "/images/car-safari.jpg",
            "gallery_urls": ["/images/car-safari.jpg", "/images/hero-tanzania.jpg"],
            "features": ["Dual Fuel Tanks", "Snorkel & Diff Lock", "Heavy-Duty Suspension", "2 Spare Tyres", "COMESA Cross-Border Ready", "National Parks Approved"],
            "description_en": "Expedition-ready Land Cruiser 78 outfitted for Serengeti, Ngorongoro, Tarangire, and cross-border Kenya overland journeys. Equipped with dual fuel tanks, recovery kit, and optional rooftop tent.",
            "description_sw": "Land Cruiser 78 iliyoandaliwa mahsusi kwa safari za mbugani Serengeti, Ngorongoro, Tarangire, na kuvuka mpaka kwenda Kenya. Ina matanki mawili ya mafuta, vifaa vya dharura, na hema la juu ya gari kwa chaguo.",
            "insurance_type": "Commercial Safari & COMESA",
            "insurance_expires_at": today + timedelta(days=310),
            "latra_expires_at": today + timedelta(days=275),
            "roadworthiness_expires_at": today + timedelta(days=200),
            "rating_avg": 4.98,
            "trips_count": 64,
            "addons": [
                ("2-Person Rooftop Tent + Bedding", "Hema la Juu ya Gari + Matandiko", 65000, "daily"),
                ("12V Engel Car Fridge (40L)", "Friji ya Gari 12V (Lita 40)", 35000, "daily"),
                ("Full Safari Camping & Cooking Kit", "Vifaa Kamili vya Kambi na Kupikia", 45000, "daily"),
                ("COMESA Yellow Card Cross-Border Pack", "Kifurushi cha Kuvuka Mpaka (COMESA)", 150000, "flat"),
            ],
        },
        {
            "slug": "toyota-harrier-executive-dar",
            "owner_id": amina_id,
            "title": "Toyota Harrier Hybrid Elegance",
            "make": "Toyota",
            "model": "Harrier",
            "year": 2020,
            "plate_number": "T 308 EBM",
            "category": "SUV",
            "transmission": "Automatic",
            "fuel_type": "Hybrid",
            "seats": 5,
            "city": "Dar es Salaam",
            "operating_zone": "City Only",
            "cross_border_allowed": False,
            "rental_mode": "both",
            "daily_rate_tzs": 165000,
            "weekly_rate_tzs": 1020000,
            "monthly_rate_tzs": 3600000,
            "deposit_tzs": 300000,
            "one_way_fee_tzs": 250000,
            "chauffeur_daily_tzs": 55000,
            "image_url": "/images/car-harrier.jpg",
            "gallery_urls": ["/images/car-harrier.jpg"],
            "features": ["Fuel-Saving Hybrid", "360 Camera", "Push Start", "Cruise Control", "Masaki / CBD Pickup"],
            "description_en": "Quiet, refined, and fuel-efficient Toyota Harrier Hybrid tailored for business meetings across Dar es Salaam, Masaki, Posta, and Mikocheni. Available self-drive or with uniformed chauffeur.",
            "description_sw": "Toyota Harrier Hybrid yenye utulivu na matumizi madogo ya mafuta kwa mikutano ya biashara Dar es Salaam, Masaki, Posta, na Mikocheni. Inapatikana kuendesha mwenyewe au na dereva mtaalamu.",
            "insurance_type": "Commercial Hire & Reward",
            "insurance_expires_at": today + timedelta(days=185),
            "latra_expires_at": today + timedelta(days=140),
            "roadworthiness_expires_at": today + timedelta(days=120),
            "rating_avg": 4.91,
            "trips_count": 39,
            "addons": [
                ("Airport Meet & Greet (JNIA)", "Kupokewa Uwanja wa Ndege (JNIA)", 35000, "flat"),
                ("Child Safety Seat", "Kiti cha Mtoto", 15000, "daily"),
            ],
        },
        {
            "slug": "toyota-alphard-vip-zanzibar",
            "owner_id": amina_id,
            "title": "Toyota Alphard Executive Lounge",
            "make": "Toyota",
            "model": "Alphard",
            "year": 2021,
            "plate_number": "Z 914 KL",
            "category": "Luxury",
            "transmission": "Automatic",
            "fuel_type": "Petrol",
            "seats": 7,
            "city": "Zanzibar",
            "operating_zone": "City Only",
            "cross_border_allowed": False,
            "rental_mode": "chauffeur",
            "daily_rate_tzs": 340000,
            "weekly_rate_tzs": 2100000,
            "monthly_rate_tzs": 7400000,
            "deposit_tzs": 400000,
            "one_way_fee_tzs": 0,
            "chauffeur_daily_tzs": 0,
            "image_url": "/images/car-alphard.jpg",
            "gallery_urls": ["/images/car-alphard.jpg"],
            "features": ["Chauffeur Included", "Reclining Captain Chairs", "Privacy Glass", "Chilled Bottled Water", "Stone Town & Nungwi Transfers"],
            "description_en": "First-class chauffeur-driven Toyota Alphard in Zanzibar for VIP airport transfers, diplomatic delegations, wedding convoys, and effortless travel between Stone Town, Paje, and Nungwi.",
            "description_sw": "Toyota Alphard ya hadhi ya juu pamoja na dereva Zanzibar kwa safari za VIP kutoka uwanja wa ndege, wageni wa heshima, harusi, na safari za Stone Town, Paje, na Nungwi.",
            "insurance_type": "Commercial VIP Chauffeur",
            "insurance_expires_at": today + timedelta(days=290),
            "latra_expires_at": today + timedelta(days=260),
            "roadworthiness_expires_at": today + timedelta(days=210),
            "rating_avg": 5.0,
            "trips_count": 52,
            "addons": [
                ("Chilled Refreshments & Fruit Basket", "Vinywaji Baridi na Matunda", 45000, "flat"),
                ("Bilingual Island Concierge Guide", "Mwongozaji Mtaalamu (EN/SW)", 80000, "daily"),
            ],
        },
        {
            "slug": "toyota-rav4-hybrid-dodoma",
            "owner_id": kili_id,
            "title": "Toyota RAV4 AWD Adventure",
            "make": "Toyota",
            "model": "RAV4",
            "year": 2021,
            "plate_number": "T 552 DZR",
            "category": "SUV",
            "transmission": "Automatic",
            "fuel_type": "Hybrid",
            "seats": 5,
            "city": "Dodoma",
            "operating_zone": "Upcountry Paved Roads",
            "cross_border_allowed": False,
            "rental_mode": "both",
            "daily_rate_tzs": 145000,
            "weekly_rate_tzs": 900000,
            "monthly_rate_tzs": 3200000,
            "deposit_tzs": 250000,
            "one_way_fee_tzs": 280000,
            "chauffeur_daily_tzs": 55000,
            "image_url": "/images/car-rav4.jpg",
            "gallery_urls": ["/images/car-rav4.jpg"],
            "features": ["AWD", "Low Fuel Consumption", "Apple CarPlay", "Corporate LPO Accepted", "Dodoma Parliament & Ministry Delivery"],
            "description_en": "Dependable all-wheel-drive Toyota RAV4 stationed in Dodoma for government engagements, NGO field visits, and clean weekend drives. Monthly corporate LPO billing supported.",
            "description_sw": "Toyota RAV4 AWD ya kuaminika iliyopo Dodoma kwa shughuli za kiserikali, ziara za mashirika (NGO), na safari za starehe. Malipo ya LPO za mashirika yanakubaliwa.",
            "insurance_type": "Commercial Hire & Reward",
            "insurance_expires_at": today + timedelta(days=215),
            "latra_expires_at": today + timedelta(days=175),
            "roadworthiness_expires_at": today + timedelta(days=160),
            "rating_avg": 4.88,
            "trips_count": 31,
            "addons": [
                ("Portable Wi-Fi Hotspot (4G)", "Intaneti ya Wi-Fi Ndani ya Gari", 20000, "daily"),
                ("Extra Spare Tyre & Air Compressor", "Tairi ya Ziada na Pampu ya Upepo", 15000, "daily"),
            ],
        },
        {
            "slug": "toyota-prado-kilimanjaro-arusha",
            "owner_id": kili_id,
            "title": "Toyota Land Cruiser Prado Kilimanjaro Edition",
            "make": "Toyota",
            "model": "Land Cruiser Prado",
            "year": 2022,
            "plate_number": "T 883 ECK",
            "category": "Safari 4x4",
            "transmission": "Automatic",
            "fuel_type": "Diesel",
            "seats": 7,
            "city": "Moshi",
            "operating_zone": "Safari & National Parks",
            "cross_border_allowed": True,
            "rental_mode": "both",
            "daily_rate_tzs": 310000,
            "weekly_rate_tzs": 1950000,
            "monthly_rate_tzs": 6900000,
            "deposit_tzs": 500000,
            "one_way_fee_tzs": 300000,
            "chauffeur_daily_tzs": 85000,
            "image_url": "/images/hero-tanzania.jpg",
            "gallery_urls": ["/images/hero-tanzania.jpg", "/images/car-prado.jpg"],
            "features": ["KIA Airport Delivery", "All-Terrain Tyres", "7-Seater Comfort", "Cool Box Center Console", "Cross-Border Kenya Ready"],
            "description_en": "Modern 2022 Prado stationed near Kilimanjaro International Airport (JRO) and Moshi. Perfect balance of executive comfort and rugged capability for Northern Circuit lodges and Arusha meetings.",
            "description_sw": "Toyota Prado ya kisasa (2022) karibu na Uwanja wa Ndege wa Kilimanjaro (JRO) na Moshi. Mchanganyiko bora wa anasa na nguvu kwa safari za kitalii Kaskazini na mikutano Arusha.",
            "insurance_type": "Commercial Safari & COMESA",
            "insurance_expires_at": today + timedelta(days=295),
            "latra_expires_at": today + timedelta(days=250),
            "roadworthiness_expires_at": today + timedelta(days=220),
            "rating_avg": 4.95,
            "trips_count": 27,
            "addons": [
                ("Kilimanjaro Airport (JRO) Delivery", "Kuletewa Uwanja wa Ndege (JRO)", 50000, "flat"),
                ("12V Travel Cooler Box", "Boksi la Baridi la Safari 12V", 25000, "daily"),
            ],
        },
    ]

    for item in vehicles_seed:
        addons = item.pop("addons")
        v = Vehicle(**item)
        db.add(v)
        await db.flush()
        for name_en, name_sw, price, ptype in addons:
            db.add(
                VehicleAddon(
                    vehicle_id=v.id,
                    name_en=name_en,
                    name_sw=name_sw,
                    price_tzs=price,
                    pricing_type=ptype,
                )
            )

    await db.commit()
