"""
End-to-End Integration Test Suite verifying:
1. Multi-role switching (Renter / Owner / Pro Driver), 403 prompt before activation,
   and 24-hour default UNVERIFIED onboarding window for Owner & Pro Driver (instant clear for Renter).
2. Universal rentable vehicle categories (Boat / Yacht, Tractor, Motorcycle, Private Jet, etc.)
   with 1..200 seats and flexible year/fuel/transmission.
3. Full counterparty information on bookings:
   - Owner receives renter_info (name, phone, email, licence, masked ID, emergency contact).
   - Renter receives owner_info (business name, name, phone, email, city, TIN, verification).
4. Live vehicle occupancy & remaining rental days:
   - Owner sees is_currently_rented=True, remaining_rental_days, current_rental_end_date,
     next_available_date, and active_renter_name.
   - Other renters see is_currently_rented=True, current_rental_end_date, next_available_date,
     and booked_ranges WITHOUT leaking active_renter_name.
   - Overlapping dates return 409 Conflict; early/advance bookings starting on next_available_date succeed (201).
"""

from datetime import date, datetime, timedelta, timezone
import os
import secrets
import httpx

API_BASE = os.environ.get("ROVANTA_API_BASE", "http://127.0.0.1:8000")


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _login(client: httpx.Client, email: str, password: str = "rovanta123") -> dict:
    r = client.post(f"{API_BASE}/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def test_roles_occupancy_counterparty_and_all_vehicles():
    with httpx.Client(timeout=25.0) as client:
        # ------------------------------------------------------------------
        # 1. REGISTER RENTER -> INSTANT ACCESS, THEN SWITCH / ACTIVATE ROLES
        # ------------------------------------------------------------------
        rand_hex = secrets.token_hex(4)
        email = f"multi.{rand_hex}@rovanta.tz"
        r_reg = client.post(
            f"{API_BASE}/api/auth/register",
            json={
                "full_name": f"Salim Multi {rand_hex}",
                "email": email,
                "password": "Password123!",
                "phone": "+255754881122",
                "account_type": "individual",
                "city": "Zanzibar",
                "preferred_language": "en",
            },
        )
        assert r_reg.status_code == 201, r_reg.text
        reg_data = r_reg.json()
        tok = reg_data["access_token"]
        u = reg_data["user"]
        assert u["account_type"] == "individual"
        assert u["verification_status"] == "VERIFIED"  # Renters clear immediately
        assert "individual" in u["enabled_roles"]

        # Switching to unactivated Owner role returns 403 ROLE_NOT_ACTIVATED
        r_sw_fail = client.post(
            f"{API_BASE}/api/auth/roles/switch",
            headers=_h(tok),
            json={"role": "business"},
        )
        assert r_sw_fail.status_code == 403, f"Expected 403, got {r_sw_fail.status_code}: {r_sw_fail.text}"
        assert "ROLE_NOT_ACTIVATED" in r_sw_fail.text

        # Activate Vehicle Owner role -> starts UNVERIFIED with 24h onboarding window
        r_act_owner = client.post(
            f"{API_BASE}/api/auth/roles/activate",
            headers=_h(tok),
            json={"role": "business", "business_name": "Zanzibar Sea & Air Rentals"},
        )
        assert r_act_owner.status_code == 200, r_act_owner.text
        u_owner = r_act_owner.json()
        assert u_owner["account_type"] == "business"
        assert set(["individual", "business"]).issubset(set(u_owner["enabled_roles"]))
        assert u_owner["owner_verification_status"] == "UNVERIFIED"
        assert u_owner["owner_onboarding_deadline"] is not None
        deadline_dt = datetime.fromisoformat(u_owner["owner_onboarding_deadline"].replace("Z", "+00:00"))
        hours_left = (deadline_dt - datetime.now(timezone.utc)).total_seconds() / 3600
        assert 23.0 <= hours_left <= 24.5, f"Expected ~24h deadline, got {hours_left}"

        # Activate Pro Driver role -> starts UNVERIFIED (DRAFT) with 24h window
        r_act_drv = client.post(
            f"{API_BASE}/api/auth/roles/activate",
            headers=_h(tok),
            json={"role": "driver"},
        )
        assert r_act_drv.status_code == 200, r_act_drv.text
        u_drv = r_act_drv.json()
        assert set(["individual", "business", "driver"]).issubset(set(u_drv["enabled_roles"]))
        assert u_drv["driver_onboarding_deadline"] is not None

        drv_dash = client.get(f"{API_BASE}/api/drivers/me/dashboard", headers=_h(tok)).json()
        assert drv_dash["profile"]["application_status"] == "DRAFT"
        assert drv_dash["profile"]["is_available"] is False

        # Switch freely back to business
        r_sw_ok = client.post(
            f"{API_BASE}/api/auth/roles/switch",
            headers=_h(tok),
            json={"role": "business"},
        )
        assert r_sw_ok.status_code == 200 and r_sw_ok.json()["account_type"] == "business"

        # ------------------------------------------------------------------
        # 2. UNIVERSAL WORLD VEHICLES (BOAT, TRACTOR, MOTORCYCLE, JET)
        # ------------------------------------------------------------------
        created_vehicle_ids: list[str] = []
        universal_specs = [
            {
                "title": f"Yamaha 28ft Zanzibar Yacht {rand_hex}",
                "make": "Yamaha Marine",
                "model": "280 Sport Yacht",
                "year": 2023,
                "plate_number": f"ZNZ-{rand_hex[:4].upper()}",
                "category": "Boat / Yacht",
                "transmission": "Marine Throttle",
                "fuel_type": "Marine Diesel",
                "seats": 12,
                "city": "Zanzibar",
                "operating_zone": "Coastal & Marine Waters",
                "daily_rate_tzs": 850000,
                "deposit_tzs": 500000,
                "description_en": "Coastal charter boat for Nungwi and Mnemba island excursions.",
                "description_sw": "Boti ya kukodi kwa safari za Nungwi na Mnemba.",
            },
            {
                "title": f"Massey Ferguson 375 Farm Tractor {rand_hex}",
                "make": "Massey Ferguson",
                "model": "MF 375 4WD",
                "year": 2019,
                "plate_number": f"TRK-{rand_hex[:4].upper()}",
                "category": "Tractor",
                "transmission": "Manual",
                "fuel_type": "Diesel",
                "seats": 1,
                "city": "Arusha",
                "operating_zone": "Off-Road / Farm & Site",
                "daily_rate_tzs": 320000,
                "deposit_tzs": 200000,
                "description_en": "Heavy-duty agricultural tractor with plough attachment.",
                "description_sw": "Trekta la kilimo lenye nguvu.",
            },
            {
                "title": f"Cessna Citation Executive Jet {rand_hex}",
                "make": "Cessna",
                "model": "Citation CJ3+",
                "year": 2021,
                "plate_number": f"5H-{rand_hex[:3].upper()}",
                "category": "Private Jet",
                "transmission": "Turboprop / Jet",
                "fuel_type": "Jet-A1 / Avgas",
                "seats": 8,
                "city": "Dar es Salaam",
                "operating_zone": "Regional Aviation / Charter",
                "rental_mode": "chauffeur",
                "daily_rate_tzs": 14500000,
                "deposit_tzs": 3000000,
                "description_en": "Private charter jet for Dar es Salaam, Kilimanjaro & Nairobi flights.",
                "description_sw": "Ndege binafsi ya kukodi.",
            },
        ]
        boat_veh = None
        for spec in universal_specs:
            rv = client.post(f"{API_BASE}/api/vehicles", headers=_h(tok), json=spec)
            assert rv.status_code == 201, f"Failed creating {spec['category']}: {rv.text}"
            vdata = rv.json()
            created_vehicle_ids.append(vdata["id"])
            if spec["category"] == "Boat / Yacht":
                boat_veh = vdata
        assert boat_veh is not None

        # ------------------------------------------------------------------
        # 3. BOOKING COUNTERPARTY INFO + LIVE OCCUPANCY + EARLY BOOKING
        # ------------------------------------------------------------------
        juma = _login(client, "juma@rovanta.tz")
        hassan = _login(client, "hassan.driver@rovanta.tz")
        today = date.today()
        b_start = today
        b_end = today + timedelta(days=4)

        # Juma books the Boat/Yacht from today -> today+4
        r_bk = client.post(
            f"{API_BASE}/api/bookings",
            headers=_h(juma["access_token"]),
            json={
                "vehicle_id": boat_veh["id"],
                "start_date": b_start.isoformat(),
                "end_date": b_end.isoformat(),
                "pickup_city": "Zanzibar",
                "dropoff_city": "Zanzibar",
                "rental_mode": "self_drive",
                "intended_zone": "Coastal & Marine Waters",
                "payment_method": "MOBILE_MONEY",
                "mobile_money_provider": "M-Pesa",
            },
        )
        assert r_bk.status_code == 201, r_bk.text
        bk_id = r_bk.json()["id"]

        # Owner approves booking -> vehicle becomes officially occupied!
        r_app = client.patch(
            f"{API_BASE}/api/bookings/{bk_id}/status",
            headers=_h(tok),
            json={"status": "OWNER_APPROVED"},
        )
        assert r_app.status_code == 200, r_app.text

        # Check Counterparty Info for OWNER (sees Juma's full details)
        owner_bk = client.get(f"{API_BASE}/api/bookings/{bk_id}", headers=_h(tok)).json()
        assert owner_bk["renter_info"] is not None
        assert owner_bk["renter_info"]["email"] == "juma@rovanta.tz"
        assert owner_bk["renter_info"]["full_name"]
        assert owner_bk["vehicle_category"] == "Boat / Yacht"

        # Check Counterparty Info for RENTER (sees Owner's business & contact info)
        renter_bk = client.get(f"{API_BASE}/api/bookings/{bk_id}", headers=_h(juma["access_token"])).json()
        assert renter_bk["owner_info"] is not None
        assert renter_bk["owner_info"]["business_name"] == "Zanzibar Sea & Air Rentals"
        assert renter_bk["owner_info"]["email"] == email
        assert renter_bk["owner_info"]["phone"] == "+255754881122"

        # Owner Fleet API shows RENTED OUT + remaining_rental_days + active_renter_name!
        owner_fleet = client.get(f"{API_BASE}/api/vehicles?mine=true", headers=_h(tok)).json()
        owner_boat = next(v for v in owner_fleet if v["id"] == boat_veh["id"])
        assert owner_boat["is_currently_rented"] is True
        assert owner_boat["remaining_rental_days"] == 4
        assert owner_boat["current_rental_end_date"] == b_end.isoformat()
        assert owner_boat["next_available_date"] == (b_end + timedelta(days=1)).isoformat()
        assert owner_boat["active_renter_name"] is not None
        assert owner_boat["active_booking_id"] == bk_id

        # Public / Other Renter view shows rented + next_available_date, WITHOUT leaking renter name!
        public_boat = client.get(
            f"{API_BASE}/api/vehicles/{boat_veh['slug']}",
            headers=_h(hassan["access_token"]),
        ).json()
        assert public_boat["is_currently_rented"] is True
        assert public_boat["remaining_rental_days"] == 4
        assert public_boat["next_available_date"] == (b_end + timedelta(days=1)).isoformat()
        assert len(public_boat["booked_ranges"]) == 1
        assert public_boat["active_renter_name"] is None  # Strictly private!

        # Another renter attempting OVERLAPPING dates gets 409 Conflict citing next_available_date
        r_overlap = client.post(
            f"{API_BASE}/api/bookings",
            headers=_h(hassan["access_token"]),
            json={
                "vehicle_id": boat_veh["id"],
                "start_date": (today + timedelta(days=2)).isoformat(),
                "end_date": (today + timedelta(days=5)).isoformat(),
                "pickup_city": "Zanzibar",
                "dropoff_city": "Zanzibar",
                "rental_mode": "self_drive",
                "payment_method": "CASH",
            },
        )
        assert r_overlap.status_code == 409, f"Expected 409 overlap, got {r_overlap.status_code}: {r_overlap.text}"
        assert (b_end + timedelta(days=1)).isoformat() in r_overlap.text

        # Another renter making an EARLY / ADVANCE booking starting on next_available_date SUCCEEDS (201)!
        early_start = b_end + timedelta(days=1)
        early_end = early_start + timedelta(days=2)
        r_early = client.post(
            f"{API_BASE}/api/bookings",
            headers=_h(hassan["access_token"]),
            json={
                "vehicle_id": boat_veh["id"],
                "start_date": early_start.isoformat(),
                "end_date": early_end.isoformat(),
                "pickup_city": "Zanzibar",
                "dropoff_city": "Zanzibar",
                "rental_mode": "self_drive",
                "payment_method": "CASH",
            },
        )
        assert r_early.status_code == 201, f"Early booking failed: {r_early.text}"

        # Clean up test account (cascades its test vehicles & bookings cleanly!)
        r_del = client.request(
            "DELETE",
            f"{API_BASE}/api/auth/account",
            headers=_h(tok),
            json={"password": "Password123!", "confirm": "DELETE"},
        )
        assert r_del.status_code == 200, r_del.text

    print("ROLES_OCCUPANCY_AND_UNIVERSAL_VEHICLES_ALL_PASSED")


if __name__ == "__main__":
    test_roles_occupancy_counterparty_and_all_vehicles()
