"""
End-to-End Integration Test Suite for ROVANTA:
- User Settings Email & Profile Updates
- Professional Driver Hiring Marketplace (Registration, Private Signed Docs, Admin Approval,
  Customer Vehicles, Discovery Privacy, Concurrency Lock, Handover Checklists, OTP Start/Delivery,
  Consent-Based GPS Tracking + Route Deviation, Payments & QR Receipts, SOS/Incidents, Reviews).
"""

import base64
from datetime import date, timedelta
import os
import secrets
import httpx

API_BASE = os.environ.get("ROVANTA_API_BASE", "http://127.0.0.1:8000")
PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII="
)


def _login(client: httpx.Client, email: str, password: str = "rovanta123") -> dict:
    r = client.post(f"{API_BASE}/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_settings_and_professional_driver_hiring_e2e():
    with httpx.Client(timeout=25.0) as client:
        juma = _login(client, "juma@rovanta.tz")
        amina = _login(client, "amina@rovanta.tz")
        admin = _login(client, "admin@rovanta.tz")
        hassan = _login(client, "hassan.driver@rovanta.tz")
        neema = _login(client, "neema.driver@rovanta.tz")

        # ------------------------------------------------------------------
        # 1. SETTINGS: Email & Profile Update + Duplicate Email Protection
        # ------------------------------------------------------------------
        r_dup = client.patch(
            f"{API_BASE}/api/auth/profile",
            headers=_h(juma["access_token"]),
            json={"email": "amina@rovanta.tz"},
        )
        assert r_dup.status_code == 409, f"Expected 409 duplicate email, got {r_dup.status_code}"

        tmp_email = f"juma.{secrets.token_hex(3)}@rovanta.tz"
        r_upd = client.patch(
            f"{API_BASE}/api/auth/profile",
            headers=_h(juma["access_token"]),
            json={
                "email": tmp_email,
                "emergency_contact_name": "Mariam Mwambene",
                "emergency_contact_phone": "+255713552190",
                "residential_address": "Mikocheni B, Dar es Salaam",
            },
        )
        assert r_upd.status_code == 200, r_upd.text
        assert r_upd.json()["email"] == tmp_email
        assert r_upd.json()["emergency_contact_name"] == "Mariam Mwambene"
        # Restore Juma's email cleanly
        assert (
            client.patch(
                f"{API_BASE}/api/auth/profile",
                headers=_h(juma["access_token"]),
                json={"email": "juma@rovanta.tz"},
            ).status_code
            == 200
        )

        # ------------------------------------------------------------------
        # 2. PUBLIC DRIVER DISCOVERY & PRIVACY CHECKS
        # ------------------------------------------------------------------
        disc = client.get(
            f"{API_BASE}/api/drivers/discover?transmission=Automatic&pickup_lat=-6.75&pickup_lng=39.27&dest_lat=-6.81&dest_lng=39.29"
        )
        assert disc.status_code == 200, disc.text
        drivers_pub = disc.json()
        assert len(drivers_pub) >= 2
        names = [d["display_name"] for d in drivers_pub]
        assert "Hassan Mwakalinga" in names
        assert "Kelvin Mushi" not in names  # Pending driver strictly excluded!
        for d in drivers_pub:
            assert "identity_doc_number" not in d
            assert "residential_address" not in d
            assert "identity_doc_front_path" not in d

        # ------------------------------------------------------------------
        # 3. DRIVER ONBOARDING, PRIVATE SIGNED DOCS & ADMIN APPROVAL GATE
        # ------------------------------------------------------------------
        new_drv_email = f"newdrv.{secrets.token_hex(3)}@rovanta.tz"
        r_reg = client.post(
            f"{API_BASE}/api/auth/register",
            json={
                "full_name": "Salim Omary",
                "email": new_drv_email,
                "password": "password123",
                "phone": "+255719881122",
                "account_type": "driver",
                "city": "Dar es Salaam",
                "preferred_language": "en",
            },
        )
        assert r_reg.status_code == 201, r_reg.text
        salim_tok = r_reg.json()["access_token"]

        # Upload private KYC & licence photos
        r_doc1 = client.post(
            f"{API_BASE}/api/drivers/documents/upload?doc_field=identity_front",
            headers=_h(salim_tok),
            files={"file": ("nida-front.png", PNG_1X1, "image/png")},
        )
        assert r_doc1.status_code == 200, r_doc1.text
        r_doc2 = client.post(
            f"{API_BASE}/api/drivers/documents/upload?doc_field=licence_photo",
            headers=_h(salim_tok),
            files={"file": ("licence.png", PNG_1X1, "image/png")},
        )
        assert r_doc2.status_code == 200, r_doc2.text

        # Complete driver profile & submit
        r_prof = client.put(
            f"{API_BASE}/api/drivers/me/profile",
            headers=_h(salim_tok),
            json={
                "display_name": "Salim Omary",
                "date_of_birth": "1990-06-15",
                "residential_address": "Kinondoni Studio, Dar es Salaam",
                "emergency_contact_name": "Asha Omary",
                "emergency_contact_phone": "+255719881199",
                "identity_doc_type": "PASSPORT",
                "identity_doc_number": "TAE991244",
                "licence_number": "TZ-DL-50112233",
                "licence_categories": ["B", "C1"],
                "licence_expiry_date": (date.today() + timedelta(days=400)).isoformat(),
                "years_experience": 6,
                "transmission_capability": "both",
                "vehicle_categories": ["SUV", "Sedan"],
                "languages": ["English", "Swahili"],
                "base_city": "Dar es Salaam",
                "service_areas": ["Dar es Salaam", "Masaki"],
                "location_consent": True,
                "data_processing_consent": True,
            },
        )
        assert r_prof.status_code == 200, r_prof.text
        salim_profile_id = r_prof.json()["id"]

        r_sub = client.post(f"{API_BASE}/api/drivers/me/submit", headers=_h(salim_tok))
        assert r_sub.status_code == 200, r_sub.text
        assert r_sub.json()["application_status"] == "SUBMITTED"

        # Unapproved driver CANNOT go online (403)
        assert (
            client.patch(
                f"{API_BASE}/api/drivers/me/availability",
                headers=_h(salim_tok),
                json={"is_available": True},
            ).status_code
            == 403
        )

        # Unauthorized renter CANNOT obtain signed URL for Salim's private ID doc (403)
        assert (
            client.get(
                f"{API_BASE}/api/drivers/{salim_profile_id}/documents/identity_front/signed-url",
                headers=_h(juma["access_token"]),
            ).status_code
            == 403
        )

        # Admin CAN obtain 5-minute signed URL & download private ID doc (and action is audit-logged)
        r_sig = client.get(
            f"{API_BASE}/api/drivers/{salim_profile_id}/documents/identity_front/signed-url",
            headers=_h(admin["access_token"]),
        )
        assert r_sig.status_code == 200, r_sig.text
        signed_url = r_sig.json()["signed_url"]
        r_dl = client.get(f"{API_BASE}{signed_url}")
        assert r_dl.status_code == 200 and r_dl.content == PNG_1X1

        # ------------------------------------------------------------------
        # 4. CUSTOMER VEHICLE REGISTRATION + MULTI-STOP BOOKING CREATION
        # ------------------------------------------------------------------
        r_cv = client.post(
            f"{API_BASE}/api/drivers/my-vehicles",
            headers=_h(juma["access_token"]),
            json={
                "make": "Toyota",
                "model": "Crown Athlete",
                "year": 2019,
                "plate_number": f"T {secrets.randbelow(899)+100} DRV",
                "color": "Black",
                "category": "Sedan",
                "transmission": "Automatic",
                "fuel_type": "Hybrid",
                "current_fuel_level": "Full (100%)",
                "odometer_km": 38400,
                "special_instructions": "Push-start button; keep ECO mode enabled",
            },
        )
        assert r_cv.status_code == 201, r_cv.text
        cv_id = r_cv.json()["id"]

        # Ensure Hassan & Neema are available for today's booking test
        client.patch(
            f"{API_BASE}/api/drivers/me/availability",
            headers=_h(hassan["access_token"]),
            json={"is_available": True, "location_consent": True},
        )
        client.patch(
            f"{API_BASE}/api/drivers/me/availability",
            headers=_h(neema["access_token"]),
            json={"is_available": True, "location_consent": True},
        )

        trip_date = (date.today() + timedelta(days=3)).isoformat()
        r_bk = client.post(
            f"{API_BASE}/api/driver-bookings",
            headers=_h(juma["access_token"]),
            json={
                "booking_type": "MULTI_STOP",
                "discovery_mode": "AUTO_MATCH",
                "customer_vehicle_id": cv_id,
                "booking_date": trip_date,
                "pickup_time": "19:00",
                "duration_hours": 3,
                "pickup_lat": -6.7484,
                "pickup_lng": 39.2779,
                "pickup_address": "Slipway, Masaki, Dar es Salaam",
                "pickup_city": "Dar es Salaam",
                "pickup_landmark": "Main Entrance Gate",
                "dest_lat": -6.8781,
                "dest_lng": 39.2026,
                "dest_address": "Julius Nyerere Int'l Airport (JNIA)",
                "dest_city": "Dar es Salaam",
                "stops": [{"lat": -6.8141, "lng": 39.2896, "address": "Serena Hotel CBD", "label": "Stop 1"}],
                "payment_method": "M-Pesa",
            },
        )
        assert r_bk.status_code == 201, r_bk.text
        bk = r_bk.json()
        bid = bk["id"]
        assert bk["status"] == "PENDING_DRIVER"
        assert bk["stops_fee_tzs"] > 0

        # Unapproved driver Salim CANNOT accept booking (403)
        assert client.post(f"{API_BASE}/api/driver-bookings/{bid}/accept", headers=_h(salim_tok)).status_code == 403

        # Admin approves Salim -> now Salim is APPROVED!
        r_rev = client.patch(
            f"{API_BASE}/api/drivers/admin/applications/{salim_profile_id}/review",
            headers=_h(admin["access_token"]),
            json={"status": "APPROVED", "notes": "Passport & Class B/C1 licence verified against registry."},
        )
        assert r_rev.status_code == 200, r_rev.text
        assert r_rev.json()["application_status"] == "APPROVED"

        # ------------------------------------------------------------------
        # 5. CONCURRENCY / DOUBLE-ASSIGNMENT PROTECTION & OBJECT ISOLATION
        # ------------------------------------------------------------------
        r_acc1 = client.post(f"{API_BASE}/api/driver-bookings/{bid}/accept", headers=_h(hassan["access_token"]))
        assert r_acc1.status_code == 200, r_acc1.text
        assert r_acc1.json()["status"] == "DRIVER_ASSIGNED"

        # Second driver Neema CANNOT also accept the same booking (409)
        r_acc2 = client.post(f"{API_BASE}/api/driver-bookings/{bid}/accept", headers=_h(neema["access_token"]))
        assert r_acc2.status_code == 409

        # Unrelated user Amina (non-admin check: use Neema who is NOT assigned) CANNOT view Juma's assigned booking (403)
        assert client.get(f"{API_BASE}/api/driver-bookings/{bid}", headers=_h(neema["access_token"])).status_code == 403

        # Customer Juma sees Verified Assigned Driver Card (name, phone, email, masked ID, licence) + Trip Start OTP
        r_cust_view = client.get(f"{API_BASE}/api/driver-bookings/{bid}", headers=_h(juma["access_token"]))
        assert r_cust_view.status_code == 200
        cv_data = r_cust_view.json()
        assert cv_data["assigned_driver"]["full_name"] == "Hassan Mwakalinga"
        assert cv_data["assigned_driver"]["phone"]
        assert cv_data["assigned_driver"]["email"] == "hassan.driver@rovanta.tz"
        assert cv_data["assigned_driver"]["identity_doc_masked"].endswith("9201")
        start_otp = cv_data["trip_start_otp"]
        delivery_otp = cv_data["delivery_confirm_otp"]
        assert start_otp and len(start_otp) == 6
        assert delivery_otp and len(delivery_otp) == 6
        # Driver must NEVER see customer's OTP in API response
        assert r_acc1.json()["trip_start_otp"] is None

        # ------------------------------------------------------------------
        # 6. LIVE GPS GATE, DUAL HANDOVER INSPECTION, OTP START & COMPLETION
        # ------------------------------------------------------------------
        # GPS rejected before DRIVER_ARRIVING
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/location",
                headers=_h(hassan["access_token"]),
                json={"lat": -6.75, "lng": 39.27},
            ).status_code
            == 400
        )

        # Driver transitions to DRIVER_ARRIVING -> GPS permitted
        assert (
            client.patch(
                f"{API_BASE}/api/driver-bookings/{bid}/status",
                headers=_h(hassan["access_token"]),
                json={"status": "DRIVER_ARRIVING"},
            ).status_code
            == 200
        )
        r_gps1 = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/location",
            headers=_h(hassan["access_token"]),
            json={"lat": -6.7512, "lng": 39.2761, "speed_kmh": 34},
        )
        assert r_gps1.status_code == 200, r_gps1.text

        # Driver arrives at pickup
        assert (
            client.patch(
                f"{API_BASE}/api/driver-bookings/{bid}/status",
                headers=_h(hassan["access_token"]),
                json={"status": "DRIVER_ARRIVED"},
            ).status_code
            == 200
        )

        # Trip start blocked before dual pre-trip handover confirmation
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/start-trip",
                headers=_h(hassan["access_token"]),
                json={"otp_code": start_otp},
            ).status_code
            == 400
        )

        # Both Driver and Customer confirm pre-trip vehicle handover checklist
        insp_payload = {
            "phase": "pre_trip",
            "scratches": "Minor scuff on rear left bumper",
            "existing_damage": "None",
            "fuel_level": "Full (100%)",
            "odometer_km": 38400,
            "accessories": ["Spare Tyre", "Jack & Spanner", "Insurance Sticker"],
            "keys_count": 1,
            "confirm": True,
        }
        assert client.post(f"{API_BASE}/api/driver-bookings/{bid}/inspection", headers=_h(hassan["access_token"]), json=insp_payload).status_code == 200
        assert client.post(f"{API_BASE}/api/driver-bookings/{bid}/inspection", headers=_h(juma["access_token"]), json=insp_payload).status_code == 200

        # Wrong OTP rejected (400), valid OTP starts trip!
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/start-trip",
                headers=_h(hassan["access_token"]),
                json={"otp_code": "000000"},
            ).status_code
            == 400
        )
        r_start = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/start-trip",
            headers=_h(hassan["access_token"]),
            json={"otp_code": start_otp},
        )
        assert r_start.status_code == 200, r_start.text
        assert r_start.json()["status"] == "TRIP_IN_PROGRESS"

        # Route deviation detection test (> 6 km off corridor)
        r_dev = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/location",
            headers=_h(hassan["access_token"]),
            json={"lat": -6.65, "lng": 39.10, "speed_kmh": 52},
        )
        assert r_dev.status_code == 200 and r_dev.json()["route_deviation_alert"] is True

        # Reached destination -> post-trip handover -> complete delivery with Delivery OTP
        assert (
            client.patch(
                f"{API_BASE}/api/driver-bookings/{bid}/status",
                headers=_h(hassan["access_token"]),
                json={"status": "DESTINATION_REACHED"},
            ).status_code
            == 200
        )
        post_insp = {**insp_payload, "phase": "post_trip", "odometer_km": 38422}
        assert client.post(f"{API_BASE}/api/driver-bookings/{bid}/inspection", headers=_h(hassan["access_token"]), json=post_insp).status_code == 200
        assert client.post(f"{API_BASE}/api/driver-bookings/{bid}/inspection", headers=_h(juma["access_token"]), json=post_insp).status_code == 200

        r_comp = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/complete-trip",
            headers=_h(hassan["access_token"]),
            json={"delivery_otp": delivery_otp},
        )
        assert r_comp.status_code == 200, r_comp.text
        assert r_comp.json()["status"] == "COMPLETED"
        assert r_comp.json()["location_tracking_enabled"] is False

        # GPS strictly rejected AFTER trip completion!
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/location",
                headers=_h(hassan["access_token"]),
                json={"lat": -6.87, "lng": 39.20},
            ).status_code
            == 400
        )

        # ------------------------------------------------------------------
        # 7. PAYMENT, RECEIPT QR VERIFICATION, INCIDENT & MUTUAL REVIEW
        # ------------------------------------------------------------------
        r_pay_sub = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/payment/submit",
            headers=_h(juma["access_token"]),
            json={"payment_method": "M-Pesa", "payer_phone": "+255713552109"},
        )
        assert r_pay_sub.status_code == 200
        assert r_pay_sub.json()["payment_status"] == "PENDING_CONFIRMATION"

        # Customer CANNOT self-confirm payment (403)
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/payment/confirm",
                headers=_h(juma["access_token"]),
                json={},
            ).status_code
            == 403
        )

        # Driver confirms payment -> receipt generated!
        r_pay_ok = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/payment/confirm",
            headers=_h(hassan["access_token"]),
            json={"notes": "Received in M-Pesa statement"},
        )
        assert r_pay_ok.status_code == 200, r_pay_ok.text
        pay_ok = r_pay_ok.json()
        assert pay_ok["payment_status"] == "CONFIRMED"
        assert pay_ok["receipt_number"] and pay_ok["receipt_verification_token"]

        # Public QR verification works without auth
        r_qr = client.get(f"{API_BASE}/api/driver-bookings/receipts/verify/{pay_ok['receipt_verification_token']}")
        assert r_qr.status_code == 200 and r_qr.json()["valid"] is True

        # Incident report & Admin resolution
        r_inc = client.post(
            f"{API_BASE}/api/driver-bookings/{bid}/incidents",
            headers=_h(juma["access_token"]),
            json={"kind": "DELAY", "severity": "LOW", "description": "Heavy traffic near Airport junction"},
        )
        assert r_inc.status_code == 201
        inc_id = r_inc.json()["id"]
        assert (
            client.patch(
                f"{API_BASE}/api/drivers/admin/incidents/{inc_id}",
                headers=_h(admin["access_token"]),
                json={"status": "RESOLVED", "admin_notes": "Logged and acknowledged by operations"},
            ).status_code
            == 200
        )

        # Mutual reviews
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/review",
                headers=_h(juma["access_token"]),
                json={"rating": 5, "review": "Smooth, courteous and punctual professional driver."},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"{API_BASE}/api/driver-bookings/{bid}/review",
                headers=_h(hassan["access_token"]),
                json={"rating": 5, "review": "Well maintained vehicle and polite customer."},
            ).status_code
            == 200
        )

        # Return test booking id & receipt token for frontend HTTP 200 checks
        return bid, pay_ok["receipt_verification_token"]


if __name__ == "__main__":
    bid, rtok = test_settings_and_professional_driver_hiring_e2e()
    print(f"PRO_DRIVER_E2E_ALL_PASSED booking={bid} receipt_token={rtok}")
