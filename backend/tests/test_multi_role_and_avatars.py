"""
End-to-End Integration Test Suite for:
1. Profile photo upload immediately saved to DB (users + profiles + driver_profiles)
   and returned across /api/auth/me, /api/chat/user/{id}, /api/chat/members, and /api/chat/conversations.
2. Multi-role capabilities:
   - Car Owner (amina@rovanta.tz) can BOTH hire a Pro Driver AND register/update a Pro Driver profile.
   - Pro Driver (hassan.driver@rovanta.tz) can hire another Pro Driver (neema.driver@rovanta.tz)
     and is blocked from booking themselves or seeing/accepting their own customer booking.
   - Assigned driver's dashboard reflects live hired_status == "HIRED" with active_hired_booking_id/ref
     until the trip completes.
"""

import base64
from datetime import date, timedelta
import os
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


def test_profile_photo_persistence_and_multi_role_drivers():
    with httpx.Client(timeout=25.0) as client:
        amina = _login(client, "amina@rovanta.tz")
        juma = _login(client, "juma@rovanta.tz")
        hassan = _login(client, "hassan.driver@rovanta.tz")
        neema = _login(client, "neema.driver@rovanta.tz")

        amina_id = amina["user"]["id"]
        hassan_id = hassan["user"]["id"]
        neema_id = neema["user"]["id"]

        # ------------------------------------------------------------------
        # 1. PROFILE PHOTO IMMEDIATE PERSISTENCE & CHAT AVATAR VISIBILITY
        # ------------------------------------------------------------------
        r_up = client.post(
            f"{API_BASE}/api/uploads/profile-photo",
            headers=_h(amina["access_token"]),
            files={"file": ("amina_avatar.png", PNG_1X1, "image/png")},
        )
        assert r_up.status_code == 200, r_up.text
        uploaded_url = r_up.json()["url"]
        assert uploaded_url.startswith("/uploads/avatars/")

        # Immediately persisted on /api/auth/me without needing a second Save call
        me_after = client.get(f"{API_BASE}/api/auth/me", headers=_h(amina["access_token"]))
        assert me_after.status_code == 200
        assert me_after.json()["avatar_url"] == uploaded_url

        # Visible via /api/chat/user/{id}
        chat_user = client.get(f"{API_BASE}/api/chat/user/{amina_id}", headers=_h(juma["access_token"]))
        assert chat_user.status_code == 200, chat_user.text
        assert chat_user.json()["peer_avatar"] == uploaded_url

        # Visible via /api/chat/members search
        members = client.get(f"{API_BASE}/api/chat/members?q=Amina", headers=_h(juma["access_token"]))
        assert members.status_code == 200, members.text
        amina_member = next((m for m in members.json().get("members", []) if m["peer_id"] == amina_id), None)
        assert amina_member is not None and amina_member["peer_avatar"] == uploaded_url

        # Visible via /api/chat/conversations
        convs = client.get(f"{API_BASE}/api/chat/conversations", headers=_h(juma["access_token"]))
        assert convs.status_code == 200, convs.text
        all_peers = convs.json().get("conversations", []) + convs.json().get("suggested_hosts", [])
        amina_peer = next((c for c in all_peers if c["peer_id"] == amina_id), None)
        assert amina_peer is not None and amina_peer["peer_avatar"] == uploaded_url

        # Uploaded image file is actually served over HTTP
        img_get = client.get(f"{API_BASE}{uploaded_url}")
        assert img_get.status_code == 200 and len(img_get.content) > 0

        # ------------------------------------------------------------------
        # 2. CAR OWNER CAN BOTH REGISTER AS PRO DRIVER & HIRE A PRO DRIVER
        # ------------------------------------------------------------------
        # 2a. Car Owner opens / updates their Pro Driver profile without losing Owner account
        r_owner_drv_prof = client.get(f"{API_BASE}/api/drivers/me/profile", headers=_h(amina["access_token"]))
        assert r_owner_drv_prof.status_code == 200, r_owner_drv_prof.text
        assert r_owner_drv_prof.json()["profile_photo_url"] == uploaded_url

        r_owner_drv_upd = client.put(
            f"{API_BASE}/api/drivers/me/profile",
            headers=_h(amina["access_token"]),
            json={
                "display_name": "Amina K. Mushi",
                "years_experience": 6,
                "transmission_capability": "both",
                "base_city": "Dar es Salaam",
            },
        )
        assert r_owner_drv_upd.status_code == 200, r_owner_drv_upd.text
        assert r_owner_drv_upd.json()["years_experience"] == 6

        # Ensure owner account_type stays intact
        me_owner = client.get(f"{API_BASE}/api/auth/me", headers=_h(amina["access_token"])).json()
        assert me_owner["account_type"] == "business"

        # 2b. Car Owner hires a verified driver (Neema) for one of their vehicles
        # First make sure Neema is available
        client.patch(
            f"{API_BASE}/api/drivers/me/availability",
            headers=_h(neema["access_token"]),
            json={"is_available": True},
        )
        r_owner_hire = client.post(
            f"{API_BASE}/api/driver-bookings",
            headers=_h(amina["access_token"]),
            json={
                "booking_type": "ONE_WAY",
                "discovery_mode": "MANUAL",
                "preferred_driver_id": neema_id,
                "inline_vehicle": {
                    "make": "Toyota",
                    "model": "Land Cruiser Prado",
                    "year": 2022,
                    "plate_number": "T 912 EOA",
                    "color": "Pearl White",
                    "category": "SUV",
                    "transmission": "Automatic",
                    "fuel_type": "Diesel",
                    "current_fuel_level": "Full",
                    "odometer_km": 32000,
                    "save_to_account": False,
                },
                "booking_date": (date.today() + timedelta(days=2)).isoformat(),
                "pickup_time": "10:00",
                "duration_hours": 2,
                "pickup_lat": -6.7484,
                "pickup_lng": 39.2779,
                "pickup_address": "Masaki Showroom, Dar es Salaam",
                "pickup_city": "Dar es Salaam",
                "dest_lat": -6.8781,
                "dest_lng": 39.2026,
                "dest_address": "JNIA Terminal 3, Dar es Salaam",
                "dest_city": "Dar es Salaam",
                "payment_method": "M-Pesa",
            },
        )
        assert r_owner_hire.status_code == 201, r_owner_hire.text
        owner_hire_id = r_owner_hire.json()["id"]
        assert r_owner_hire.json()["role"] == "customer"

        # Cancel cleanup for owner's test booking after checking list visibility
        owner_list = client.get(f"{API_BASE}/api/driver-bookings", headers=_h(amina["access_token"])).json()
        assert any(b["id"] == owner_hire_id and b["role"] == "customer" for b in owner_list)
        client.patch(
            f"{API_BASE}/api/driver-bookings/{owner_hire_id}/status",
            headers=_h(amina["access_token"]),
            json={"status": "CANCELLED", "reason": "Automated test cleanup"},
        )

        # ------------------------------------------------------------------
        # 3. PRO DRIVER CAN HIRE ANOTHER PRO DRIVER + HIRED STATUS CHECK
        # ------------------------------------------------------------------
        # 3a. Pro Driver (Hassan) CANNOT hire himself manually (400)
        client.patch(
            f"{API_BASE}/api/drivers/me/availability",
            headers=_h(hassan["access_token"]),
            json={"is_available": True},
        )
        r_self_hire = client.post(
            f"{API_BASE}/api/driver-bookings",
            headers=_h(hassan["access_token"]),
            json={
                "booking_type": "ONE_WAY",
                "discovery_mode": "MANUAL",
                "preferred_driver_id": hassan_id,
                "inline_vehicle": {
                    "make": "Toyota",
                    "model": "Harrier",
                    "year": 2021,
                    "plate_number": "T 511 DRV",
                    "color": "Black",
                    "category": "SUV",
                    "transmission": "Automatic",
                    "fuel_type": "Petrol",
                    "current_fuel_level": "3/4 (75%)",
                    "odometer_km": 48000,
                    "save_to_account": False,
                },
                "booking_date": (date.today() + timedelta(days=3)).isoformat(),
                "pickup_time": "14:00",
                "duration_hours": 2,
                "pickup_lat": -6.77,
                "pickup_lng": 39.26,
                "pickup_address": "Mikocheni, Dar es Salaam",
                "pickup_city": "Dar es Salaam",
                "dest_lat": -6.8141,
                "dest_lng": 39.2896,
                "dest_address": "Posta CBD, Dar es Salaam",
                "dest_city": "Dar es Salaam",
                "payment_method": "Cash",
            },
        )
        assert r_self_hire.status_code == 400, f"Expected 400 self-hire block, got {r_self_hire.status_code}: {r_self_hire.text}"

        # 3b. Pro Driver (Hassan) successfully hires another verified driver (Neema)
        r_drv_hires_drv = client.post(
            f"{API_BASE}/api/driver-bookings",
            headers=_h(hassan["access_token"]),
            json={
                "booking_type": "ONE_WAY",
                "discovery_mode": "MANUAL",
                "preferred_driver_id": neema_id,
                "inline_vehicle": {
                    "make": "Toyota",
                    "model": "Harrier",
                    "year": 2021,
                    "plate_number": "T 511 DRV",
                    "color": "Black",
                    "category": "SUV",
                    "transmission": "Automatic",
                    "fuel_type": "Petrol",
                    "current_fuel_level": "3/4 (75%)",
                    "odometer_km": 48000,
                    "save_to_account": False,
                },
                "booking_date": (date.today() + timedelta(days=3)).isoformat(),
                "pickup_time": "14:00",
                "duration_hours": 2,
                "pickup_lat": -6.77,
                "pickup_lng": 39.26,
                "pickup_address": "Mikocheni, Dar es Salaam",
                "pickup_city": "Dar es Salaam",
                "dest_lat": -6.8141,
                "dest_lng": 39.2896,
                "dest_address": "Posta CBD, Dar es Salaam",
                "dest_city": "Dar es Salaam",
                "payment_method": "M-Pesa",
            },
        )
        assert r_drv_hires_drv.status_code == 201, r_drv_hires_drv.text
        drv_hire_id = r_drv_hires_drv.json()["id"]
        drv_hire_ref = r_drv_hires_drv.json()["booking_ref"]

        # Verify Hassan does NOT see his own request in his driver pending_requests inbox
        hassan_dash = client.get(f"{API_BASE}/api/drivers/me/dashboard", headers=_h(hassan["access_token"])).json()
        assert not any(r["id"] == drv_hire_id for r in hassan_dash["pending_requests"])

        # Neema accepts Hassan's booking -> Neema's dashboard MUST show hired_status == "HIRED"!
        r_acc = client.post(
            f"{API_BASE}/api/driver-bookings/{drv_hire_id}/accept",
            headers=_h(neema["access_token"]),
        )
        assert r_acc.status_code == 200, r_acc.text

        neema_dash = client.get(f"{API_BASE}/api/drivers/me/dashboard", headers=_h(neema["access_token"])).json()
        assert neema_dash["hired_status"] == "HIRED", f"Expected HIRED, got {neema_dash['hired_status']}"
        assert neema_dash["active_hired_booking_id"] == drv_hire_id
        assert neema_dash["active_hired_booking_ref"] == drv_hire_ref

        # Check chat conversation between Hassan & Neema includes avatar!
        r_up_neema = client.post(
            f"{API_BASE}/api/uploads/profile-photo",
            headers=_h(neema["access_token"]),
            files={"file": ("neema_avatar.png", PNG_1X1, "image/png")},
        )
        assert r_up_neema.status_code == 200
        neema_avatar = r_up_neema.json()["url"]

        hassan_convs = client.get(f"{API_BASE}/api/chat/conversations", headers=_h(hassan["access_token"])).json()
        neema_conv = next(
            (c for c in hassan_convs.get("conversations", []) if c["peer_id"] == neema_id),
            None,
        )
        assert neema_conv is not None and neema_conv["peer_avatar"] == neema_avatar

        # Clean up test booking so Neema returns to AVAILABLE for live browsing
        r_cancel = client.patch(
            f"{API_BASE}/api/driver-bookings/{drv_hire_id}/status",
            headers=_h(hassan["access_token"]),
            json={"status": "CANCELLED", "reason": "Automated E2E test cleanup"},
        )
        assert r_cancel.status_code == 200, r_cancel.text

        # Re-enable Neema availability after test cleanup
        client.patch(
            f"{API_BASE}/api/drivers/me/availability",
            headers=_h(neema["access_token"]),
            json={"is_available": True},
        )

    print("MULTI_ROLE_AND_AVATARS_ALL_PASSED")


if __name__ == "__main__":
    test_profile_photo_persistence_and_multi_role_drivers()
