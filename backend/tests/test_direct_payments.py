"""
Automated End-to-End Integration Tests for ROVANTA Direct Payment & Cash System.

Covers:
- Owner payment profile registration, masking, and immutable booking snapshots
- Mobile Money submission, evidence magic-byte validation, auth checks, duplicate ref protection
- Owner rejection & renter resubmission flow
- Partial payment enforcement & full confirmation receipt generation
- Cash payment direct confirmation flow
- Strict 5-gate rental activation (approval, dual signature, payment confirmed, inspection, PIN)
- Authoritative server countdown & mutually approved extension preserving original deadline
- Immutable refund/adjustment ledger & public QR receipt verification privacy
"""

import base64
import os
import secrets
from datetime import date, timedelta
import httpx

API_BASE = os.environ.get("ROVANTA_API_BASE", "http://127.0.0.1:8000")
PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII="
)


def _login(client: httpx.Client, email: str, password: str = "rovanta123") -> dict:
    r = client.post(f"{API_BASE}/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_direct_payment_and_activation_end_to_end():
    with httpx.Client(timeout=20.0) as client:
        amina = _login(client, "amina@rovanta.tz")
        fleet = _login(client, "fleet@rovanta.tz")
        juma = _login(client, "juma@rovanta.tz")

        # 1. Owner payment profile update + masking + renter authorization block
        r_forbid = client.put(
            f"{API_BASE}/api/payments/profile/me",
            headers=_headers(juma["access_token"]),
            json={
                "account_holder_name": "Juma Unauthorized",
                "mobile_money_provider": "M-Pesa",
                "mobile_money_number": "+255713552109",
                "default_payment_method": "MOBILE_MONEY",
            },
        )
        assert r_forbid.status_code == 403

        r_prof = client.put(
            f"{API_BASE}/api/payments/profile/me",
            headers=_headers(amina["access_token"]),
            json={
                "account_holder_name": "Masaki Executive Mobility",
                "mobile_money_provider": "M-Pesa",
                "mobile_money_number": "+255754201880",
                "bank_name": "CRDB Bank",
                "bank_account_name": "Masaki Executive Mobility Ltd",
                "bank_account_number": "0150123456789",
                "default_payment_method": "MOBILE_MONEY",
            },
        )
        assert r_prof.status_code == 200, r_prof.text
        prof = r_prof.json()
        assert prof["bank_account_number_masked"].endswith("6789")
        assert prof["bank_account_number_masked"].startswith("*")

        # Pick Amina's vehicle
        vehicles = client.get(f"{API_BASE}/api/vehicles").json()
        amina_vehicle = next(v for v in vehicles if v["owner_id"] == amina["user"]["id"])

        # 2. Mobile Money booking creation
        start = (date.today() + timedelta(days=2)).isoformat()
        end = (date.today() + timedelta(days=4)).isoformat()
        r_book = client.post(
            f"{API_BASE}/api/bookings",
            headers=_headers(juma["access_token"]),
            json={
                "vehicle_id": amina_vehicle["id"],
                "start_date": start,
                "end_date": end,
                "pickup_city": "Dar es Salaam",
                "dropoff_city": "Dar es Salaam",
                "rental_mode": "self_drive",
                "payment_method": "MOBILE_MONEY",
                "mobile_money_provider": "M-Pesa",
            },
        )
        assert r_book.status_code == 201, r_book.text
        booking = r_book.json()
        bid = booking["id"]
        total_due = booking["total_amount_tzs"]
        assert booking["payment_status"] == "UNPAID"

        # Owner approves booking
        r_app = client.patch(
            f"{API_BASE}/api/bookings/{bid}/status",
            headers=_headers(amina["access_token"]),
            json={"status": "OWNER_APPROVED"},
        )
        assert r_app.status_code == 200

        # 3. Authorization checks: renter cannot self-confirm; other owner cannot confirm
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/confirm",
                headers=_headers(juma["access_token"]),
                json={"amount_received_tzs": total_due},
            ).status_code
            == 403
        )
        assert (
            client.patch(
                f"{API_BASE}/api/bookings/{bid}/status",
                headers=_headers(juma["access_token"]),
                json={"status": "READY_FOR_HANDOVER"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/confirm",
                headers=_headers(fleet["access_token"]),
                json={"amount_received_tzs": total_due},
            ).status_code
            == 403
        )

        # 4. Payment evidence validation: reject spoofed file, accept real PNG
        r_bad_ev = client.post(
            f"{API_BASE}/api/uploads/payment-evidence",
            headers=_headers(juma["access_token"]),
            files={"file": ("fake.png", b"not-a-real-png", "image/png")},
        )
        assert r_bad_ev.status_code == 400

        r_ev = client.post(
            f"{API_BASE}/api/uploads/payment-evidence",
            headers=_headers(juma["access_token"]),
            files={"file": ("mpesa-proof.png", PNG_1X1, "image/png")},
        )
        assert r_ev.status_code == 200, r_ev.text
        ev = r_ev.json()

        # 5. Renter submits Mobile Money with PHONE NUMBER ONLY (no transaction reference required!) -> PENDING_OWNER_CONFIRMATION
        r_sub = client.post(
            f"{API_BASE}/api/payments/bookings/{bid}/submit",
            headers=_headers(juma["access_token"]),
            json={
                "mobile_money_provider": "M-Pesa",
                "payer_phone": "+255713552109",
                "amount_tzs": total_due,
                **ev,
            },
        )
        assert r_sub.status_code == 200, r_sub.text
        pay = r_sub.json()
        assert pay["payment_status"] == "PENDING_OWNER_CONFIRMATION"
        assert pay["receipt"] is None
        assert pay["submissions"][0]["payer_phone"] == "+255713552109"
        assert pay["submissions"][0]["transaction_reference"] is None
        sub_id = pay["submissions"][0]["id"]

        # Duplicate pending submission blocked
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/submit",
                headers=_headers(juma["access_token"]),
                json={
                    "mobile_money_provider": "M-Pesa",
                    "payer_phone": "+255713552109",
                    "amount_tzs": total_due,
                },
            ).status_code
            == 409
        )

        # Evidence access control: owner allowed, unrelated user forbidden
        assert client.get(f"{API_BASE}/api/payments/evidence/{sub_id}", headers=_headers(amina["access_token"])).status_code == 200
        assert client.get(f"{API_BASE}/api/payments/evidence/{sub_id}", headers=_headers(fleet["access_token"])).status_code == 403

        # 6. Owner rejects submission -> REJECTED
        r_rej = client.post(
            f"{API_BASE}/api/payments/bookings/{bid}/reject",
            headers=_headers(amina["access_token"]),
            json={"submission_id": sub_id, "reason": "Reference not found on M-Pesa statement"},
        )
        assert r_rej.status_code == 200
        assert r_rej.json()["payment_status"] == "REJECTED"

        # 7. Partial payment workflow: renter submits half with payer_phone (+ optional ref), owner must pass allow_partial=True
        half = total_due // 2
        rest = total_due - half
        ref_part1 = f"MP{secrets.token_hex(4).upper()}"
        r_sub2 = client.post(
            f"{API_BASE}/api/payments/bookings/{bid}/submit",
            headers=_headers(juma["access_token"]),
            json={
                "mobile_money_provider": "M-Pesa",
                "payer_phone": "+255713552109",
                "transaction_reference": ref_part1,
                "amount_tzs": half,
            },
        )
        assert r_sub2.status_code == 200

        # Without allow_partial -> rejected 400
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/confirm",
                headers=_headers(amina["access_token"]),
                json={"amount_received_tzs": half, "allow_partial": False},
            ).status_code
            == 400
        )

        # With allow_partial=True -> PARTIALLY_PAID
        r_p1 = client.post(
            f"{API_BASE}/api/payments/bookings/{bid}/confirm",
            headers=_headers(amina["access_token"]),
            json={"amount_received_tzs": half, "allow_partial": True, "notes": "First installment received"},
        )
        assert r_p1.status_code == 200
        assert r_p1.json()["payment_status"] == "PARTIALLY_PAID"
        assert r_p1.json()["remaining_tzs"] == rest
        assert r_p1.json()["receipt"] is None

        # Duplicate tx reference reuse blocked (409) when optional reference is provided
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/submit",
                headers=_headers(juma["access_token"]),
                json={
                    "mobile_money_provider": "M-Pesa",
                    "payer_phone": "+255713552109",
                    "transaction_reference": ref_part1,
                    "amount_tzs": rest,
                },
            ).status_code
            == 409
        )

        # Renter submits final installment (phone only!) -> Owner confirms -> OWNER_CONFIRMED + Receipt generated
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/submit",
                headers=_headers(juma["access_token"]),
                json={
                    "mobile_money_provider": "M-Pesa",
                    "payer_phone": "+255713552109",
                    "amount_tzs": rest,
                },
            ).status_code
            == 200
        )
        r_conf = client.post(
            f"{API_BASE}/api/payments/bookings/{bid}/confirm",
            headers=_headers(amina["access_token"]),
            json={"amount_received_tzs": rest, "notes": "Final balance settled"},
        )
        assert r_conf.status_code == 200, r_conf.text
        confirmed = r_conf.json()
        assert confirmed["payment_status"] == "OWNER_CONFIRMED"
        assert confirmed["locked"] is True
        assert confirmed["receipt"] is not None
        assert confirmed["receipt"]["statement"] == "Payment received and confirmed by the vehicle owner through ROVANTA."

        # Double confirmation prevented (409)
        assert (
            client.post(
                f"{API_BASE}/api/payments/bookings/{bid}/confirm",
                headers=_headers(amina["access_token"]),
                json={"amount_received_tzs": rest},
            ).status_code
            == 409
        )

        # Public QR verification endpoint returns safe masked metadata without auth
        v_tok = confirmed["receipt"]["verification_token"]
        r_ver = client.get(f"{API_BASE}/api/payments/receipts/verify/{v_tok}")
        assert r_ver.status_code == 200
        ver = r_ver.json()
        assert ver["valid"] is True
        assert "*" in ver["renter_masked_name"]
        assert ver["statement"] == "Payment received and confirmed by the vehicle owner through ROVANTA."

        # 8. Strict 5-gate rental activation (countdown NOT active yet!)
        b_now = client.get(f"{API_BASE}/api/bookings/{bid}", headers=_headers(juma["access_token"])).json()
        assert b_now["status"] == "READY_FOR_HANDOVER"
        assert b_now["activated_at"] is None
        assert b_now["original_return_deadline"] is None

        # Blocked before dual signatures
        assert (
            client.patch(
                f"{API_BASE}/api/bookings/{bid}/status",
                headers=_headers(amina["access_token"]),
                json={"status": "ACTIVE", "handover_pin": b_now["handover_pin"]},
            ).status_code
            == 400
        )

        # Both parties sign via OTP
        otp_o = client.post(f"{API_BASE}/api/bookings/{bid}/sign-otp", headers=_headers(amina["access_token"])).json()["demo_otp"]
        assert (
            client.post(
                f"{API_BASE}/api/bookings/{bid}/sign",
                headers=_headers(amina["access_token"]),
                json={"legal_name": "Amina Hassan", "consent_accepted": True, "method": "otp", "otp_code": otp_o},
            ).status_code
            == 200
        )
        otp_r = client.post(f"{API_BASE}/api/bookings/{bid}/sign-otp", headers=_headers(juma["access_token"])).json()["demo_otp"]
        assert (
            client.post(
                f"{API_BASE}/api/bookings/{bid}/sign",
                headers=_headers(juma["access_token"]),
                json={"legal_name": "Juma Mwambene", "consent_accepted": True, "method": "otp", "otp_code": otp_r},
            ).status_code
            == 200
        )

        # Still blocked before handover inspection
        assert (
            client.patch(
                f"{API_BASE}/api/bookings/{bid}/status",
                headers=_headers(amina["access_token"]),
                json={"status": "ACTIVE", "handover_pin": b_now["handover_pin"]},
            ).status_code
            == 400
        )

        # Record handover inspection
        assert (
            client.post(
                f"{API_BASE}/api/bookings/{bid}/inspection",
                headers=_headers(amina["access_token"]),
                json={"phase": "handover", "odometer_km": 42100, "fuel_level": "Full (100%)"},
            ).status_code
            == 200
        )

        # Activate with valid 6-digit PIN -> succeeds & locks authoritative original_return_deadline
        r_act = client.patch(
            f"{API_BASE}/api/bookings/{bid}/status",
            headers=_headers(amina["access_token"]),
            json={"status": "ACTIVE", "handover_pin": b_now["handover_pin"]},
        )
        assert r_act.status_code == 200, r_act.text
        act = r_act.json()
        assert act["status"] == "ACTIVE"
        assert act["activated_at"] is not None
        assert act["original_return_deadline"] is not None

        # Mutual extension preserves original_return_deadline
        r_ext = client.post(
            f"{API_BASE}/api/bookings/{bid}/extend",
            headers=_headers(juma["access_token"]),
            json={"extra_days": 1},
        )
        assert r_ext.status_code == 200
        ext_id = r_ext.json()["extension_history"][-1]["id"]
        assert r_ext.json()["original_return_deadline"] == act["original_return_deadline"]

        r_ext_ok = client.post(
            f"{API_BASE}/api/bookings/{bid}/extensions/{ext_id}/approve",
            headers=_headers(amina["access_token"]),
        )
        assert r_ext_ok.status_code == 200
        assert r_ext_ok.json()["original_return_deadline"] == act["original_return_deadline"]
        assert r_ext_ok.json()["current_return_deadline"] != act["original_return_deadline"]

        # 9. Cash payment workflow end-to-end
        r_cash_b = client.post(
            f"{API_BASE}/api/bookings",
            headers=_headers(juma["access_token"]),
            json={
                "vehicle_id": amina_vehicle["id"],
                "start_date": start,
                "end_date": end,
                "pickup_city": "Dar es Salaam",
                "dropoff_city": "Dar es Salaam",
                "rental_mode": "self_drive",
                "payment_method": "CASH",
            },
        )
        assert r_cash_b.status_code == 201
        cb = r_cash_b.json()
        cbid = cb["id"]
        client.patch(
            f"{API_BASE}/api/bookings/{cbid}/status",
            headers=_headers(amina["access_token"]),
            json={"status": "OWNER_APPROVED"},
        )
        r_cash_conf = client.post(
            f"{API_BASE}/api/payments/bookings/{cbid}/confirm",
            headers=_headers(amina["access_token"]),
            json={"amount_received_tzs": cb["total_amount_tzs"], "notes": "Physical cash counted at handover"},
        )
        assert r_cash_conf.status_code == 200, r_cash_conf.text
        c_pay = r_cash_conf.json()
        assert c_pay["payment_status"] == "OWNER_CONFIRMED"
        assert c_pay["receipt"]["payment_method"] == "CASH"
        assert c_pay["receipt"]["mobile_money_provider"] is None
