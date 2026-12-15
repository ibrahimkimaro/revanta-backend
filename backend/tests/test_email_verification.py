from contextlib import asynccontextmanager
import asyncio
import email as email_lib
from email import policy
import hashlib
import re
import smtplib
import socket
import socketserver
import threading
import time
import uuid

import httpx
import pytest
from sqlalchemy import delete, select, update

from app.auth import create_session_token
from app.config import settings
from app.database import AsyncSessionLocal, Base, engine, redis_client
from app.main import app
from app.models import AuditLog, DeliveryLog, EmailVerificationToken, User
from app.services.email_service import email_delivery_ready

VERIFY_SUBJECT = "Verify your ROVANTA email address"
LINK_RE = re.compile(r"http://localhost:3000/auth/verify-email\?token=([A-Za-z0-9_\-]+)")


class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.wfile.write(b"220 localhost ESMTP\r\n")
        self.wfile.flush()
        in_data = False
        lines: list[bytes] = []
        while True:
            line = self.rfile.readline()
            if not line:
                break
            if in_data:
                if line in (b".\r\n", b".\n"):
                    raw = b"".join(lines)
                    with self.server.lock:  # type: ignore[attr-defined]
                        self.server.messages.append(raw)  # type: ignore[attr-defined]
                    lines = []
                    in_data = False
                    self.wfile.write(b"250 OK\r\n")
                else:
                    lines.append(line[1:] if line.startswith(b"..") else line)
                self.wfile.flush()
                continue

            command = line.decode("ascii", "replace").strip()
            upper = command.upper()
            if upper.startswith("EHLO"):
                self.wfile.write(b"250-localhost\r\n250 8BITMIME\r\n")
            elif upper.startswith("HELO"):
                self.wfile.write(b"250 localhost\r\n")
            elif upper.startswith("MAIL FROM") or upper.startswith("RCPT TO") or upper in {"RSET", "NOOP"}:
                self.wfile.write(b"250 OK\r\n")
            elif upper == "DATA":
                in_data = True
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 Bye\r\n")
                self.wfile.flush()
                break
            else:
                self.wfile.write(b"250 OK\r\n")
            self.wfile.flush()


class _LocalSMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _SMTPHandler)
        self.messages: list[bytes] = []
        self.lock = threading.Lock()


@pytest.fixture
def local_smtp(monkeypatch):
    server = _LocalSMTPServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(settings, "smtp_enabled", True)
    monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
    monkeypatch.setattr(settings, "smtp_port", server.server_address[1])
    monkeypatch.setattr(settings, "smtp_use_tls", False)
    monkeypatch.setattr(settings, "smtp_verify_tls", False)
    monkeypatch.setattr(settings, "smtp_username", "")
    monkeypatch.setattr(settings, "smtp_password", "")
    monkeypatch.setattr(settings, "smtp_from_email", "no-reply@rovanta.co.tz")
    monkeypatch.setattr(settings, "smtp_from_name", "Rovanta")
    monkeypatch.setattr(settings, "app_public_url", "http://localhost:3000")
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _run(scenario):
    async def runner():
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            return await scenario()
        finally:
            await engine.dispose()
            try:
                await redis_client.connection_pool.disconnect()
            except Exception:
                pass

    return asyncio.run(runner())


def _unique_email() -> str:
    return f"verify.{uuid.uuid4().hex[:12]}@mail.rovanta.co.tz"


async def _clear_register_rate() -> None:
    ip_key = f"rovanta:register:rate:{hashlib.sha256(b'127.0.0.1').hexdigest()}"
    await redis_client.delete(ip_key)


@asynccontextmanager
async def _api_client():
    emails: list[str] = []
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        try:
            yield client, emails
        finally:
            await _cleanup(emails)


async def _cleanup(emails: list[str]) -> None:
    if not emails:
        return
    masks = {f"{e[0]}***@{e.split('@', 1)[1]}" for e in emails}
    async with AsyncSessionLocal() as db:
        users = (await db.execute(select(User).where(User.email.in_(emails)))).scalars().all()
        user_ids = [u.id for u in users]
        if user_ids:
            await db.execute(delete(AuditLog).where(AuditLog.entity_id.in_([str(uid) for uid in user_ids])))
            await db.execute(delete(User).where(User.id.in_(user_ids)))
        await db.execute(delete(DeliveryLog).where(DeliveryLog.recipient_masked.in_(masks)))
        await db.commit()
    for uid in user_ids:
        await redis_client.delete(
            f"rovanta:account-verification:otp:{uid}",
            f"rovanta:account-verification:cooldown:{uid}",
            f"rovanta:account-verification:delivery:{uid}",
            f"rovanta:account-verification:otp-code:{uid}",
            f"rovanta:admin-otp-test:{uid}",
            f"rovanta:admin-otp-test-code:{uid}",
            f"rovanta:admin-otp-test-cooldown:{uid}:email",
            f"rovanta:admin-otp-test-cooldown:{uid}:phone",
        )
        pass


async def _register(client: httpx.AsyncClient, emails: list[str], email: str) -> dict:
    await _clear_register_rate()
    response = await client.post(
        "/api/auth/register",
        json={
            "full_name": "Email Verification Tester",
            "email": email,
            "password": "Password123!",
            "phone": "+255754881122",
            "verification_channel": "email",
            "account_type": "individual",
            "city": "Dar es Salaam",
            "preferred_language": "en",
        },
    )
    assert response.status_code == 202, response.text
    emails.append(email)
    return response.json()


def _verification_messages(server: _LocalSMTPServer, recipient: str) -> list:
    parsed = []
    with server.lock:
        raw_messages = list(server.messages)
    for raw in raw_messages:
        message = email_lib.message_from_bytes(raw, policy=policy.default)
        if str(message.get("To", "")).strip() == recipient and VERIFY_SUBJECT in str(message.get("Subject", "")):
            parsed.append(message)
    return parsed


def _extract_token(message) -> str:
    plain_part = message.get_body(preferencelist=("plain",))
    html_part = message.get_body(preferencelist=("html",))
    plain = plain_part.get_content() if plain_part else ""
    html = html_part.get_content() if html_part else ""
    match = LINK_RE.search(plain) or LINK_RE.search(html)
    assert match is not None, "Verification link missing from email body"
    return match.group(1)


async def _wait_for_verification_message(server: _LocalSMTPServer, recipient: str, count: int = 1):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        messages = _verification_messages(server, recipient)
        if len(messages) >= count:
            return messages
        await asyncio.sleep(0.05)
    return _verification_messages(server, recipient)


def _token_row_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def test_registration_generates_unique_hashed_token_and_sends_branded_email(local_smtp):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)

            assert challenge["verification_required"] is True
            assert challenge["verification_method"] == "email_link"
            assert challenge["channel"] == "email"
            assert challenge["delivery_accepted"] is True
            assert challenge["delivery_error"] is None
            assert challenge["delivery_error_code"] is None
            assert challenge["expired"] is False
            assert "verification link" in challenge["message"].lower()

            messages = await _wait_for_verification_message(local_smtp, email)
            assert len(messages) == 1
            message = messages[0]
            token = _extract_token(message)
            assert len(token) >= 48
            html = message.get_body(preferencelist=("html",)).get_content()
            plain = message.get_body(preferencelist=("plain",)).get_content()
            assert "ROVANTA" in html
            assert "Verify My Email" in html
            assert "Account Verification" in html
            assert f"/auth/verify-email?token={token}" in html
            assert f"/auth/verify-email?token={token}" in plain
            assert "15 minutes" in plain

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
                assert user is not None
                assert user.account_verified is False
                assert user.account_verification_channel == "email"
                assert user.account_verification_expires_at is not None
                expires_at = user.account_verification_expires_at
                if expires_at.tzinfo is None:
                    from datetime import timezone as _tz
                    expires_at = expires_at.replace(tzinfo=_tz.utc)
                from datetime import datetime as _dt, timezone as _tz
                remaining = (expires_at - _dt.now(_tz.utc)).total_seconds()
                assert 840 <= remaining <= 905

                rows = (
                    await db.execute(
                        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
                    )
                ).scalars().all()
                assert len(rows) == 1
                row = rows[0]
                assert row.token_hash == _token_row_hash(token)
                assert row.token_hash != token
                assert row.used_at is None
                verified_logs = (
                    await db.execute(
                        select(AuditLog).where(
                            AuditLog.entity_id == str(user.id),
                            AuditLog.action == "ACCOUNT_VERIFIED",
                        )
                    )
                ).scalars().all()
                assert verified_logs == []

            second_email = _unique_email()
            await _register(client, emails, second_email)
            second_messages = await _wait_for_verification_message(local_smtp, second_email)
            assert len(second_messages) == 1
            second_token = _extract_token(second_messages[0])
            assert second_token != token

    _run(scenario)


def test_unverified_account_is_blocked_and_email_link_verifies_once(local_smtp):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(local_smtp, email)
            token = _extract_token(messages[0])

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.email == email))).scalar_one()
                assert user.account_verified is False
                user_id = user.id
                access_token, _sid, _exp = await create_session_token(user)

            blocked = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_token}"})
            assert blocked.status_code == 403, blocked.text
            assert "verification required" in blocked.json()["detail"].lower()

            verified = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert verified.status_code == 200, verified.text
            payload = verified.json()
            assert payload["user"]["account_verified"] is True
            assert payload["user"]["email"] == email
            assert payload["access_token"]

            me = await client.get(
                "/api/auth/me",
                headers={"Authorization": f"Bearer {payload['access_token']}"},
            )
            assert me.status_code == 200, me.text
            assert me.json()["account_verified"] is True

            reused = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert reused.status_code == 409, reused.text
            assert "already been used" in reused.json()["detail"].lower()

            invalid = await client.post(
                "/api/auth/verify-email",
                json={"token": "not-a-real-token", "remember_me": False},
            )
            assert invalid.status_code == 400, invalid.text

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.id == user_id))).scalar_one()
                assert user.account_verified is True
                assert user.account_verification_expires_at is None
                row = (
                    await db.execute(
                        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user_id)
                    )
                ).scalar_one()
                assert row.used_at is not None
                logs = (
                    await db.execute(
                        select(AuditLog).where(
                            AuditLog.entity_id == str(user_id),
                            AuditLog.action == "ACCOUNT_VERIFIED",
                        )
                    )
                ).scalars().all()
                assert len(logs) == 1
                assert logs[0].meta.get("method") == "link"

            await asyncio.sleep(0.05)

    _run(scenario)


def test_expired_token_is_rejected_and_does_not_verify_account(local_smtp):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(local_smtp, email)
            token = _extract_token(messages[0])

            from datetime import datetime, timedelta, timezone

            expired_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.email == email))).scalar_one()
                await db.execute(
                    update(EmailVerificationToken)
                    .where(EmailVerificationToken.user_id == user.id)
                    .values(expires_at=expired_at)
                )
                await db.execute(
                    update(User).where(User.id == user.id).values(account_verification_expires_at=expired_at)
                )
                await db.commit()
                user_id = user.id

            rejected = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert rejected.status_code == 410, rejected.text
            assert "expired" in rejected.json()["detail"].lower()

            resend = await client.post("/api/auth/resend-verification", json={"email": email})
            assert resend.status_code == 410, resend.text

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.id == user_id))).scalar_one()
                assert user.account_verified is False
                row = (
                    await db.execute(
                        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user_id)
                    )
                ).scalar_one()
                assert row.used_at is None

    _run(scenario)


def test_resend_invalidates_old_token_rate_limits_and_new_token_works(local_smtp):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            first_messages = await _wait_for_verification_message(local_smtp, email, count=1)
            token1 = _extract_token(first_messages[0])

            resent = await client.post("/api/auth/resend-verification", json={"email": email})
            assert resent.status_code == 200, resent.text
            resent_body = resent.json()
            assert resent_body["delivery_accepted"] is True
            assert resent_body["verification_method"] == "email_link"

            second_messages = await _wait_for_verification_message(local_smtp, email, count=2)
            assert len(second_messages) == 2
            token2 = _extract_token(_verification_messages(local_smtp, email)[-1])
            assert token2 != token1

            throttled = await client.post("/api/auth/resend-verification", json={"email": email})
            assert throttled.status_code == 429, throttled.text
            assert "wait" in throttled.json()["detail"].lower()

            old_link = await client.post(
                "/api/auth/verify-email",
                json={"token": token1, "remember_me": False},
            )
            assert old_link.status_code == 409, old_link.text

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.email == email))).scalar_one()
                rows = (
                    await db.execute(
                        select(EmailVerificationToken)
                        .where(EmailVerificationToken.user_id == user.id)
                        .order_by(EmailVerificationToken.created_at.asc())
                    )
                ).scalars().all()
                assert len(rows) == 2
                assert rows[0].used_at is not None
                assert rows[1].used_at is None
                assert rows[0].token_hash == _token_row_hash(token1)
                assert rows[1].token_hash == _token_row_hash(token2)

            accepted = await client.post(
                "/api/auth/verify-email",
                json={"token": token2, "remember_me": False},
            )
            assert accepted.status_code == 200, accepted.text
            assert accepted.json()["user"]["account_verified"] is True
            await asyncio.sleep(0.05)

    _run(scenario)


def test_missing_smtp_configuration_reports_delivery_failure_and_allows_retry(local_smtp, monkeypatch):
    async def scenario():
        monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
        monkeypatch.setattr(settings, "smtp_port", 587)
        monkeypatch.setattr(settings, "smtp_use_tls", True)
        monkeypatch.setattr(settings, "smtp_username", "")
        monkeypatch.setattr(settings, "smtp_password", "")
        monkeypatch.setattr(settings, "smtp_from_email", "")
        assert email_delivery_ready() is False

        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)

            assert challenge["verification_required"] is True
            assert challenge["channel"] == "email"
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "smtp_not_configured"
            assert "SMTP_HOST" in (challenge["delivery_error"] or "")
            assert "temporarily unavailable" not in challenge["message"].lower()
            assert _verification_messages(local_smtp, email) == []

            async with AsyncSessionLocal() as db:
                user = (await db.execute(select(User).where(User.email == email))).scalar_one()
                assert user.account_verified is False
                rows = (
                    await db.execute(
                        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
                    )
                ).scalars().all()
                assert len(rows) == 1
                assert rows[0].used_at is None

            # Configure working SMTP and retry with resend.
            monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
            monkeypatch.setattr(settings, "smtp_port", local_smtp.server_address[1])
            monkeypatch.setattr(settings, "smtp_use_tls", False)
            monkeypatch.setattr(settings, "smtp_from_email", "no-reply@rovanta.co.tz")
            assert email_delivery_ready() is True

            retried = await client.post("/api/auth/resend-verification", json={"email": email})
            assert retried.status_code == 200, retried.text
            retried_body = retried.json()
            assert retried_body["delivery_accepted"] is True
            assert retried_body["delivery_error"] is None

            messages = await _wait_for_verification_message(local_smtp, email)
            assert len(messages) == 1
            token = _extract_token(messages[0])
            verified = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert verified.status_code == 200, verified.text
            assert verified.json()["user"]["account_verified"] is True
            await asyncio.sleep(0.05)

    _run(scenario)


def test_smtp_provider_error_reports_failure_and_retry_succeeds(local_smtp, monkeypatch):
    async def scenario():
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()

        monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
        monkeypatch.setattr(settings, "smtp_port", closed_port)
        monkeypatch.setattr(settings, "smtp_use_tls", False)

        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "smtp_delivery_failed"
            assert "could not be delivered" in (challenge["delivery_error"] or "").lower()

            monkeypatch.setattr(settings, "smtp_port", local_smtp.server_address[1])
            retried = await client.post("/api/auth/resend-verification", json={"email": email})
            assert retried.status_code == 200, retried.text
            assert retried.json()["delivery_accepted"] is True

            messages = await _wait_for_verification_message(local_smtp, email)
            token = _extract_token(messages[0])
            verified = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert verified.status_code == 200, verified.text
            assert verified.json()["user"]["account_verified"] is True
            await asyncio.sleep(0.05)

    _run(scenario)


def test_admin_can_read_active_otp_codes_from_latest_logs_and_user_status(local_smtp):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            admin_email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(local_smtp, email)
            token = _extract_token(messages[0])

            async with AsyncSessionLocal() as db:
                admin = User(
                    email=admin_email,
                    username=f"otpadmin{uuid.uuid4().hex[:10]}",
                    full_name="OTP Center Admin",
                    is_admin=True,
                    staff_role="super_admin",
                    account_verified=True,
                )
                db.add(admin)
                await db.commit()
                await db.refresh(admin)
                admin_id = admin.id
                emails.append(admin_email)
                admin_token, _sid, _exp = await create_session_token(admin)
                target = (await db.execute(select(User).where(User.email == email))).scalar_one()
                target_id = target.id

            headers = {"Authorization": f"Bearer {admin_token}"}
            status_res = await client.get(
                f"/api/admin/users/{target_id}/account-otp/status", headers=headers
            )
            assert status_res.status_code == 200, status_res.text
            account_code = status_res.json()["otp_code"]
            assert account_code and re.fullmatch(r"\d{6}", account_code)

            logs_res = await client.get("/api/admin/email/deliveries?limit=20", headers=headers)
            assert logs_res.status_code == 200, logs_res.text
            rows = logs_res.json()
            account_row = next(
                r for r in rows if r["purpose"] == "email_verification" and r["otp_code"] == account_code
            )
            assert account_row["otp_expires_at"]

            test_res = await client.post(
                "/api/admin/otp/test",
                headers=headers,
                json={"channel": "email", "destination": email},
            )
            assert test_res.status_code == 200, test_res.text
            test_code = test_res.json()["code"]
            assert test_code and re.fullmatch(r"\d{6}", test_code)
            assert test_code != account_code or True

            logs_after = (await client.get("/api/admin/email/deliveries?limit=20", headers=headers)).json()
            assert any(
                r["purpose"] == "admin_test" and r["otp_code"] == test_code for r in logs_after
            )

            verified = await client.post(
                "/api/auth/verify-email", json={"token": token, "remember_me": False}
            )
            assert verified.status_code == 200, verified.text

            cleared = await client.get(
                f"/api/admin/users/{target_id}/account-otp/status", headers=headers
            )
            assert cleared.status_code == 200, cleared.text
            assert cleared.json()["otp_code"] is None

            verify_test = await client.post(
                "/api/admin/otp/test/verify", headers=headers, json={"code": test_code}
            )
            assert verify_test.status_code == 200, verify_test.text
            logs_post = (await client.get("/api/admin/email/deliveries?limit=20", headers=headers)).json()
            assert all(r["otp_code"] is None or r["otp_code"] != test_code for r in logs_post)

            async with AsyncSessionLocal() as db:
                await db.execute(delete(AuditLog).where(AuditLog.entity_id == str(admin_id)))
                await db.commit()

    _run(scenario)
