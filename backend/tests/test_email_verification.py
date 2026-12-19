from contextlib import asynccontextmanager
import asyncio
import hashlib
import html as html_lib
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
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
from app.services.email_service import (
    email_delivery_ready,
    email_failure_code,
    send_booking_confirmation_email,
    send_driver_registration_email,
    send_email_async,
    send_email_sync,
    send_password_reset_email,
    send_security_notification_email,
    send_vehicle_registration_email,
    send_welcome_email,
)

VERIFY_SUBJECT = "Verify your ROVANTA email address"
WELCOME_SUBJECT = "Welcome to Rovanta · Your Account is Ready"
LINK_RE = re.compile(r"http://localhost:3000/auth/verify-email\?token=([A-Za-z0-9_\-]+)")


def _payload_to_list(payload: dict) -> list[str]:
    to_value = payload.get("to")
    if isinstance(to_value, list):
        return [str(item) for item in to_value]
    if to_value:
        return [str(to_value)]
    return []


class _ResendHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002 - silence test server access logs
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = None

        server: "_LocalResendServer" = self.server  # type: ignore[assignment]
        with server.lock:
            if server.queue:
                status, body, headers = server.queue.pop(0)
            else:
                status, body, headers = 200, {"id": f"email_{len(server.requests) + 1}"}, {}
            record = {
                "path": self.path,
                "authorization": self.headers.get("Authorization", ""),
                "payload": payload,
                "status": status,
                "response_body": body,
            }
            server.requests.append(record)

        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(str(key), str(value))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass


class _LocalResendServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _ResendHandler)
        self.requests: list[dict] = []
        self.queue: list[tuple[int, dict, dict]] = []
        self.lock = threading.Lock()

    @property
    def url(self) -> str:
        host, port = self.server_address[0], self.server_address[1]
        return f"http://{host}:{port}"

    def enqueue(self, status: int, body: dict | None = None, headers: dict | None = None) -> None:
        with self.lock:
            self.queue.append((status, body or {}, headers or {}))

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()
            self.queue.clear()


@pytest.fixture
def resend_server(monkeypatch):
    server = _LocalResendServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(settings, "resend_api_key", "re_test_rovanta_secret_key")
    monkeypatch.setattr(settings, "resend_from_email", "no-reply@rovanta.co.tz")
    monkeypatch.setattr(settings, "resend_from_name", "Rovanta")
    monkeypatch.setattr(settings, "resend_api_base_url", server.url)
    monkeypatch.setattr(settings, "resend_timeout_seconds", 5.0)
    monkeypatch.setattr(settings, "resend_max_attempts", 3)
    monkeypatch.setattr(settings, "resend_retry_base_delay_seconds", 0.0)
    monkeypatch.setattr(settings, "resend_retry_max_delay_seconds", 0.0)
    monkeypatch.setattr(settings, "frontend_url", "http://localhost:3000")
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
    await redis_client.delete(
        ip_key,
        "rovanta:rl:auth:127.0.0.1",
        "rovanta:rl:auth:testclient",
    )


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
            f"rovanta:account-verification:reopened:{uid}",
            f"rovanta:admin-otp-test:{uid}",
            f"rovanta:admin-otp-test-code:{uid}",
            f"rovanta:admin-otp-test-cooldown:{uid}:email",
            f"rovanta:admin-otp-test-cooldown:{uid}:phone",
        )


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


def _delivered_requests(server: _LocalResendServer) -> list[dict]:
    with server.lock:
        records = list(server.requests)
    return [
        record
        for record in records
        if record["status"] in (200, 201) and isinstance(record.get("payload"), dict)
    ]


def _messages_for(server: _LocalResendServer, recipient: str, subject: str) -> list[dict]:
    messages = []
    for record in _delivered_requests(server):
        payload = record["payload"]
        if recipient in _payload_to_list(payload) and subject in str(payload.get("subject", "")):
            messages.append(payload)
    return messages


def _verification_messages(server: _LocalResendServer, recipient: str) -> list[dict]:
    return _messages_for(server, recipient, VERIFY_SUBJECT)


def _extract_token(payload: dict) -> str:
    plain = str(payload.get("text") or "")
    html = str(payload.get("html") or "")
    match = LINK_RE.search(plain) or LINK_RE.search(html)
    assert match is not None, "Verification link missing from email body"
    return match.group(1)


async def _wait_for_message(
    server: _LocalResendServer,
    recipient: str,
    subject: str = VERIFY_SUBJECT,
    count: int = 1,
) -> list[dict]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        messages = _messages_for(server, recipient, subject)
        if len(messages) >= count:
            return messages
        await asyncio.sleep(0.05)
    return _messages_for(server, recipient, subject)


async def _wait_for_verification_message(server: _LocalResendServer, recipient: str, count: int = 1) -> list[dict]:
    return await _wait_for_message(server, recipient, VERIFY_SUBJECT, count)


def _token_row_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def test_registration_generates_unique_hashed_token_and_sends_branded_email(resend_server):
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

            messages = await _wait_for_verification_message(resend_server, email)
            assert len(messages) == 1
            payload = messages[0]
            token = _extract_token(payload)
            assert len(token) >= 48
            html = payload["html"]
            plain = payload["text"]
            assert payload["from"] == "Rovanta <no-reply@rovanta.co.tz>"
            assert payload["to"] == [email]
            assert "/emails" in resend_server.requests[0]["path"]
            assert resend_server.requests[0]["authorization"] == "Bearer re_test_rovanta_secret_key"
            assert "ROVANTA" in html
            assert "Verify My Email" in html
            assert "Account Verification" in html
            assert "http://localhost:3000/logo.jpg" in html
            assert "#C6A15B" in html
            assert f"/auth/verify-email?token={token}" in html
            assert f"/auth/verify-email?token={token}" in plain
            assert "15 minutes" in plain
            assert settings.resend_api_key not in html
            assert settings.resend_api_key not in plain
            assert token not in plain.replace(
                f"http://localhost:3000/auth/verify-email?token={token}", ""
            )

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
            second_messages = await _wait_for_verification_message(resend_server, second_email)
            assert len(second_messages) == 1
            second_token = _extract_token(second_messages[0])
            assert second_token != token

    _run(scenario)


def test_unverified_account_is_blocked_and_email_link_verifies_once(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(resend_server, email)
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

            welcome = await _wait_for_message(resend_server, email, WELCOME_SUBJECT)
            assert len(welcome) == 1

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

    _run(scenario)


def test_expired_token_is_rejected_and_does_not_verify_account(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(resend_server, email)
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


def test_resend_invalidates_old_token_rate_limits_and_new_token_works(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            await _register(client, emails, email)
            first_messages = await _wait_for_verification_message(resend_server, email, count=1)
            token1 = _extract_token(first_messages[0])

            resent = await client.post("/api/auth/resend-verification", json={"email": email})
            assert resent.status_code == 200, resent.text
            resent_body = resent.json()
            assert resent_body["delivery_accepted"] is True
            assert resent_body["verification_method"] == "email_link"

            second_messages = await _wait_for_verification_message(resend_server, email, count=2)
            assert len(second_messages) == 2
            token2 = _extract_token(_verification_messages(resend_server, email)[-1])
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
            await _wait_for_message(resend_server, email, WELCOME_SUBJECT)

    _run(scenario)


def test_missing_resend_configuration_reports_delivery_failure_and_allows_retry(resend_server, monkeypatch):
    async def scenario():
        monkeypatch.setattr(settings, "resend_api_key", "")
        monkeypatch.setattr(settings, "resend_from_email", "")
        assert email_delivery_ready() is False

        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)

            assert challenge["verification_required"] is True
            assert challenge["channel"] == "email"
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "resend_not_configured"
            assert "RESEND_API_KEY" in (challenge["delivery_error"] or "")
            assert "temporarily unavailable" not in challenge["message"].lower()
            assert _verification_messages(resend_server, email) == []
            assert resend_server.requests == []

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

            # Configure working Resend settings and retry with resend.
            monkeypatch.setattr(settings, "resend_api_key", "re_test_rovanta_secret_key")
            monkeypatch.setattr(settings, "resend_from_email", "no-reply@rovanta.co.tz")
            assert email_delivery_ready() is True

            retried = await client.post("/api/auth/resend-verification", json={"email": email})
            assert retried.status_code == 200, retried.text
            retried_body = retried.json()
            assert retried_body["delivery_accepted"] is True
            assert retried_body["delivery_error"] is None

            messages = await _wait_for_verification_message(resend_server, email)
            assert len(messages) == 1
            token = _extract_token(messages[0])
            verified = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert verified.status_code == 200, verified.text
            assert verified.json()["user"]["account_verified"] is True
            await _wait_for_message(resend_server, email, WELCOME_SUBJECT)

    _run(scenario)


def test_resend_retries_transient_failures_and_succeeds(resend_server):
    resend_server.enqueue(500, {"statusCode": 500, "name": "application_error", "message": "temporary"})
    resend_server.enqueue(
        429,
        {"statusCode": 429, "name": "rate_limit_exceeded", "message": "slow down"},
        {"Retry-After": "0"},
    )

    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is True, challenge
            assert challenge["delivery_error_code"] is None
            messages = await _wait_for_verification_message(resend_server, email)
            assert len(messages) == 1
            with resend_server.lock:
                statuses = [
                    request["status"]
                    for request in resend_server.requests
                    if isinstance(request.get("payload"), dict)
                    and email in _payload_to_list(request["payload"])
                ]
            assert statuses == [500, 429, 200]

    _run(scenario)


def test_resend_provider_error_reports_failure_and_retry_succeeds(resend_server):
    for _ in range(3):
        resend_server.enqueue(500, {"statusCode": 500, "name": "application_error", "message": "down"})

    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "resend_delivery_failed"
            assert "could not be delivered" in (challenge["delivery_error"] or "").lower()
            assert _verification_messages(resend_server, email) == []
            with resend_server.lock:
                attempts = [
                    request
                    for request in resend_server.requests
                    if isinstance(request.get("payload"), dict)
                    and email in _payload_to_list(request["payload"])
                ]
            assert len(attempts) == 3
            assert all(request["status"] == 500 for request in attempts)

            retried = await client.post("/api/auth/resend-verification", json={"email": email})
            assert retried.status_code == 200, retried.text
            assert retried.json()["delivery_accepted"] is True

            messages = await _wait_for_verification_message(resend_server, email)
            token = _extract_token(messages[0])
            verified = await client.post(
                "/api/auth/verify-email",
                json={"token": token, "remember_me": False},
            )
            assert verified.status_code == 200, verified.text
            assert verified.json()["user"]["account_verified"] is True
            await _wait_for_message(resend_server, email, WELCOME_SUBJECT)

    _run(scenario)


def test_resend_auth_failure_is_not_retried(resend_server):
    resend_server.enqueue(
        401,
        {"statusCode": 401, "name": "invalid_api_key", "message": "API key is invalid"},
    )

    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "resend_auth_failed"
            assert "credentials" in (challenge["delivery_error"] or "").lower()
            with resend_server.lock:
                attempts = [
                    request
                    for request in resend_server.requests
                    if isinstance(request.get("payload"), dict)
                    and email in _payload_to_list(request["payload"])
                ]
            assert len(attempts) == 1

    _run(scenario)


def test_resend_unverified_domain_403_is_reported_as_domain_error(resend_server):
    resend_server.enqueue(
        403,
        {
            "statusCode": 403,
            "name": "validation_error",
            "message": "The gmail.com domain is not verified. Please, add and verify your domain on https://resend.com/domains",
        },
    )

    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "resend_domain_not_verified"
            assert "not verified" in (challenge["delivery_error"] or "").lower()
            with resend_server.lock:
                attempts = [
                    request
                    for request in resend_server.requests
                    if isinstance(request.get("payload"), dict)
                    and email in _payload_to_list(request["payload"])
                ]
            assert len(attempts) == 1

    _run(scenario)


def test_resend_test_sender_restriction_403_is_reported_separately(resend_server):
    resend_server.enqueue(
        403,
        {
            "statusCode": 403,
            "name": "validation_error",
            "message": "You can only send testing emails to your own email address (owner@example.org). To send emails to other recipients, please verify a domain at resend.com/domains, and change the `from` address to an email using this domain.",
        },
    )

    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            challenge = await _register(client, emails, email)
            assert challenge["delivery_accepted"] is False
            assert challenge["delivery_error_code"] == "resend_test_sender_restricted"
            assert "test sender" in (challenge["delivery_error"] or "").lower()
            with resend_server.lock:
                attempts = [
                    request
                    for request in resend_server.requests
                    if isinstance(request.get("payload"), dict)
                    and email in _payload_to_list(request["payload"])
                ]
            assert len(attempts) == 1

    _run(scenario)


def test_invalid_email_addresses_are_rejected_without_contacting_resend(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            await _clear_register_rate()
            response = await client.post(
                "/api/auth/register",
                json={
                    "full_name": "Invalid Email Tester",
                    "email": "not-an-email",
                    "password": "Password123!",
                    "phone": "+255754881122",
                    "verification_channel": "email",
                    "account_type": "individual",
                    "city": "Dar es Salaam",
                    "preferred_language": "en",
                },
            )
            assert response.status_code == 422, response.text
            assert resend_server.requests == []

        sent, error = send_email_sync(
            to_email="invalid@@example",
            subject="Test",
            headline="Test",
            body_lines=["Test"],
        )
        assert sent is False
        assert error == "Invalid email address"
        assert email_failure_code(error) == "invalid_email_address"
        assert resend_server.requests == []

    _run(scenario)


def test_resend_errors_do_not_log_api_key_codes_or_verification_tokens(resend_server, caplog):
    resend_server.enqueue(
        401,
        {"statusCode": 401, "name": "invalid_api_key", "message": "API key is invalid"},
    )
    fake_link = "http://localhost:3000/auth/verify-email?token=RAWSECRETTOKEN1234567890"
    with caplog.at_level(logging.INFO, logger="rovanta.email"):
        sent, error = send_email_sync(
            to_email=_unique_email(),
            subject="Verify your ROVANTA email address",
            headline="Verify your email address",
            body_lines=["Please verify your email."],
            cta_label="Verify My Email",
            cta_url=fake_link,
            highlight_code="987654",
            details=[("Verification Link", fake_link)],
        )
    assert sent is False
    assert error == "Resend authentication failed"
    logs = "\n".join(record.getMessage() for record in caplog.records)
    assert settings.resend_api_key not in logs
    assert "RAWSECRETTOKEN" not in logs
    assert "987654" not in logs


def test_reusable_branded_templates_send_expected_content_via_resend(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            recipients = [_unique_email() for _ in range(6)]
            emails.extend(recipients)
            reset_recipient, driver_recipient, vehicle_recipient, booking_recipient, security_recipient, welcome_recipient = recipients

            results = [
                await send_password_reset_email(
                    to_email=reset_recipient,
                    full_name="Amina Hassan",
                    code="654321",
                    reset_url="http://localhost:3000/auth?mode=reset&token=reset-token-123",
                ),
                await send_driver_registration_email(
                    to_email=driver_recipient,
                    full_name="Juma Mwita",
                    deadline_label="2026-12-17 10:00 UTC",
                ),
                await send_vehicle_registration_email(
                    to_email=vehicle_recipient,
                    full_name="Neema Motors",
                    vehicle_title="Toyota Land Cruiser Prado",
                    category="SUV",
                    city="Dar es Salaam",
                    daily_rate_tzs=180000,
                    plate_number="T123ABC",
                ),
                await send_booking_confirmation_email(
                    to_email=booking_recipient,
                    full_name="Amina Hassan",
                    booking_ref="RVT-ABC123",
                    vehicle_title="Toyota Land Cruiser Prado",
                    dates="2026-12-20 to 2026-12-23",
                    route="Dar es Salaam → Arusha",
                    total=750000,
                    payment_method="M-Pesa",
                ),
                await send_security_notification_email(
                    to_email=security_recipient,
                    full_name="Amina Hassan",
                    subject="Security Notice · Your Rovanta Email Address Was Updated",
                    headline="Account Email Address Updated",
                    details=[("Previous Email", "old@rovanta.co.tz"), ("New Email", security_recipient)],
                ),
                await send_welcome_email(
                    to_email=welcome_recipient,
                    full_name="Amina Hassan",
                ),
            ]
            assert all(ok for ok, _error in results), results

            reset_msg = _messages_for(resend_server, reset_recipient, "Rovanta Password Reset Code: 654321")[0]
            assert "654321" in reset_msg["html"]
            assert "Create New Password" in reset_msg["html"]
            assert "http://localhost:3000/auth?mode=reset&token=reset-token-123" in reset_msg["text"]

            driver_msg = _messages_for(resend_server, driver_recipient, "Pro Driver Account Activated")[0]
            assert "2026-12-17 10:00 UTC" in driver_msg["text"]
            assert "Submit Driving Licence & KYC" in html_lib.unescape(driver_msg["html"])

            vehicle_msg = _messages_for(resend_server, vehicle_recipient, "Vehicle Registered · Toyota Land Cruiser Prado")[0]
            assert "SUV" in vehicle_msg["text"]
            assert "TZS 180,000" in vehicle_msg["text"]
            assert "T123ABC" in vehicle_msg["text"]
            assert "Manage Vehicle in Owner Studio" in vehicle_msg["html"]

            booking_msg = _messages_for(resend_server, booking_recipient, "Booking Confirmation · RVT-ABC123")[0]
            assert "TZS 750,000" in booking_msg["text"]
            assert "Dar es Salaam → Arusha" in booking_msg["text"]
            assert "M-Pesa" in booking_msg["text"]
            assert "View Booking & Payment Details" in html_lib.unescape(booking_msg["html"])

            security_msg = _messages_for(resend_server, security_recipient, "Email Address Was Updated")[0]
            assert "Account Email Address Updated" in security_msg["html"]
            assert "old@rovanta.co.tz" in security_msg["text"]

            welcome_msg = _messages_for(resend_server, welcome_recipient, WELCOME_SUBJECT)[0]
            assert "Welcome to ROVANTA, Amina Hassan!" in welcome_msg["html"]

            for payload in (reset_msg, driver_msg, vehicle_msg, booking_msg, security_msg, welcome_msg):
                assert "http://localhost:3000/logo.jpg" in payload["html"]
                assert "#C6A15B" in payload["html"]
                assert payload["from"] == "Rovanta <no-reply@rovanta.co.tz>"

    _run(scenario)


def test_admin_can_read_active_otp_codes_from_latest_logs_and_user_status(resend_server):
    async def scenario():
        async with _api_client() as (client, emails):
            email = _unique_email()
            admin_email = _unique_email()
            await _register(client, emails, email)
            messages = await _wait_for_verification_message(resend_server, email)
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
            email_status_res = await client.get("/api/admin/email/status", headers=headers)
            assert email_status_res.status_code == 200, email_status_res.text
            email_status = email_status_res.json()["email"]
            assert email_status["provider"] == "resend"
            assert email_status["ready"] is True
            assert email_status["host"] == "api.resend.com"
            assert email_status["port"] == 443
            assert email_status["from"] == "Rovanta <no-reply@rovanta.co.tz>"
            assert email_status["frontend_url"] == "http://localhost:3000"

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
            assert account_row["status"] == "accepted"
            assert account_row["failure_code"] is None

            test_res = await client.post(
                "/api/admin/otp/test",
                headers=headers,
                json={"channel": "email", "destination": email},
            )
            assert test_res.status_code == 200, test_res.text
            test_code = test_res.json()["code"]
            assert test_code and re.fullmatch(r"\d{6}", test_code)
            test_messages = await _wait_for_message(resend_server, email, "ROVANTA test OTP code")
            assert len(test_messages) == 1
            assert test_code in test_messages[0]["text"]

            logs_after = (await client.get("/api/admin/email/deliveries?limit=20", headers=headers)).json()
            assert any(
                r["purpose"] == "admin_test" and r["otp_code"] == test_code for r in logs_after
            )

            verified = await client.post(
                "/api/auth/verify-email", json={"token": token, "remember_me": False}
            )
            assert verified.status_code == 200, verified.text
            await _wait_for_message(resend_server, email, WELCOME_SUBJECT)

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
