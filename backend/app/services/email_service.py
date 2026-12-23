from __future__ import annotations

import asyncio
import html
import logging
import re
import time
from email.utils import formataddr
from typing import Any

import httpx

from app.config import settings
from app.services.delivery_audit import record_delivery

logger = logging.getLogger("rovanta.email")

SYNTHETIC_DEMO_DOMAINS = ("@rovanta.tz", "@example.com", "@test.local")
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ALLOWED_PURPOSES = {
    "otp",
    "transactional",
    "email_verification",
    "admin_test",
    "password_reset",
    "security",
    "driver_registration",
    "vehicle_registration",
    "booking_confirmation",
}


def _is_valid_email_format(email: str | None) -> bool:
    if not email:
        return False
    value = email.strip()
    if not value or "\r" in value or "\n" in value or len(value) > 320:
        return False
    return bool(_EMAIL_PATTERN.match(value))


def _is_synthetic_email(email: str) -> bool:
    low = email.strip().lower()
    return any(low.endswith(dom) for dom in SYNTHETIC_DEMO_DOMAINS)


def is_deliverable_email(email: str | None) -> bool:
    if not _is_valid_email_format(email):
        return False
    return not _is_synthetic_email(str(email))


def _sender_address() -> str | None:
    from_email = (settings.resend_from_email or "").strip()
    if not _is_valid_email_format(from_email):
        return None
    from_name = (settings.resend_from_name or "MyRydeLink").strip()
    return formataddr((from_name, from_email)) if from_name else from_email


def email_delivery_ready() -> bool:
    return bool((settings.resend_api_key or "").strip() and _sender_address())


def email_delivery_from() -> str | None:
    return _sender_address()


def email_failure_code(error: str | None) -> str | None:
    if not error:
        return None
    mapping = {
        "RESEND_API_KEY and RESEND_FROM_EMAIL not configured": "resend_not_configured",
        "Resend authentication failed": "resend_auth_failed",
        "Resend domain not verified": "resend_domain_not_verified",
        "Resend test sender restricted": "resend_test_sender_restricted",
        "Resend rate limit exceeded": "resend_rate_limited",
        "Resend rejected recipient": "invalid_email_address",
        "Resend rejected request": "resend_rejected",
        "Resend delivery failed": "resend_delivery_failed",
        "Invalid email address": "invalid_email_address",
        "Synthetic demo email skipped": "synthetic_recipient_skipped",
        # Legacy SMTP codes/strings retained so older delivery logs still translate cleanly.
        "SMTP disabled": "resend_not_configured",
        "SMTP credentials not configured": "resend_not_configured",
        "smtp_disabled": "resend_not_configured",
        "smtp_not_configured": "resend_not_configured",
        "smtp_delivery_failed": "resend_delivery_failed",
    }
    if error in mapping:
        return mapping[error]
    if error in {
        "resend_not_configured",
        "resend_auth_failed",
        "resend_domain_not_verified",
        "resend_test_sender_restricted",
        "resend_rate_limited",
        "resend_rejected",
        "resend_delivery_failed",
        "invalid_email_address",
        "synthetic_recipient_skipped",
    }:
        return error
    return "resend_delivery_failed"


_failure_code = email_failure_code


def _format_tzs(value: int | float | str) -> str:
    if isinstance(value, (int, float)):
        return f"TZS {value:,.0f}"
    return str(value)


def _build_html_email(
    headline: str,
    body_lines: list[str],
    badge: str | None = None,
    highlight_code: str | None = None,
    highlight_label: str | None = None,
    details: list[tuple[str, str]] | None = None,
    cta_label: str | None = None,
    cta_url: str | None = None,
    footer_note: str | None = None,
) -> str:
    frontend = settings.frontend_base_url
    logo_url = f"{frontend}/logo.jpg"
    logo_img = (
        f'<img src="{html.escape(logo_url, quote=True)}" width="40" height="40" alt="MyRydeLink logo" '
        'style="display:inline-block;vertical-align:middle;width:40px;height:40px;border-radius:10px;'
        'border:1px solid #2b2b2b;background:#ffffff;object-fit:contain;" />'
    )

    badge_html = (
        '<span style="display:inline-block;padding:5px 11px;border-radius:999px;background:#1c1a16;'
        'border:1px solid #3a3323;color:#E8CD98;font-size:10px;font-weight:700;letter-spacing:0.1em;'
        'text-transform:uppercase;white-space:nowrap;">'
        f"{html.escape(badge)}</span>"
        if badge
        else ""
    )

    code_html = ""
    if highlight_code:
        lbl = html.escape(highlight_label or "Verification Code")
        code_html = f"""
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;margin:22px 0;">
          <tr>
            <td style="padding:18px 16px;border-radius:16px;background:#FBF7EF;border:1px dashed #D8BE8A;text-align:center;">
              <div style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.14em;color:#8A6D2F;">{lbl}</div>
              <div style="margin-top:8px;font-family:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;font-size:30px;line-height:1.2;font-weight:800;letter-spacing:0.22em;color:#0A0A0A;">{html.escape(highlight_code)}</div>
            </td>
          </tr>
        </table>
        """

    paragraphs_html = "".join(
        f'<p style="margin:0 0 14px 0;font-size:15px;line-height:1.65;color:#27272A;">{html.escape(line)}</p>'
        for line in body_lines
    )

    details_html = ""
    if details:
        rows = "".join(
            '<tr class="rv-detail-row">'
            f'<td class="rv-detail-key" style="padding:10px 12px 10px 0;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:#8A6D2F;border-bottom:1px solid #F0EDE6;vertical-align:top;width:38%;">{html.escape(k)}</td>'
            f'<td class="rv-detail-value" style="padding:10px 0;font-size:13px;font-weight:600;color:#0A0A0A;text-align:right;border-bottom:1px solid #F0EDE6;vertical-align:top;word-break:break-word;">{html.escape(v)}</td>'
            "</tr>"
            for k, v in details
        )
        details_html = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'class="rv-detail" style="width:100%;border-collapse:collapse;margin:18px 0 6px 0;">{rows}</table>'
        )

    cta_html = ""
    if cta_label and cta_url:
        escaped_url = html.escape(cta_url, quote=True)
        cta_html = f"""
        <div class="rv-cta" style="margin:24px 0 6px 0;">
          <a href="{escaped_url}" target="_blank" rel="noopener noreferrer"
             style="display:inline-block;padding:13px 26px;border-radius:999px;background:#0A0A0A;color:#FFFFFF;border-bottom:3px solid #C6A15B;font-size:13px;font-weight:700;letter-spacing:0.02em;text-decoration:none;">
            {html.escape(cta_label)}
          </a>
        </div>
        <p style="margin:14px 0 0 0;font-size:11px;line-height:1.6;color:#78716C;word-break:break-all;">
          Button not working? Copy this link into your browser:<br />
          <a href="{escaped_url}" target="_blank" rel="noopener noreferrer" style="color:#8A6D2F;text-decoration:underline;">{html.escape(cta_url)}</a>
        </p>
        """

    note = html.escape(
        footer_note
        or "MyRydeLink Mobility Tanzania · Automated notification. Do not reply with passwords, PINs, or OTPs."
    )
    frontend_host = html.escape(frontend.replace("https://", "").replace("http://", ""))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light only" />
  <title>{html.escape(headline)}</title>
  <style>
    @media only screen and (max-width: 620px) {{
      .rv-shell {{ padding: 12px 8px !important; }}
      .rv-card {{ border-radius: 16px !important; }}
      .rv-px {{ padding-left: 20px !important; padding-right: 20px !important; }}
      .rv-headline {{ font-size: 22px !important; line-height: 1.25 !important; }}
      .rv-cta a {{ display: block !important; text-align: center !important; }}
      .rv-detail-key, .rv-detail-value {{ display: block !important; width: 100% !important; text-align: left !important; border-bottom: none !important; padding: 3px 0 !important; }}
      .rv-detail-row td.rv-detail-value {{ padding-bottom: 10px !important; border-bottom: 1px solid #F0EDE6 !important; }}
    }}
  </style>
</head>
<body style="margin:0;padding:0;background-color:#F4F2ED;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;-webkit-text-size-adjust:100%;">
  <div class="rv-shell" style="padding:28px 14px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
      <tr>
        <td align="center">
          <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" class="rv-card"
                 style="width:100%;max-width:600px;border-collapse:separate;background-color:#FFFFFF;border:1px solid #E7E2D8;border-radius:20px;overflow:hidden;">
            <tr>
              <td style="height:4px;background-color:#C6A15B;font-size:0;line-height:0;">&nbsp;</td>
            </tr>
            <tr>
              <td class="rv-px" style="background-color:#0A0A0A;padding:24px 32px 28px 32px;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
                  <tr>
                    <td style="vertical-align:middle;">
                      {logo_img}
                      <span style="display:inline-block;vertical-align:middle;margin-left:10px;font-size:19px;font-weight:800;letter-spacing:0.08em;color:#FFFFFF;">MyRydeLink</span>
                    </td>
                    <td style="text-align:right;vertical-align:middle;">{badge_html}</td>
                  </tr>
                </table>
                <h1 class="rv-headline" style="margin:22px 0 0 0;font-size:26px;line-height:1.25;font-weight:700;letter-spacing:-0.02em;color:#FFFFFF;">{html.escape(headline)}</h1>
                <div style="height:3px;width:44px;background-color:#C6A15B;border-radius:2px;margin-top:16px;">&nbsp;</div>
              </td>
            </tr>
            <tr>
              <td class="rv-px" style="padding:28px 32px 8px 32px;">
                {paragraphs_html}
                {code_html}
                {details_html}
                {cta_html}
              </td>
            </tr>
            <tr>
              <td class="rv-px" style="padding:4px 32px 26px 32px;">
                <p style="margin:16px 0 0 0;font-size:12px;line-height:1.6;color:#78716C;">
                  Need help? Contact <a href="{html.escape(frontend, quote=True)}/support" target="_blank" rel="noopener noreferrer" style="color:#0A0A0A;text-decoration:underline;">MyRydeLink Support</a>.
                </p>
              </td>
            </tr>
            <tr>
              <td class="rv-px" style="background-color:#FAF8F3;border-top:1px solid #ECE7DC;padding:18px 32px 20px 32px;">
                <p style="margin:0;font-size:11px;line-height:1.65;color:#78716C;">{note}</p>
                <p style="margin:8px 0 0 0;font-size:11px;line-height:1.65;color:#A8A29E;">
                  MyRydeLink Mobility Tanzania ·
                  <a href="{html.escape(frontend, quote=True)}" target="_blank" rel="noopener noreferrer" style="color:#8A6D2F;text-decoration:none;">{frontend_host}</a>
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </div>
</body>
</html>"""


def _build_plain_email(
    headline: str,
    body_lines: list[str],
    highlight_code: str | None = None,
    highlight_label: str | None = None,
    details: list[tuple[str, str]] | None = None,
    cta_label: str | None = None,
    cta_url: str | None = None,
    footer_note: str | None = None,
) -> str:
    plain_parts = [headline, "", *body_lines]
    if highlight_code:
        plain_parts.extend(["", f"{highlight_label or 'Verification Code'}: {highlight_code}"])
    if details:
        plain_parts.append("")
        plain_parts.extend([f"- {k}: {v}" for k, v in details])
    if cta_label and cta_url:
        plain_parts.extend(["", f"{cta_label}: {cta_url}"])
    if footer_note:
        plain_parts.extend(["", footer_note])
    return "\n".join(plain_parts)


def _retry_delay(attempt: int, base_delay: float, max_delay: float, retry_after: float | None) -> float:
    if retry_after is not None:
        return max(0.0, min(max_delay, retry_after))
    return max(0.0, min(max_delay, base_delay * (2 ** max(0, attempt - 1))))


def _classify_resend_response(response: httpx.Response) -> tuple[str, bool, float | None]:
    status_code = response.status_code
    retry_after: float | None = None
    raw_retry_after = response.headers.get("Retry-After")
    if raw_retry_after:
        try:
            retry_after = float(raw_retry_after)
        except ValueError:
            retry_after = None

    try:
        data = response.json()
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    name = str(data.get("name") or "").lower()
    message = " ".join(str(data.get("message") or "").lower().split())

    response_text = " ".join(text for text in (name, message) if text)

    # Resend returns 403 for non-auth causes too (unverified sender domain, test-sender restrictions).
    if (
        status_code == 401
        or name in {"missing_api_key", "invalid_api_key", "restricted_api_key"}
        or (
            status_code == 403
            and any(token in response_text for token in ("api key", "unauthorized", "authentication", "permission"))
        )
    ):
        return "Resend authentication failed", False, None
    if status_code == 429 or name == "rate_limit_exceeded":
        return "Resend rate limit exceeded", True, retry_after
    if status_code in (400, 403, 422) or name in {"validation_error", "invalid_from_address", "invalid_from_domain"}:
        if any(
            token in response_text
            for token in ("only send testing emails", "own email address", "testing emails to your own")
        ):
            return "Resend test sender restricted", False, None
        if any(
            token in response_text
            for token in (
                "domain is not verified",
                "domain not verified",
                "verify your domain",
                "verify a domain",
                "verify your sending domain",
            )
        ):
            return "Resend domain not verified", False, None
        if any(token in response_text for token in ("`to`", " to ", "recipient", "email address")) and any(
            word in response_text for word in ("invalid", "not valid", "missing", "required", "not allowed")
        ):
            return "Resend rejected recipient", False, None
        return "Resend rejected request", False, None
    if status_code >= 500:
        return "Resend delivery failed", True, retry_after
    return "Resend rejected request", False, None


def _resend_endpoint() -> str:
    base = (settings.resend_api_base_url or "https://api.resend.com").strip().rstrip("/")
    return f"{base}/emails"


def send_email_sync(
    to_email: str,
    subject: str,
    headline: str,
    body_lines: list[str],
    badge: str | None = None,
    highlight_code: str | None = None,
    highlight_label: str | None = None,
    details: list[tuple[str, str]] | None = None,
    cta_label: str | None = None,
    cta_url: str | None = None,
    footer_note: str | None = None,
    force_send: bool = False,
    delivery_kind: str | None = None,
) -> tuple[bool, str | None]:
    del delivery_kind
    recipient = (to_email or "").strip()
    if not _is_valid_email_format(recipient):
        return False, "Invalid email address"
    if not force_send and _is_synthetic_email(recipient):
        logger.info("Skipping external email for synthetic demo account")
        return False, "Synthetic demo email skipped"

    api_key = (settings.resend_api_key or "").strip()
    sender = _sender_address()
    if not api_key or not sender:
        logger.warning("Resend email delivery is not configured (RESEND_API_KEY / RESEND_FROM_EMAIL missing)")
        return False, "RESEND_API_KEY and RESEND_FROM_EMAIL not configured"

    safe_subject = " ".join(str(subject or "").split())
    plain_text = _build_plain_email(
        headline=headline,
        body_lines=body_lines,
        highlight_code=highlight_code,
        highlight_label=highlight_label,
        details=details,
        cta_label=cta_label,
        cta_url=cta_url,
        footer_note=footer_note,
    )
    html_body = _build_html_email(
        headline=headline,
        body_lines=body_lines,
        badge=badge,
        highlight_code=highlight_code,
        highlight_label=highlight_label,
        details=details,
        cta_label=cta_label,
        cta_url=cta_url,
        footer_note=footer_note,
    )
    payload = {
        "from": sender,
        "to": [recipient],
        "subject": safe_subject,
        "html": html_body,
        "text": plain_text,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "MyRydeLink-Email/1.0",
    }

    max_attempts = max(1, int(settings.resend_max_attempts or 1))
    base_delay = max(0.0, float(settings.resend_retry_base_delay_seconds or 0.0))
    max_delay = max(base_delay, float(settings.resend_retry_max_delay_seconds or base_delay))
    timeout = max(1.0, float(settings.resend_timeout_seconds or 8.0))

    try:
        with httpx.Client(timeout=timeout) as client:
            for attempt in range(1, max_attempts + 1):
                try:
                    response = client.post(_resend_endpoint(), headers=headers, json=payload)
                except httpx.HTTPError as exc:
                    logger.warning(
                        "Resend network error on attempt %s/%s (%s)",
                        attempt,
                        max_attempts,
                        type(exc).__name__,
                    )
                    if attempt >= max_attempts:
                        return False, "Resend delivery failed"
                    time.sleep(_retry_delay(attempt, base_delay, max_delay, None))
                    continue

                if response.status_code in (200, 201):
                    logger.info("Email accepted by Resend")
                    return True, None

                error_text, retryable, retry_after = _classify_resend_response(response)
                logger.warning(
                    "Resend API rejected email on attempt %s/%s (status=%s, code=%s)",
                    attempt,
                    max_attempts,
                    response.status_code,
                    email_failure_code(error_text),
                )
                if not retryable or attempt >= max_attempts:
                    return False, error_text
                time.sleep(_retry_delay(attempt, base_delay, max_delay, retry_after))
    except Exception as exc:
        logger.warning("Resend email dispatch failed (%s)", type(exc).__name__)
        return False, "Resend delivery failed"

    return False, "Resend delivery failed"


async def send_email_async(**kwargs: Any) -> tuple[bool, str | None]:
    recipient = str(kwargs.get("to_email") or "")
    purpose = str(
        kwargs.get("delivery_kind")
        or ("otp" if kwargs.get("highlight_code") else "transactional")
    )
    if purpose not in _ALLOWED_PURPOSES:
        purpose = "transactional"
    otp_ref = kwargs.pop("otp_ref", None)
    sent, error = await asyncio.to_thread(send_email_sync, **kwargs)
    await record_delivery(
        channel="email",
        destination=recipient,
        purpose=purpose,
        status="accepted" if sent else "skipped" if error == "Synthetic demo email skipped" else "failed",
        failure_code=email_failure_code(error),
        otp_ref=otp_ref,
    )
    return sent, error


def fire_and_forget_email(**kwargs: Any) -> None:
    """Dispatch a transactional email through Resend in the background."""
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(send_email_async(**kwargs))
    except RuntimeError:
        asyncio.run(send_email_async(**kwargs))


def schedule_email(coro: Any) -> None:
    """Schedule a named email template coroutine without blocking the HTTP response."""
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(coro)
    except RuntimeError:
        asyncio.run(coro)


# -----------------------------------------------------------------------------
# Reusable branded transactional email templates
# -----------------------------------------------------------------------------


def build_account_verification_email(
    *,
    to_email: str,
    full_name: str,
    verification_link: str,
    code: str,
    window_label: str,
    otp_ref: str | None = None,
) -> dict[str, Any]:
    return {
        "to_email": to_email,
        "subject": "Verify your MyRydeLink email address",
        "headline": "Verify your email address",
        "badge": "Account Verification",
        "body_lines": [
            f"Hi {full_name}, welcome to MyRydeLink. Please verify your email address to activate your account.",
            f"Click the secure button below to verify your email. This link expires in {window_label} and can only be used once.",
            "If the button does not work, copy and paste the verification link shown below into your browser. Never share this link or your code with anyone.",
        ],
        "details": [
            ("Verification Link", verification_link),
            ("Valid For", f"{window_label} (single-use)"),
            ("Account Email", to_email),
        ],
        "cta_label": "Verify My Email",
        "cta_url": verification_link,
        "highlight_code": code,
        "highlight_label": "6-Digit Verification Code (optional)",
        "footer_note": (
            f"MyRydeLink Mobility Tanzania · This verification link is single-use and expires in {window_label}. "
            "If you did not create this account, you can ignore this email."
        ),
        "delivery_kind": "email_verification",
        "otp_ref": otp_ref,
    }


async def send_account_verification_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_account_verification_email(**kwargs))


def build_welcome_email(
    *,
    to_email: str,
    full_name: str,
    cta_url: str | None = None,
) -> dict[str, Any]:
    base = settings.frontend_base_url
    return {
        "to_email": to_email,
        "subject": "Welcome to MyRydeLink · Your Account is Ready",
        "headline": f"Welcome to MyRydeLink, {full_name}!",
        "badge": "Account Verified",
        "body_lines": [
            "Your MyRydeLink account has been verified successfully.",
            "You can now sign in to manage rentals, driver bookings, payments, digital agreements, and receipts.",
        ],
        "cta_label": "Open MyRydeLink",
        "cta_url": cta_url or f"{base}/auth",
        "delivery_kind": "transactional",
    }


async def send_welcome_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_welcome_email(**kwargs))


def build_password_reset_email(
    *,
    to_email: str,
    full_name: str,
    code: str,
    reset_url: str,
    expires_minutes: int = 15,
) -> dict[str, Any]:
    return {
        "to_email": to_email,
        "subject": f"MyRydeLink Password Reset Code: {code}",
        "headline": "Reset Your MyRydeLink Password",
        "badge": "Password Reset",
        "body_lines": [
            f"Hi {full_name}, we received a request to reset the password for your MyRydeLink account.",
            f"Enter the 6-digit verification code below on the login page, or click the secure reset button. Both expire in {expires_minutes} minutes.",
            "If you did not request a password reset, you can safely ignore this email — your password has not changed.",
        ],
        "details": [
            ("6-Digit Reset Code", code),
            ("Valid For", f"{expires_minutes} minutes (single-use)"),
            ("Account Email", to_email),
        ],
        "cta_label": "Create New Password",
        "cta_url": reset_url,
        "delivery_kind": "password_reset",
    }


async def send_password_reset_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_password_reset_email(**kwargs))


def build_password_changed_email(
    *,
    to_email: str,
    full_name: str,
    action: str = "changed",
) -> dict[str, Any]:
    base = settings.frontend_base_url
    is_reset = action == "reset"
    subject = (
        "Security Alert · Your MyRydeLink Password Was Reset"
        if is_reset
        else "Security Alert · Your MyRydeLink Password Was Changed"
    )
    headline = "Your Password Has Been Reset" if is_reset else "Password Updated Successfully"
    body_lines = (
        [
            f"Hi {full_name}, your MyRydeLink account password was just reset successfully.",
            "If you did not perform this reset, please contact MyRydeLink support immediately.",
        ]
        if is_reset
        else [
            f"Hi {full_name}, your MyRydeLink account password was just updated.",
            "If you did not make this change, please contact MyRydeLink support immediately.",
        ]
    )
    return {
        "to_email": to_email,
        "subject": subject,
        "headline": headline,
        "badge": "Account Security",
        "body_lines": body_lines,
        "details": [
            ("Account Email", to_email),
            ("Security Action", "Password reset" if is_reset else "Password changed"),
        ],
        "cta_label": "Review Account Security",
        "cta_url": f"{base}/auth",
        "footer_note": "MyRydeLink Mobility Tanzania · If this was not you, contact MyRydeLink support immediately.",
        "delivery_kind": "security",
    }


async def send_password_changed_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_password_changed_email(**kwargs))


def build_driver_registration_email(
    *,
    to_email: str,
    full_name: str,
    deadline_label: str | None = None,
    cta_url: str | None = None,
) -> dict[str, Any]:
    base = settings.frontend_base_url
    deadline_text = deadline_label or "24 hours"
    return {
        "to_email": to_email,
        "subject": "MyRydeLink · Pro Driver Account Activated (24-Hour Verification Window)",
        "headline": "Complete Your Professional Driver Verification Within 24 Hours",
        "badge": "24h Driver KYC",
        "body_lines": [
            f"Hi {full_name}, you activated a Professional Driver workspace on MyRydeLink.",
            "For rider and vehicle safety, driver accounts start UNVERIFIED by default. Submit your driving licence, NIDA/Passport, and selfie within 24 hours so an Administrator can verify your profile.",
        ],
        "details": [
            ("Driver Status", "UNVERIFIED (Draft)"),
            ("24-Hour Deadline", deadline_text),
        ],
        "cta_label": "Submit Driving Licence & KYC",
        "cta_url": cta_url or f"{base}/driver?tab=verification",
        "delivery_kind": "driver_registration",
    }


async def send_driver_registration_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_driver_registration_email(**kwargs))


def build_vehicle_registration_email(
    *,
    to_email: str,
    full_name: str,
    vehicle_title: str,
    category: str,
    city: str,
    daily_rate_tzs: int | float | str,
    plate_number: str | None = None,
    is_available: bool = True,
    is_verified: bool | None = None,
    cta_url: str | None = None,
) -> dict[str, Any]:
    base = settings.frontend_base_url
    details: list[tuple[str, str]] = [
        ("Vehicle", vehicle_title),
        ("Public Listing Title", vehicle_title),
        ("Category", category),
        ("City", city),
        ("Daily Rate", _format_tzs(daily_rate_tzs)),
        ("Listing Status", "Available" if is_available else "Unavailable"),
    ]
    if plate_number:
        details.insert(1, ("Plate Number", plate_number))
    if is_verified is not None:
        details.append(("Verification", "Verified" if is_verified else "Pending verification"))
    return {
        "to_email": to_email,
        "subject": f"Vehicle Registered · {vehicle_title}",
        "headline": "Your Vehicle Has Been Registered on MyRydeLink",
        "badge": "Vehicle Registration",
        "body_lines": [
            f"Hi {full_name}, your vehicle {vehicle_title} has been registered on your MyRydeLink fleet.",
            "You can now manage availability, pricing, compliance documents, and incoming booking requests from your Owner Workspace.",
        ],
        "details": details,
        "cta_label": "Manage Vehicle in Owner Studio",
        "cta_url": cta_url or f"{base}/owner?tab=vehicles",
        "delivery_kind": "vehicle_registration",
    }


async def send_vehicle_registration_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_vehicle_registration_email(**kwargs))


def build_booking_confirmation_email(
    *,
    to_email: str,
    full_name: str,
    booking_ref: str,
    vehicle_title: str,
    dates: str,
    route: str,
    total: int | float | str,
    payment_method: str | None = None,
    cta_url: str | None = None,
) -> dict[str, Any]:
    base = settings.frontend_base_url
    details = [
        ("Booking Ref", booking_ref),
        ("Vehicle", vehicle_title),
        ("Dates", dates),
        ("Route", route),
        ("Total Payable", _format_tzs(total)),
        ("Status", "REQUESTED · Awaiting owner approval"),
    ]
    if payment_method:
        details.insert(5, ("Payment Method", payment_method))
    return {
        "to_email": to_email,
        "subject": f"Booking Confirmation · {booking_ref} ({vehicle_title})",
        "headline": "Your Rental Booking Request Is Confirmed",
        "badge": "Booking Confirmation",
        "body_lines": [
            f"Hi {full_name}, we have received your booking request for {vehicle_title}.",
            "Your request has been sent to the vehicle owner for approval. You can track status, payment instructions, and your digital agreement in MyRydeLink.",
        ],
        "details": details,
        "cta_label": "View Booking & Payment Details",
        "cta_url": cta_url or f"{base}/renter/trips",
        "delivery_kind": "booking_confirmation",
    }


async def send_booking_confirmation_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_booking_confirmation_email(**kwargs))


def build_security_notification_email(
    *,
    to_email: str,
    full_name: str,
    subject: str,
    headline: str,
    body_lines: list[str] | None = None,
    details: list[tuple[str, str]] | None = None,
    cta_label: str | None = None,
    cta_url: str | None = None,
    badge: str = "Account Security",
) -> dict[str, Any]:
    base = settings.frontend_base_url
    return {
        "to_email": to_email,
        "subject": subject,
        "headline": headline,
        "badge": badge,
        "body_lines": body_lines
        or [
            f"Hi {full_name}, there is an important security update on your MyRydeLink account.",
            "If you did not authorize this activity, contact MyRydeLink support immediately.",
        ],
        "details": details,
        "cta_label": cta_label or "Open Account Security",
        "cta_url": cta_url or f"{base}/auth",
        "delivery_kind": "security",
    }


async def send_security_notification_email(**kwargs: Any) -> tuple[bool, str | None]:
    return await send_email_async(**build_security_notification_email(**kwargs))
