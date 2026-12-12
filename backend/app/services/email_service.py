from __future__ import annotations

import asyncio
from email.message import EmailMessage
from email.utils import formataddr
import html
import logging
import smtplib
import ssl

from app.config import settings

logger = logging.getLogger("rovanta.email")

SYNTHETIC_DEMO_DOMAINS = ("@rovanta.tz", "@example.com", "@test.local")


def is_deliverable_email(email: str | None) -> bool:
    if not email or "@" not in email:
        return False
    low = email.strip().lower()
    if any(low.endswith(dom) for dom in SYNTHETIC_DEMO_DOMAINS):
        return False
    return True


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
    badge_html = (
        f'<span style="display:inline-block;padding:4px 10px;border-radius:999px;background:#27272a;'
        f'color:#e4e4e7;font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;">'
        f"{html.escape(badge)}</span>"
        if badge
        else ""
    )

    code_html = ""
    if highlight_code:
        lbl = html.escape(highlight_label or "Verification Code")
        code_html = f"""
        <div style="margin:20px 0;padding:18px;border-radius:16px;background:#f4f4f5;border:1px dashed #d4d4d8;text-align:center;">
          <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.12em;color:#71717a;">{lbl}</div>
          <div style="margin-top:8px;font-family:monospace;font-size:30px;font-weight:800;letter-spacing:0.25em;color:#0a0a0a;">{html.escape(highlight_code)}</div>
        </div>
        """

    paragraphs_html = "".join(
        f'<p style="margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#27272a;">{html.escape(line)}</p>'
        for line in body_lines
    )

    details_html = ""
    if details:
        rows = "".join(
            f'<tr><td style="padding:8px 0;font-size:12px;color:#71717a;border-bottom:1px solid #f4f4f5;">{html.escape(k)}</td>'
            f'<td style="padding:8px 0;font-size:12px;font-weight:700;color:#0a0a0a;text-align:right;border-bottom:1px solid #f4f4f5;">{html.escape(v)}</td></tr>'
            for k, v in details
        )
        details_html = f'<table style="width:100%;border-collapse:collapse;margin:16px 0;">{rows}</table>'

    cta_html = ""
    if cta_label and cta_url:
        cta_html = f"""
        <div style="margin:22px 0 8px 0;">
          <a href="{html.escape(cta_url)}" style="display:inline-block;padding:12px 24px;border-radius:999px;background:#0a0a0a;color:#ffffff;font-size:13px;font-weight:700;text-decoration:none;">
            {html.escape(cta_label)}
          </a>
        </div>
        """

    note = html.escape(
        footer_note
        or "ROVANTA Mobility Tanzania · Automated notification. Do not reply with passwords, PINs, or OTPs."
    )

    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#fafafa;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:20px;overflow:hidden;">
    <div style="background:#0a0a0a;padding:22px 28px;color:#ffffff;">
      <table style="width:100%;"><tr>
        <td style="font-size:18px;font-weight:800;letter-spacing:-0.02em;color:#ffffff;">ROVANTA</td>
        <td style="text-align:right;">{badge_html}</td>
      </tr></table>
      <h1 style="margin:12px 0 0 0;font-size:20px;line-height:1.3;font-weight:700;color:#ffffff;">{html.escape(headline)}</h1>
    </div>
    <div style="padding:26px 28px;">
      {paragraphs_html}
      {code_html}
      {details_html}
      {cta_html}
    </div>
    <div style="padding:16px 28px;background:#f4f4f5;border-top:1px solid #e4e4e7;font-size:11px;line-height:1.5;color:#71717a;">
      {note}
    </div>
  </div>
</body>
</html>"""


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
) -> tuple[bool, str | None]:
    if not settings.smtp_enabled:
        return False, "SMTP disabled"
    if not force_send and not is_deliverable_email(to_email):
        logger.info("Skipping external SMTP for synthetic demo account: %s", to_email)
        return False, "Synthetic demo email skipped"

    username = (settings.smtp_username or "").strip()
    password = (settings.smtp_password or "").replace(" ", "").strip()
    from_email = (settings.smtp_from_email or username).strip()
    from_name = (settings.smtp_from_name or "Rovanta").strip()

    if not username or not password:
        return False, "SMTP credentials not configured"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((from_name, from_email))
    msg["To"] = to_email.strip()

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

    msg.set_content("\n".join(plain_parts))
    msg.add_alternative(
        _build_html_email(
            headline=headline,
            body_lines=body_lines,
            badge=badge,
            highlight_code=highlight_code,
            highlight_label=highlight_label,
            details=details,
            cta_label=cta_label,
            cta_url=cta_url,
            footer_note=footer_note,
        ),
        subtype="html",
    )

    def _transmit(ctx: ssl.SSLContext) -> None:
        if settings.smtp_port == 465:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=15, context=ctx) as server:
                server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
                server.ehlo()
                if settings.smtp_use_tls:
                    server.starttls(context=ctx)
                    server.ehlo()
                server.login(username, password)
                server.send_message(msg)

    try:
        context = ssl.create_default_context() if settings.smtp_verify_tls else ssl._create_unverified_context()
        try:
            _transmit(context)
        except ssl.SSLCertVerificationError as ssl_err:
            if not settings.smtp_allow_proxy_tls_fallback:
                raise
            logger.warning(
                "SMTP TLS cert verify failed (%s) — likely local antivirus Mail Shield / TLS proxy; retrying with proxy TLS context.",
                ssl_err,
            )
            _transmit(ssl._create_unverified_context())
        logger.info("Email sent via SMTP to %s | subject=%s", to_email, subject)
        return True, None
    except Exception as exc:
        logger.warning("SMTP send failed to %s: %s", to_email, exc)
        return False, str(exc)


async def send_email_async(**kwargs) -> tuple[bool, str | None]:
    return await asyncio.to_thread(send_email_sync, **kwargs)


def fire_and_forget_email(**kwargs) -> None:
    """Dispatch real SMTP email in the background without blocking HTTP responses."""
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(send_email_async(**kwargs))
    except RuntimeError:
        send_email_sync(**kwargs)
