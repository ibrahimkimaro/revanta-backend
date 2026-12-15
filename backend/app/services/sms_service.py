import logging
import re

import httpx

from app.config import settings
from app.services.delivery_audit import record_delivery

logger = logging.getLogger("rovanta.sms")


def sms_delivery_ready() -> bool:
    return bool(
        settings.sms_provider.lower() == "africastalking"
        and settings.sms_africas_talking_username.strip()
        and settings.sms_africas_talking_api_key.strip()
    )


def normalize_tanzanian_phone(phone: str) -> str:
    value = phone.strip()
    if value.startswith("+"):
        digits = re.sub(r"\D", "", value)
        if 10 <= len(digits) <= 15:
            return f"+{digits}"
    else:
        digits = re.sub(r"\D", "", value)
        if digits.startswith("00"):
            digits = digits[2:]
        if digits.startswith("255") and len(digits) == 12:
            return f"+{digits}"
        if digits.startswith("0") and len(digits) == 10:
            return f"+255{digits[1:]}"
        if len(digits) == 9:
            return f"+255{digits}"
    raise ValueError("Enter a valid phone number in international or Tanzania format")


async def send_sms_async(
    phone: str,
    message: str,
    *,
    purpose: str = "otp",
    otp_ref: str | None = None,
) -> tuple[bool, str | None]:
    try:
        destination = normalize_tanzanian_phone(phone)
    except ValueError:
        await record_delivery(
            channel="sms",
            destination=phone,
            purpose=purpose,
            status="failed",
            failure_code="invalid_phone_number",
            otp_ref=otp_ref,
        )
        return False, "invalid_phone_number"

    if not sms_delivery_ready():
        await record_delivery(
            channel="sms",
            destination=destination,
            purpose=purpose,
            status="failed",
            failure_code="sms_provider_not_configured",
            otp_ref=otp_ref,
        )
        return False, "sms_provider_not_configured"

    username = settings.sms_africas_talking_username.strip()
    base_url = (
        "https://api.sandbox.africastalking.com"
        if username.lower() == "sandbox"
        else settings.sms_africas_talking_base_url.rstrip("/")
    )
    headers = {
        "Accept": "application/json",
        "apiKey": settings.sms_africas_talking_api_key.strip(),
    }
    data = {
        "username": username,
        "to": destination,
        "message": message,
        "bulkSMSMode": "1",
    }
    if settings.sms_africas_talking_sender_id.strip():
        data["from"] = settings.sms_africas_talking_sender_id.strip()

    try:
        async with httpx.AsyncClient(timeout=12) as client:
            response = await client.post(
                f"{base_url}/version1/messaging",
                headers=headers,
                data=data,
            )
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPError as exc:
        logger.warning("SMS provider request failed (%s)", type(exc).__name__)
        await record_delivery(
            channel="sms",
            destination=destination,
            purpose=purpose,
            status="failed",
            failure_code="sms_provider_request_failed",
            otp_ref=otp_ref,
        )
        return False, "sms_provider_request_failed"
    except ValueError:
        await record_delivery(
            channel="sms",
            destination=destination,
            purpose=purpose,
            status="failed",
            failure_code="sms_provider_invalid_response",
            otp_ref=otp_ref,
        )
        return False, "sms_provider_invalid_response"

    recipients = (payload.get("SMSMessageData") or {}).get("Recipients") or []
    accepted = bool(
        recipients
        and (
            str(recipients[0].get("status", "")).lower() == "success"
            or str(recipients[0].get("statusCode", "")) in {"100", "101", "102"}
        )
    )
    await record_delivery(
        channel="sms",
        destination=destination,
        purpose=purpose,
        status="accepted" if accepted else "failed",
        failure_code=None if accepted else "sms_provider_rejected_message",
        otp_ref=otp_ref,
    )
    return accepted, None if accepted else "sms_provider_rejected_message"
