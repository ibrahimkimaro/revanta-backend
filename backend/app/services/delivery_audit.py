import logging

from sqlalchemy.exc import SQLAlchemyError

from app.database import AsyncSessionLocal
from app.models import DeliveryLog

logger = logging.getLogger("rovanta.delivery_audit")


def mask_destination(channel: str, destination: str) -> str:
    value = destination.strip()
    if channel == "email":
        local, separator, domain = value.partition("@")
        if separator and local and domain:
            return f"{local[0]}***@{domain}"
        return "unknown"

    digits = "".join(character for character in value if character.isdigit())
    return f"+***{digits[-2:]}" if len(digits) >= 4 else "unknown"


async def record_delivery(
    *,
    channel: str,
    destination: str,
    purpose: str,
    status: str,
    failure_code: str | None = None,
    otp_ref: str | None = None,
) -> None:
    try:
        async with AsyncSessionLocal() as db:
            db.add(
                DeliveryLog(
                    channel=channel,
                    recipient_masked=mask_destination(channel, destination),
                    purpose=purpose,
                    status=status,
                    failure_code=failure_code,
                    otp_ref=otp_ref,
                )
            )
            await db.commit()
    except SQLAlchemyError:
        logger.exception("Could not persist communication delivery audit event")
