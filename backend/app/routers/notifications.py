from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user
from app.database import get_db
from app.models import Booking, BookingPayment, Notification, User

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


@router.get("")
async def list_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        await db.execute(
            select(Notification)
            .where(Notification.user_id == current_user.id)
            .order_by(Notification.created_at.desc())
            .limit(40)
        )
    ).scalars().all()

    unread_count = sum(1 for n in rows if not n.is_read)

    pending_payments_count = 0
    if current_user.account_type == "business":
        pending_requests_count = (
            await db.execute(
                select(func.count(Booking.id)).where(
                    Booking.owner_id == current_user.id,
                    Booking.status == "REQUESTED",
                )
            )
        ).scalar_one() or 0
        pending_payments_count = (
            await db.execute(
                select(func.count(BookingPayment.id)).where(
                    BookingPayment.owner_id == current_user.id,
                    BookingPayment.payment_status == "PENDING_OWNER_CONFIRMATION",
                )
            )
        ).scalar_one() or 0
        total_requests_count = (
            await db.execute(
                select(func.count(Booking.id)).where(Booking.owner_id == current_user.id)
            )
        ).scalar_one() or 0
    else:
        pending_requests_count = (
            await db.execute(
                select(func.count(Booking.id)).where(
                    Booking.renter_id == current_user.id,
                    Booking.status == "OWNER_APPROVED",
                )
            )
        ).scalar_one() or 0
        total_requests_count = (
            await db.execute(
                select(func.count(Booking.id)).where(Booking.renter_id == current_user.id)
            )
        ).scalar_one() or 0

    return {
        "unread_count": unread_count,
        "pending_requests_count": pending_requests_count,
        "pending_payments_count": pending_payments_count,
        "total_requests_count": total_requests_count,
        "notifications": [
            {
                "id": str(n.id),
                "kind": n.kind,
                "title": n.title or n.kind.replace("_", " ").title(),
                "body": n.body or "",
                "link": n.link,
                "booking_id": str(n.booking_id) if n.booking_id else None,
                "is_read": bool(n.is_read),
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in rows
        ],
    }


@router.patch("/{notif_id}/read")
async def mark_notification_read(
    notif_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    notif = (
        await db.execute(
            select(Notification).where(
                Notification.id == notif_id,
                Notification.user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if not notif:
        raise HTTPException(status_code=404, detail="Notification not found")
    notif.is_read = True
    await db.commit()
    return {"status": "ok"}


@router.delete("/{notif_id}")
async def delete_notification(
    notif_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(
        delete(Notification).where(
            Notification.id == notif_id,
            Notification.user_id == current_user.id,
        )
    )
    await db.commit()
    return {"status": "ok"}


@router.delete("")
async def clear_all_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(delete(Notification).where(Notification.user_id == current_user.id))
    await db.commit()
    return {"status": "ok"}


@router.post("/read-all")
async def mark_all_read(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(
        update(Notification)
        .where(Notification.user_id == current_user.id, Notification.is_read.is_(False))
        .values(is_read=True)
    )
    await db.commit()
    return {"status": "ok"}


@router.delete("/{notif_id}")
async def delete_notification(
    notif_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(
        delete(Notification).where(
            Notification.id == notif_id,
            Notification.user_id == current_user.id,
        )
    )
    await db.commit()
    return {"status": "ok"}


@router.delete("")
async def clear_all_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await db.execute(delete(Notification).where(Notification.user_id == current_user.id))
    await db.commit()
    return {"status": "ok"}
