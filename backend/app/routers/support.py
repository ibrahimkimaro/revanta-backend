from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import case, desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import generate_chat_token, get_current_user
from app.database import get_db, redis_client
from app.models import Booking, Notification, SupportMessage, SupportTicket, User
from app.routers.admin import record_audit, require_admin
from app.security import (
    effective_staff_role,
    evaluate_abac_policy,
    has_rbac_permission,
    mask_sensitive,
    sanitize_text,
)
from app.services.realtime_sync import publish_admin_event, publish_user_event

router = APIRouter(prefix="/api/support", tags=["support"])


def _is_support_staff(user: User) -> bool:
    return bool(
        user.is_admin
        or effective_staff_role(user) in ("super_admin", "support_agent", "compliance_officer")
        or has_rbac_permission(user, "support:portal")
    )


class SupportTicketCreate(BaseModel):
    category: str = Field(
        default="general",
        pattern="^(kyc_verification|booking_dispute|payment_issue|vehicle_safety|account_security|general)$",
    )
    priority: str = Field(default="MEDIUM", pattern="^(LOW|MEDIUM|HIGH|URGENT)$")
    subject: str = Field(min_length=4, max_length=200)
    description: str = Field(min_length=10, max_length=3000)


class SupportMessageCreate(BaseModel):
    body: str = Field(min_length=1, max_length=3000)
    is_internal: bool = False


class SupportTicketUpdate(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(OPEN|IN_PROGRESS|WAITING_USER|ESCALATED|RESOLVED|CLOSED)$",
    )
    priority: str | None = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|URGENT)$")
    assigned_agent_id: UUID | None = None
    resolution_note: str | None = Field(default=None, max_length=1500)


class AssignUserSupportRequest(BaseModel):
    user_id: UUID
    agent_id: UUID | None = None
    reassign_open_tickets: bool = True


def _serialize_ticket(t: SupportTicket, include_messages: bool = False, viewer_is_staff: bool = False) -> dict:
    u = t.user
    ag = t.assigned_agent
    out = {
        "id": str(t.id),
        "ticket_ref": t.ticket_ref,
        "user_id": str(t.user_id),
        "user_name": u.full_name if u else "Unknown",
        "user_business_name": u.business_name if u else None,
        "user_email": u.email if u else "",
        "user_phone": u.phone if u else None,
        "user_city": u.city if u else None,
        "user_account_type": u.account_type if u else "individual",
        "user_verification_status": u.verification_status if u else "UNVERIFIED",
        # ABAC PII Protection: Support staff see masked NIDA/Licence presence only
        "user_nida_masked": mask_sensitive(u.nida_or_passport) if u else None,
        "user_licence_masked": mask_sensitive(u.driving_licence_no) if u else None,
        "assigned_agent_id": str(t.assigned_agent_id) if t.assigned_agent_id else None,
        "assigned_agent_name": ag.full_name if ag else None,
        "assigned_agent_email": ag.email if ag else None,
        "category": t.category,
        "priority": t.priority,
        "status": t.status,
        "subject": t.subject,
        "description": t.description,
        "resolution_note": t.resolution_note,
        "resolved_at": t.resolved_at.isoformat() if t.resolved_at else None,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
        "messages_count": len(t.messages) if t.messages is not None else 0,
    }
    if include_messages:
        msgs = sorted(t.messages or [], key=lambda m: m.created_at or datetime.now(timezone.utc))
        out["messages"] = [
            {
                "id": str(m.id),
                "sender_id": str(m.sender_id),
                "sender_name": m.sender_name,
                "sender_role": m.sender_role,
                "body": m.body,
                "is_internal": m.is_internal,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in msgs
            if viewer_is_staff or not m.is_internal
        ]
    return out


@router.get("/agents")
async def list_support_agents(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not _is_support_staff(current_user):
        raise HTTPException(status_code=403, detail="Support or Admin access required")

    agents = (
        await db.execute(
            select(User)
            .where(or_(User.staff_role == "support_agent", User.is_admin.is_(True)))
            .order_by(User.full_name)
        )
    ).scalars().all()

    tickets = (await db.execute(select(SupportTicket))).scalars().all()
    assigned_users_rows = (
        await db.execute(select(User.assigned_support_agent_id).where(User.assigned_support_agent_id.is_not(None)))
    ).scalars().all()

    open_by_agent: dict[str, int] = defaultdict(int)
    resolved_by_agent: dict[str, int] = defaultdict(int)
    users_by_agent: dict[str, int] = defaultdict(int)

    for t in tickets:
        if t.assigned_agent_id:
            aid = str(t.assigned_agent_id)
            if t.status in ("RESOLVED", "CLOSED"):
                resolved_by_agent[aid] += 1
            else:
                open_by_agent[aid] += 1

    for aid in assigned_users_rows:
        users_by_agent[str(aid)] += 1

    return [
        {
            "id": str(a.id),
            "full_name": a.full_name,
            "email": a.email,
            "phone": a.phone,
            "city": a.city,
            "staff_role": effective_staff_role(a),
            "is_admin": a.is_admin,
            "open_tickets": open_by_agent.get(str(a.id), 0),
            "resolved_tickets": resolved_by_agent.get(str(a.id), 0),
            "assigned_users": users_by_agent.get(str(a.id), 0),
        }
        for a in agents
    ]


@router.post("/admin/assign-user")
async def admin_assign_user_to_support_agent(
    payload: AssignUserSupportRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Assign a platform user to a dedicated Customer Support Agent (DAC/ABAC ownership)."""
    target = (await db.execute(select(User).where(User.id == payload.user_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")

    agent: User | None = None
    if payload.agent_id:
        agent = (await db.execute(select(User).where(User.id == payload.agent_id))).scalar_one_or_none()
        if not agent:
            raise HTTPException(status_code=404, detail="Selected support agent not found")
        if not _is_support_staff(agent):
            agent.staff_role = "support_agent"

    target.assigned_support_agent_id = agent.id if agent else None

    reassigned_tickets = 0
    if payload.reassign_open_tickets:
        open_tickets = (
            await db.execute(
                select(SupportTicket).where(
                    SupportTicket.user_id == target.id,
                    SupportTicket.status.in_(["OPEN", "IN_PROGRESS", "WAITING_USER", "ESCALATED"]),
                )
            )
        ).scalars().all()
        for t in open_tickets:
            t.assigned_agent_id = agent.id if agent else None
            t.updated_at = datetime.now(timezone.utc)
            reassigned_tickets += 1

    if agent:
        db.add(
            Notification(
                user_id=agent.id,
                kind="support_assignment",
                title=f"Assigned Customer Account · {target.full_name}",
                body=f"Admin {admin.full_name} assigned {target.full_name} ({target.email}) to your Customer Support queue ({reassigned_tickets} active ticket(s)).",
                link="/support",
            )
        )

    await record_audit(
        db,
        admin,
        action="SUPPORT_USER_ASSIGNED",
        entity_type="support",
        entity_id=str(target.id),
        summary=(
            f"Assigned {target.full_name} to Support Agent {agent.full_name}"
            if agent
            else f"Cleared dedicated Support Agent for {target.full_name}"
        ),
    )
    await db.commit()

    await publish_admin_event("support_updated", {"user_id": str(target.id), "agent_id": str(agent.id) if agent else None})
    if agent:
        await publish_user_event(str(agent.id), "support_updated", {"user_id": str(target.id)})

    return {
        "user_id": str(target.id),
        "assigned_agent_id": str(agent.id) if agent else None,
        "assigned_agent_name": agent.full_name if agent else None,
        "reassigned_tickets": reassigned_tickets,
    }


@router.post("/tickets")
async def create_support_ticket(
    payload: SupportTicketCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    now = datetime.now(timezone.utc)
    clean_subject = sanitize_text(payload.subject, max_len=200) or payload.subject.strip()
    clean_desc = sanitize_text(payload.description, max_len=3000) or payload.description.strip()

    ticket = SupportTicket(
        ticket_ref=f"SUP-{secrets.token_hex(3).upper()}",
        user_id=current_user.id,
        assigned_agent_id=current_user.assigned_support_agent_id,
        category=payload.category,
        priority=payload.priority,
        status="OPEN",
        subject=clean_subject,
        description=clean_desc,
        created_at=now,
        updated_at=now,
    )
    db.add(ticket)
    await db.flush()

    db.add(
        SupportMessage(
            ticket_id=ticket.id,
            sender_id=current_user.id,
            sender_name=current_user.full_name,
            sender_role="user",
            body=clean_desc,
            is_internal=False,
        )
    )

    # Notify assigned support agent (or all admins/support agents if unassigned)
    recipients: list[User] = []
    if current_user.assigned_support_agent_id:
        ag = (
            await db.execute(select(User).where(User.id == current_user.assigned_support_agent_id))
        ).scalar_one_or_none()
        if ag:
            recipients.append(ag)
    else:
        recipients = list(
            (
                await db.execute(
                    select(User).where(or_(User.staff_role == "support_agent", User.is_admin.is_(True)))
                )
            ).scalars().all()
        )

    for rec in recipients:
        if rec.id == current_user.id:
            continue
        db.add(
            Notification(
                user_id=rec.id,
                kind="support_ticket_new",
                title=f"New Support Ticket · {ticket.ticket_ref}",
                body=f"{current_user.full_name}: {clean_subject}",
                link="/support",
            )
        )

    await db.commit()

    loaded = (
        await db.execute(
            select(SupportTicket)
            .options(
                selectinload(SupportTicket.user),
                selectinload(SupportTicket.assigned_agent),
                selectinload(SupportTicket.messages),
            )
            .where(SupportTicket.id == ticket.id)
        )
    ).scalar_one()

    await publish_admin_event(
        "support_updated",
        {"ticket_id": str(ticket.id), "ticket_ref": ticket.ticket_ref, "subject": clean_subject},
    )
    for rec in recipients:
        await publish_user_event(
            str(rec.id),
            "support_updated",
            {"ticket_id": str(ticket.id), "ticket_ref": ticket.ticket_ref},
        )

    return _serialize_ticket(loaded, include_messages=True, viewer_is_staff=_is_support_staff(current_user))


@router.get("/tickets")
async def list_support_tickets(
    scope: str = Query(default="all", pattern="^(all|mine|unassigned|escalated)$"),
    status_filter: str = Query(default="ALL"),
    q: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    is_staff = _is_support_staff(current_user)
    priority_rank = case(
        (SupportTicket.priority == "URGENT", 0),
        (SupportTicket.priority == "HIGH", 1),
        (SupportTicket.priority == "MEDIUM", 2),
        else_=3,
    )
    status_rank = case(
        (SupportTicket.status == "ESCALATED", 0),
        (SupportTicket.status == "OPEN", 1),
        (SupportTicket.status == "IN_PROGRESS", 2),
        (SupportTicket.status == "WAITING_USER", 3),
        else_=4,
    )

    stmt = (
        select(SupportTicket)
        .options(
            selectinload(SupportTicket.user),
            selectinload(SupportTicket.assigned_agent),
            selectinload(SupportTicket.messages),
        )
        .order_by(status_rank, priority_rank, desc(SupportTicket.updated_at))
    )

    if not is_staff:
        # Strict DAC: regular users only see their own tickets
        stmt = stmt.where(SupportTicket.user_id == current_user.id)
    else:
        if scope == "mine":
            stmt = stmt.where(SupportTicket.assigned_agent_id == current_user.id)
        elif scope == "unassigned":
            stmt = stmt.where(SupportTicket.assigned_agent_id.is_(None))
        elif scope == "escalated":
            stmt = stmt.where(SupportTicket.status == "ESCALATED")

    if status_filter and status_filter != "ALL":
        stmt = stmt.where(SupportTicket.status == status_filter)

    rows = (await db.execute(stmt)).scalars().all()
    items = [_serialize_ticket(r, include_messages=False, viewer_is_staff=is_staff) for r in rows]

    if q and q.strip():
        needle = q.strip().lower()
        items = [
            it
            for it in items
            if needle
            in f"{it['ticket_ref']} {it['subject']} {it['user_name']} {it['user_email']} {it['category']} {it['assigned_agent_name'] or ''}".lower()
        ]

    # Live KPI counts
    all_visible_stmt = select(SupportTicket)
    if not is_staff:
        all_visible_stmt = all_visible_stmt.where(SupportTicket.user_id == current_user.id)
    all_visible = (await db.execute(all_visible_stmt)).scalars().all()

    counts = {
        "total": len(all_visible),
        "open": sum(1 for t in all_visible if t.status == "OPEN"),
        "in_progress": sum(1 for t in all_visible if t.status in ("IN_PROGRESS", "WAITING_USER")),
        "escalated": sum(1 for t in all_visible if t.status == "ESCALATED"),
        "resolved": sum(1 for t in all_visible if t.status in ("RESOLVED", "CLOSED")),
        "assigned_to_me": sum(1 for t in all_visible if t.assigned_agent_id == current_user.id),
        "unassigned": sum(
            1 for t in all_visible if t.assigned_agent_id is None and t.status not in ("RESOLVED", "CLOSED")
        ),
    }

    return {
        "is_staff": is_staff,
        "staff_role": effective_staff_role(current_user),
        "counts": counts,
        "tickets": items,
    }


@router.get("/tickets/{ticket_id}")
async def get_support_ticket_detail(
    ticket_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ticket = (
        await db.execute(
            select(SupportTicket)
            .options(
                selectinload(SupportTicket.user),
                selectinload(SupportTicket.assigned_agent),
                selectinload(SupportTicket.messages),
            )
            .where(SupportTicket.id == ticket_id)
        )
    ).scalar_one_or_none()
    if not ticket:
        raise HTTPException(status_code=404, detail="Support ticket not found")

    allowed, reason = evaluate_abac_policy(
        current_user,
        "support:tickets:read",
        {
            "owner_id": str(ticket.user_id),
            "assigned_agent_id": str(ticket.assigned_agent_id or ""),
        },
    )
    if not allowed:
        raise HTTPException(status_code=403, detail=reason)

    bookings_count = (
        await db.execute(
            select(Booking.id).where(
                or_(Booking.renter_id == ticket.user_id, Booking.owner_id == ticket.user_id)
            )
        )
    ).all()

    data = _serialize_ticket(ticket, include_messages=True, viewer_is_staff=_is_support_staff(current_user))
    data["user_bookings_count"] = len(bookings_count)
    return data


@router.post("/tickets/{ticket_id}/messages")
async def post_support_message(
    ticket_id: UUID,
    payload: SupportMessageCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ticket = (
        await db.execute(
            select(SupportTicket)
            .options(
                selectinload(SupportTicket.user),
                selectinload(SupportTicket.assigned_agent),
                selectinload(SupportTicket.messages),
            )
            .where(SupportTicket.id == ticket_id)
        )
    ).scalar_one_or_none()
    if not ticket:
        raise HTTPException(status_code=404, detail="Support ticket not found")

    is_staff = _is_support_staff(current_user)
    allowed, reason = evaluate_abac_policy(
        current_user,
        "support:tickets:reply",
        {
            "owner_id": str(ticket.user_id),
            "assigned_agent_id": str(ticket.assigned_agent_id or ""),
        },
    )
    if not allowed:
        raise HTTPException(status_code=403, detail=reason)

    clean_body = sanitize_text(payload.body, max_len=3000)
    if not clean_body:
        raise HTTPException(status_code=400, detail="Message body cannot be empty")

    internal = bool(payload.is_internal and is_staff)
    sender_role = (
        "admin"
        if current_user.is_admin
        else "support_agent"
        if is_staff
        else "user"
    )

    now = datetime.now(timezone.utc)
    msg = SupportMessage(
        ticket_id=ticket.id,
        sender_id=current_user.id,
        sender_name=current_user.full_name,
        sender_role=sender_role,
        body=clean_body,
        is_internal=internal,
        created_at=now,
    )
    db.add(msg)

    if is_staff and not internal:
        if ticket.status == "OPEN":
            ticket.status = "IN_PROGRESS"
        if not ticket.assigned_agent_id:
            ticket.assigned_agent_id = current_user.id
        if ticket.user_id != current_user.id:
            db.add(
                Notification(
                    user_id=ticket.user_id,
                    kind="support_reply",
                    title=f"Support Reply · {ticket.ticket_ref}",
                    body=f"{current_user.full_name}: {clean_body[:140]}",
                    link="/support",
                )
            )
    elif not is_staff and ticket.status == "WAITING_USER":
        ticket.status = "IN_PROGRESS"

    ticket.updated_at = now
    await db.commit()

    await publish_admin_event("support_updated", {"ticket_id": str(ticket.id)})
    await publish_user_event(str(ticket.user_id), "support_updated", {"ticket_id": str(ticket.id)})
    if ticket.assigned_agent_id:
        await publish_user_event(str(ticket.assigned_agent_id), "support_updated", {"ticket_id": str(ticket.id)})

    return {
        "id": str(msg.id),
        "sender_id": str(msg.sender_id),
        "sender_name": msg.sender_name,
        "sender_role": msg.sender_role,
        "body": msg.body,
        "is_internal": msg.is_internal,
        "created_at": msg.created_at.isoformat() if msg.created_at else now.isoformat(),
    }


@router.patch("/tickets/{ticket_id}")
async def update_support_ticket(
    ticket_id: UUID,
    payload: SupportTicketUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not _is_support_staff(current_user):
        raise HTTPException(status_code=403, detail="Only Support Agents or Admins can update ticket status")

    ticket = (
        await db.execute(
            select(SupportTicket)
            .options(
                selectinload(SupportTicket.user),
                selectinload(SupportTicket.assigned_agent),
                selectinload(SupportTicket.messages),
            )
            .where(SupportTicket.id == ticket_id)
        )
    ).scalar_one_or_none()
    if not ticket:
        raise HTTPException(status_code=404, detail="Support ticket not found")

    now = datetime.now(timezone.utc)
    notes: list[str] = []
    if payload.status is not None and payload.status != ticket.status:
        notes.append(f"status {ticket.status} -> {payload.status}")
        ticket.status = payload.status
        if payload.status in ("RESOLVED", "CLOSED"):
            ticket.resolved_at = now
    if payload.priority is not None and payload.priority != ticket.priority:
        notes.append(f"priority -> {payload.priority}")
        ticket.priority = payload.priority
    if payload.assigned_agent_id is not None:
        ag = (await db.execute(select(User).where(User.id == payload.assigned_agent_id))).scalar_one_or_none()
        if not ag:
            raise HTTPException(status_code=404, detail="Assigned agent not found")
        ticket.assigned_agent_id = ag.id
        notes.append(f"assigned to {ag.full_name}")
    if payload.resolution_note is not None:
        ticket.resolution_note = sanitize_text(payload.resolution_note, max_len=1500)
        notes.append("resolution note updated")

    ticket.updated_at = now

    if ticket.status in ("RESOLVED", "CLOSED") and ticket.user_id != current_user.id:
        db.add(
            Notification(
                user_id=ticket.user_id,
                kind="support_resolved",
                title=f"Support Ticket Resolved · {ticket.ticket_ref}",
                body=ticket.resolution_note or f"Your support case '{ticket.subject}' was marked {ticket.status}.",
                link="/support",
            )
        )

    await record_audit(
        db,
        current_user,
        action="SUPPORT_TICKET_UPDATED",
        entity_type="support",
        entity_id=str(ticket.id),
        summary=f"Ticket {ticket.ticket_ref}: {', '.join(notes) or 'updated'}",
    )
    await db.commit()
    await db.refresh(ticket)

    await publish_admin_event("support_updated", {"ticket_id": str(ticket.id), "status": ticket.status})
    await publish_user_event(str(ticket.user_id), "support_updated", {"ticket_id": str(ticket.id), "status": ticket.status})
    if ticket.assigned_agent_id:
        await publish_user_event(str(ticket.assigned_agent_id), "support_updated", {"ticket_id": str(ticket.id)})

    return _serialize_ticket(ticket, include_messages=True, viewer_is_staff=True)


@router.get("/assigned-users")
async def list_assigned_customers_for_agent(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Returns customers assigned to the logged-in Support Agent (or all assigned customers for Admin), with ABAC-masked PII."""
    if not _is_support_staff(current_user):
        raise HTTPException(status_code=403, detail="Support Agent or Admin clearance required")

    stmt = select(User).order_by(User.full_name)
    if current_user.is_admin:
        stmt = stmt.where(User.assigned_support_agent_id.is_not(None))
    else:
        stmt = stmt.where(User.assigned_support_agent_id == current_user.id)

    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(u.id),
            "full_name": u.full_name,
            "email": u.email,
            "phone": u.phone,
            "city": u.city,
            "account_type": u.account_type,
            "verification_status": u.verification_status,
            "nida_masked": mask_sensitive(u.nida_or_passport),
            "licence_masked": mask_sensitive(u.driving_licence_no),
            "assigned_support_agent_id": str(u.assigned_support_agent_id) if u.assigned_support_agent_id else None,
        }
        for u in rows
    ]

class LiveSupportSessionRequest(BaseModel):
    email: EmailStr


LIVE_SUPPORT_TOKEN_TTL_SECONDS = 60 * 60
LIVE_SUPPORT_MARKER_TTL_SECONDS = 24 * 60 * 60


def _live_support_topic(user_id: UUID, agent_id: UUID) -> str:
    pair = sorted([str(user_id), str(agent_id)])
    return f"direct:{pair[0]}_{pair[1]}"


def _live_support_agent_rank(agent: User) -> tuple[int, int, str]:
    role = effective_staff_role(agent)
    if role == "support_agent":
        priority = 0
    elif agent.is_admin and role == "super_admin":
        priority = 1
    elif agent.is_admin:
        priority = 2
    else:
        priority = 3
    return (priority, int(agent.created_at.timestamp()) if agent.created_at else 0, str(agent.id))


async def _resolve_live_support_agent(
    db: AsyncSession,
    target: User,
    *,
    staff: list[User] | None = None,
) -> User | None:
    if staff is None:
        staff = (
            await db.execute(
                select(User).where(
                    or_(
                        User.is_admin.is_(True),
                        User.staff_role.in_(("super_admin", "support_agent", "compliance_officer")),
                    )
                )
            )
        ).scalars().all()
    available = [member for member in staff if _is_support_staff(member)]
    if not available:
        return None
    if target.assigned_support_agent_id:
        assigned = next((member for member in available if member.id == target.assigned_support_agent_id), None)
        if assigned is not None:
            return assigned
    return sorted(available, key=_live_support_agent_rank)[0]


@router.post("/live-session")
async def start_live_support_session(
    payload: LiveSupportSessionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Open a scoped realtime chat between a suspended unverified customer and a support agent."""
    email = str(payload.email).strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    rate_key = "rovanta:support:live:rate:" + hashlib.sha256(
        f"{client_ip}:{email}".encode("utf-8")
    ).hexdigest()
    try:
        count = await redis_client.incr(rate_key)
        if count == 1:
            await redis_client.expire(rate_key, 60)
        if count > 8:
            raise HTTPException(status_code=429, detail="Too many live support requests. Please wait a minute and try again.")
    except HTTPException:
        raise
    except Exception:
        pass

    target = (
        await db.execute(select(User).where(User.email == email))
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(
            status_code=404,
            detail="No MyRydeLink account was found for that email address. Check the email or contact support via WhatsApp.",
        )
    if target.account_verified:
        raise HTTPException(
            status_code=400,
            detail="This account is already verified. Please sign in or use MyRydeLink AI for help.",
        )

    agent = await _resolve_live_support_agent(db, target)
    if agent is None:
        raise HTTPException(
            status_code=503,
            detail="No customer support agent is available right now. Please use WhatsApp or email support.",
        )

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=LIVE_SUPPORT_TOKEN_TTL_SECONDS)
    topic = _live_support_topic(target.id, agent.id)
    marker = {
        "user_id": str(target.id),
        "user_name": target.full_name,
        "email": target.email,
        "agent_id": str(agent.id),
        "agent_name": agent.business_name or agent.full_name,
        "topic": topic,
        "requested_at": now.isoformat(),
    }
    try:
        await redis_client.set(
            f"rovanta:support:live:{target.id}",
            json.dumps(marker),
            ex=LIVE_SUPPORT_MARKER_TTL_SECONDS,
        )
    except Exception:
        pass

    await publish_user_event(str(agent.id), "support_live_request", marker)
    await publish_admin_event(
        "support_live_request",
        {
            "user_id": str(target.id),
            "user_name": target.full_name,
            "email": target.email,
            "agent_id": str(agent.id),
            "agent_name": agent.business_name or agent.full_name,
            "topic": topic,
        },
    )

    return {
        "chat_token": generate_chat_token(target, ttl_seconds=LIVE_SUPPORT_TOKEN_TTL_SECONDS),
        "user_id": str(target.id),
        "user_name": target.full_name,
        "email": target.email,
        "agent_id": str(agent.id),
        "agent_name": agent.business_name or agent.full_name,
        "topic": topic,
        "expires_at": expires_at.isoformat(),
    }


@router.get("/live-sessions")
async def list_live_support_sessions(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Suspended/unverified customers that can be paged into a direct realtime support chat."""
    if not _is_support_staff(current_user):
        raise HTTPException(status_code=403, detail="Support Agent or Admin clearance required")

    staff = (
        await db.execute(
            select(User).where(
                or_(
                    User.is_admin.is_(True),
                    User.staff_role.in_(("super_admin", "support_agent", "compliance_officer")),
                )
            )
        )
    ).scalars().all()
    staff = [member for member in staff if _is_support_staff(member)]
    if not staff:
        return []
    default_agent = sorted(staff, key=_live_support_agent_rank)[0]

    suspended_users = (
        await db.execute(
            select(User)
            .where(User.account_verified.is_(False))
            .order_by(desc(User.created_at))
            .limit(80)
        )
    ).scalars().all()

    staff_by_id = {member.id: member for member in staff}
    now = datetime.now(timezone.utc)
    rows: list[dict] = []
    for target in suspended_users:
        agent = staff_by_id.get(target.assigned_support_agent_id) or default_agent
        if not current_user.is_admin and agent.id != current_user.id:
            continue
        topic = _live_support_topic(target.id, agent.id)
        requested_at: str | None = None
        code_active = True
        try:
            raw = await redis_client.get(f"rovanta:support:live:{target.id}")
            if raw:
                marker = json.loads(raw)
                if str(marker.get("agent_id") or "") == str(agent.id):
                    requested_at = marker.get("requested_at")
            code_active = bool(await redis_client.exists(f"rovanta:account-verification:otp:{target.id}"))
        except Exception:
            pass
        expiry = target.account_verification_expires_at
        if expiry is not None and expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        rows.append(
            {
                "user_id": str(target.id),
                "user_name": target.full_name,
                "email": target.email,
                "phone": target.phone,
                "account_type": target.account_type,
                "account_status": "SUSPENDED",
                "account_verified": False,
                "expires_at": expiry.isoformat() if expiry else None,
                "window_expired": bool(expiry is None or expiry <= now),
                "window_open": bool(expiry is not None and expiry > now),
                "code_active": code_active,
                "agent_id": str(agent.id),
                "agent_name": agent.business_name or agent.full_name,
                "topic": topic,
                "requested_at": requested_at,
                "requested": bool(requested_at),
            }
        )
    rows.sort(key=lambda row: (0 if row["requested"] else 1, 0 if row["window_open"] else 1, row["user_name"] or ""))
    return rows

