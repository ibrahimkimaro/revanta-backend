import re
import secrets
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from uuid import UUID
from app.auth import generate_chat_token, get_current_user
from app.database import get_db
from app.models import Booking, DriverBooking, DriverProfile, Profile, User

router = APIRouter(prefix="/api/chat", tags=["chat"])


class CreateGroupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    topic: str = Field(default="", max_length=180)
    member_ids: list[str] = Field(default_factory=list)


@router.get("/token")
async def chat_token(current_user: User = Depends(get_current_user)):
    return {
        "token": generate_chat_token(current_user),
        "user_id": str(current_user.id),
        "username": current_user.username,
        "name": current_user.business_name or current_user.full_name,
    }


@router.get("/user/{user_id}")
async def get_chat_peer_profile(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    u = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    avatar = u.avatar_url
    if not avatar:
        avatar = (await db.execute(select(DriverProfile.profile_photo_url).where(DriverProfile.user_id == u.id))).scalar_one_or_none()
    if not avatar:
        avatar = (await db.execute(select(Profile.avatar_url).where(Profile.user_id == u.id))).scalar_one_or_none()
    return {
        "peer_id": str(u.id),
        "peer_name": u.business_name or u.full_name if u.account_type == "business" else u.full_name,
        "peer_username": u.username,
        "peer_avatar": avatar,
        "verification_status": u.verification_status,
    }


@router.get("/members")
async def search_members(
    q: str = Query(default=""),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    uid = str(current_user.id)
    stmt = select(User).where(User.id != current_user.id)
    if q.strip():
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                User.full_name.ilike(pat),
                User.username.ilike(pat),
                User.business_name.ilike(pat),
                User.city.ilike(pat),
            )
        )
    rows = (await db.execute(stmt.limit(20))).scalars().all()
    user_ids = [u.id for u in rows]
    prof_avatars = dict(
        (await db.execute(select(Profile.user_id, Profile.avatar_url).where(Profile.user_id.in_(user_ids)))).all()
    ) if user_ids else {}
    drv_avatars = dict(
        (await db.execute(select(DriverProfile.user_id, DriverProfile.profile_photo_url).where(DriverProfile.user_id.in_(user_ids)))).all()
    ) if user_ids else {}
    out = []
    for u in rows:
        pid = str(u.id)
        pair = sorted([uid, pid])
        out.append(
            {
                "topic": f"direct:{pair[0]}_{pair[1]}",
                "peer_id": pid,
                "peer_name": u.business_name or u.full_name if u.account_type == "business" else u.full_name,
                "peer_username": u.username,
                "peer_avatar": u.avatar_url or drv_avatars.get(u.id) or prof_avatars.get(u.id),
                "peer_city": u.city,
                "peer_role": "owner" if u.account_type == "business" else ("driver" if u.account_type == "driver" else "renter"),
                "verification_status": u.verification_status,
                "kind": "direct",
            }
        )
    return {"members": out}


@router.post("/groups")
async def create_group(
    payload: CreateGroupRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    base_slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-")[:40] or "group"
    slug = f"{base_slug}-{secrets.token_hex(3)}"
    uid = str(current_user.id)

    row = (
        await db.execute(
            text(
                """
                INSERT INTO chat_groups (slug, name, topic, created_by)
                VALUES (:slug, :name, :topic, CAST(:uid AS uuid))
                RETURNING id::text, slug, name, topic, created_at
                """
            ),
            {"slug": slug, "name": payload.name.strip(), "topic": payload.topic.strip(), "uid": uid},
        )
    ).mappings().one()

    gid = row["id"]
    member_set = {uid}
    for mid in payload.member_ids:
        if mid and mid != uid:
            member_set.add(mid)

    for mid in member_set:
        role = "admin" if mid == uid else "member"
        await db.execute(
            text(
                """
                INSERT INTO chat_group_members (group_id, user_id, role, status, invited_by, joined_at)
                VALUES (CAST(:gid AS uuid), CAST(:mid AS uuid), :role, 'member', CAST(:uid AS uuid), NOW())
                ON CONFLICT (group_id, user_id) DO NOTHING
                """
            ),
            {"gid": gid, "mid": mid, "role": role, "uid": uid},
        )

    await db.commit()
    return {
        "topic": f"room:{slug}",
        "peer_id": gid,
        "peer_name": row["name"],
        "peer_username": slug,
        "peer_city": row["topic"] or f"{len(member_set)} members",
        "peer_role": "group",
        "kind": "group",
        "members_count": len(member_set),
        "last_message": "Group created",
        "last_at": row["created_at"].isoformat() if row["created_at"] else None,
    }


@router.delete("/conversations")
async def delete_or_clear_conversation(
    topic: str = Query(..., min_length=3),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    uid = str(current_user.id)

    if topic.startswith("room:"):
        slug = topic.removeprefix("room:")
        await db.execute(
            text(
                """
                DELETE FROM chat_group_members
                WHERE user_id = CAST(:uid AS uuid)
                  AND group_id = (SELECT id FROM chat_groups WHERE slug = :slug LIMIT 1)
                """
            ),
            {"uid": uid, "slug": slug},
        )
    else:
        max_id = (
            await db.execute(
                text("SELECT COALESCE(MAX(id), 0) FROM chat_messages WHERE topic = :topic"),
                {"topic": topic},
            )
        ).scalar_one()
        await db.execute(
            text(
                """
                INSERT INTO chat_clears (user_id, topic, up_to, cleared_at)
                VALUES (CAST(:uid AS uuid), :topic, :up_to, NOW())
                ON CONFLICT (user_id, topic) DO UPDATE SET up_to = EXCLUDED.up_to, cleared_at = NOW()
                """
            ),
            {"uid": uid, "topic": topic, "up_to": max_id},
        )

    await db.commit()
    return {"status": "deleted", "topic": topic}


@router.get("/conversations")
async def list_conversations(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    uid = str(current_user.id)

    # 1. Load cleared topics for this user
    clears_rows = (
        await db.execute(
            text("SELECT topic, up_to FROM chat_clears WHERE user_id = CAST(:uid AS uuid)"),
            {"uid": uid},
        )
    ).mappings().all()
    clears_map = {r["topic"]: r["up_to"] for r in clears_rows}

    # 2. Only show real Direct Message conversations where messages have actually been exchanged (respecting chat_clears)
    sql = text(
        """
        WITH my_dms AS (
            SELECT
                id,
                topic,
                CASE WHEN author_id = CAST(:uid AS uuid) THEN recipient_id ELSE author_id END AS peer_id,
                body,
                inserted_at
            FROM chat_messages
            WHERE topic LIKE 'direct:%'
              AND (author_id = CAST(:uid AS uuid) OR recipient_id = CAST(:uid AS uuid))
        ),
        latest AS (
            SELECT DISTINCT ON (topic)
                id, topic, peer_id, body AS last_message, inserted_at AS last_at
            FROM my_dms
            ORDER BY topic, inserted_at DESC
        )
        SELECT
            l.id AS last_msg_id,
            l.topic,
            u.id::text AS peer_id,
            COALESCE(u.business_name, u.full_name) AS peer_name,
            u.username AS peer_username,
            COALESCE(u.avatar_url, dp.profile_photo_url, p.avatar_url) AS peer_avatar,
            u.city AS peer_city,
            u.account_type AS peer_account_type,
            u.verification_status,
            l.last_message,
            l.last_at
        FROM latest l
        JOIN users u ON u.id = l.peer_id
        LEFT JOIN profiles p ON p.user_id = u.id
        LEFT JOIN driver_profiles dp ON dp.user_id = u.id
        ORDER BY l.last_at DESC
        """
    )
    msg_rows = (await db.execute(sql, {"uid": uid})).mappings().all()

    merged: dict[str, dict] = {}
    for r in msg_rows:
        cleared_up_to = clears_map.get(r["topic"], 0)
        is_cleared = r["last_msg_id"] <= cleared_up_to
        if is_cleared:
            continue
        pid = r["peer_id"]
        merged[pid] = {
            "topic": r["topic"],
            "peer_id": pid,
            "peer_name": r["peer_name"],
            "peer_username": r["peer_username"],
            "peer_avatar": r["peer_avatar"],
            "peer_city": r["peer_city"],
            "peer_role": "owner" if r["peer_account_type"] == "business" else ("driver" if r["peer_account_type"] == "driver" else "renter"),
            "kind": "direct",
            "verification_status": r["verification_status"],
            "last_message": r["last_message"],
            "last_at": r["last_at"].isoformat() if hasattr(r["last_at"], "isoformat") else str(r["last_at"]),
        }

    # 4. Load user's accepted group rooms
    group_rows = (
        await db.execute(
            text(
                """
                SELECT
                    g.id::text AS id,
                    g.slug,
                    g.name,
                    g.topic,
                    g.created_at,
                    (SELECT COUNT(*) FROM chat_group_members m2 WHERE m2.group_id = g.id AND m2.status IN ('member', 'accepted')) AS members_count,
                    (SELECT body FROM chat_messages cm WHERE cm.topic = 'room:' || g.slug ORDER BY cm.id DESC LIMIT 1) AS last_message,
                    (SELECT inserted_at FROM chat_messages cm WHERE cm.topic = 'room:' || g.slug ORDER BY cm.id DESC LIMIT 1) AS last_at
                FROM chat_groups g
                JOIN chat_group_members m ON m.group_id = g.id
                WHERE m.user_id = CAST(:uid AS uuid) AND m.status IN ('member', 'accepted')
                ORDER BY g.created_at DESC
                """
            ),
            {"uid": uid},
        )
    ).mappings().all()

    group_items = [
        {
            "topic": f"room:{g['slug']}",
            "peer_id": g["id"],
            "peer_name": g["name"],
            "peer_username": g["slug"],
            "peer_city": g["topic"] or f"{g['members_count']} members",
            "peer_role": "group",
            "kind": "group",
            "members_count": g["members_count"],
            "last_message": g["last_message"] or f"{g['members_count']} members · Group chat",
            "last_at": (
                g["last_at"].isoformat()
                if g["last_at"] and hasattr(g["last_at"], "isoformat")
                else g["created_at"].isoformat() if g["created_at"] else None
            ),
        }
        for g in group_rows
    ]

    conversations = sorted(
        list(merged.values()) + group_items,
        key=lambda item: (1 if item.get("booking_ref") else 0, item.get("last_at") or ""),
        reverse=True,
    )
    existing_ids = set(merged.keys())

    # 5. Role-appropriate suggested contacts
    target_account_type = "individual" if current_user.account_type == "business" else "business"
    peers = (
        await db.execute(
            select(User)
            .where(User.id != current_user.id, User.account_type == target_account_type)
            .limit(10)
        )
    ).scalars().all()

    suggested = []
    for p in peers:
        pid = str(p.id)
        if pid not in existing_ids:
            pair = sorted([uid, pid])
            suggested.append(
                {
                    "topic": f"direct:{pair[0]}_{pair[1]}",
                    "peer_id": pid,
                    "peer_name": p.business_name or p.full_name if target_account_type == "business" else p.full_name,
                    "peer_username": p.username,
                    "peer_avatar": p.avatar_url,
                    "peer_city": p.city,
                    "peer_role": "owner" if target_account_type == "business" else "renter",
                    "kind": "direct",
                    "verification_status": p.verification_status,
                    "last_message": None,
                    "last_at": None,
                }
            )

    return {
        "conversations": conversations,
        "suggested_hosts": suggested,
    }
