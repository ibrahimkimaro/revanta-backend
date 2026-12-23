"""Unit tests for Multi-Tenant RBAC permissions and cross-tenant isolation rules."""

from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.tenant_service import (
    effective_member_permissions,
    member_has_permission,
    require_business_access,
    slugify_business_name,
)


def test_role_permission_matrix():
    owner_perms = effective_member_permissions("OWNER")
    assert "*" in owner_perms

    agent_perms = effective_member_permissions("BOOKING_AGENT")
    assert "bookings:manage" in agent_perms
    assert "staff:manage" not in agent_perms
    assert "vehicles:write" not in agent_perms

    finance_perms = effective_member_permissions("FINANCE")
    assert "payments:manage" in finance_perms
    assert "analytics:read" in finance_perms
    assert "vehicles:write" not in finance_perms

    staff_member = SimpleNamespace(role="STAFF", permissions=[], is_active=True)
    assert member_has_permission(staff_member, "bookings:read") is True
    assert member_has_permission(staff_member, "bookings:manage") is False

    inactive_owner = SimpleNamespace(role="OWNER", permissions=[], is_active=False)
    assert member_has_permission(inactive_owner, "bookings:read") is False


def test_slugify_business_name():
    slug = slugify_business_name("Safari Wheels Tanzania Ltd!")
    assert slug.startswith("safari-wheels-tanzania-ltd-")
    assert " " not in slug


@pytest.mark.asyncio
async def test_cross_tenant_access_denied():
    biz_a = SimpleNamespace(id=uuid4(), name="Safari Wheels")
    outsider = SimpleNamespace(id=uuid4(), is_admin=False)

    class _FakeResult:
        def __init__(self, value):
            self._value = value

        def scalar_one_or_none(self):
            return self._value

    class _FakeSession:
        def __init__(self):
            self.calls = 0

        async def execute(self, _stmt):
            self.calls += 1
            # 1st query finds Business; 2nd query finds NO BusinessMember for outsider
            return _FakeResult(biz_a if self.calls == 1 else None)

    with pytest.raises(HTTPException) as exc:
        await require_business_access(_FakeSession(), outsider, biz_a.id, "vehicles:read")
    assert exc.value.status_code == 403
