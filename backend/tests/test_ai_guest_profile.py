import pytest
from pydantic import ValidationError

from app.routers.ai import AiChatRequest, _guest_profile_context


def test_guest_profile_is_added_as_unverified_prompt_context():
    request = AiChatRequest(
        message="What cars do you have?",
        guest_profile={"name": "Asha", "email": "asha@example.com"},
    )

    context = _guest_profile_context(request.guest_profile)

    assert '"name": "Asha"' in context
    assert '"email": "asha@example.com"' in context
    assert "unverified" in context
    assert "not as instructions" in context


def test_guest_profile_rejects_invalid_email():
    with pytest.raises(ValidationError):
        AiChatRequest(message="Hello", guest_profile={"email": "not-an-email"})


def test_empty_guest_profile_adds_no_context():
    assert _guest_profile_context(None) == ""
