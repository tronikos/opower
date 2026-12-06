"""Tests for Evergy email MFA support."""

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from opower.exceptions import CannotConnect, InvalidAuth, MfaChallenge
from opower.utilities.evergy import EvergyLoginHandler, EvergyMfaHandler


class FakeResponse:
    """Minimal async HTTP response."""

    def __init__(self, data: dict[str, Any]) -> None:
        """Initialize the fake response."""
        self.data = data

    async def __aenter__(self) -> "FakeResponse":
        """Enter the async context."""
        return self

    async def __aexit__(self, *_args: Any) -> bool:
        """Exit the async context."""
        return False

    async def json(self) -> dict[str, Any]:
        """Return the response data."""
        return self.data


@pytest.mark.asyncio
async def test_email_mfa_challenge() -> None:
    """Email MFA is raised only when the DaVinci response identifies the challenge."""
    session = MagicMock()
    session.post.return_value = FakeResponse(
        {
            "id": "mfa-id",
            "connectionId": "mfa-connection",
            "interactionId": "mfa-interaction",
            "capabilityName": "customHTMLTemplate",
            "startUiSubFlow": True,
            "screen": {"properties": {"customHTML": {"value": "<input name='passcode'>"}}},
        }
    )
    handler = EvergyLoginHandler(session)
    handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
    handler.id = "previous-id"
    handler.connectionId = "previous-connection"
    handler.interactionId = "previous-interaction"

    with pytest.raises(MfaChallenge) as exc:
        await handler.get_new_connection_id()

    assert isinstance(exc.value.handler, EvergyMfaHandler)
    assert handler.id == "mfa-id"
    assert handler.connectionId == "mfa-connection"
    assert handler.interactionId == "mfa-interaction"
    assert await exc.value.handler.async_get_mfa_options() == {}


@pytest.mark.asyncio
async def test_mfa_code_submission() -> None:
    """The code is sent using the observed DaVinci form payload."""
    session = MagicMock()
    session.post.return_value = FakeResponse(
        {"id": "success-id", "capabilityName": "returnSuccessResponseWidget", "access_token": "secret"}
    )
    handler = EvergyLoginHandler(session)
    handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
    handler.id = "mfa-id"
    handler.connectionId = "mfa-connection"
    handler.interactionId = "mfa-interaction"

    await handler.submit_mfa_code(" 123456\t")

    payload = session.post.call_args.kwargs["json"]
    assert payload["parameters"] == {"buttonType": "form-submit", "buttonValue": "NEXT", "passcode": "123456"}
    assert payload["interactionId"] == "mfa-interaction"
    assert handler.access_token == "secret"  # noqa: S105


@pytest.mark.asyncio
async def test_mfa_invalid_code() -> None:
    """A non-successful response rejects the code."""
    session = MagicMock()
    session.post.return_value = FakeResponse({"id": "mfa-id", "capabilityName": "customHTMLTemplate"})
    handler = EvergyLoginHandler(session)
    handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
    handler.id = "mfa-id"
    handler.connectionId = "mfa-connection"
    handler.interactionId = "mfa-interaction"

    with pytest.raises(InvalidAuth):
        await EvergyMfaHandler(handler).async_submit_mfa_code("000000")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        pytest.param(aiohttp.ClientResponseError(MagicMock(), (), status=400), InvalidAuth, id="http-400"),
        pytest.param(aiohttp.ClientResponseError(MagicMock(), (), status=401), InvalidAuth, id="http-401"),
        pytest.param(aiohttp.ClientResponseError(MagicMock(), (), status=403), InvalidAuth, id="http-403"),
        pytest.param(aiohttp.ClientResponseError(MagicMock(), (), status=500), CannotConnect, id="http-500"),
        pytest.param(aiohttp.ClientConnectionError(), CannotConnect, id="network"),
        pytest.param(TimeoutError(), CannotConnect, id="timeout"),
    ],
)
async def test_mfa_submission_error(error: Exception, expected: type[Exception]) -> None:
    """The MFA handler exposes the appropriate error when code submission fails."""
    session = MagicMock()
    session.post.return_value.__aenter__.side_effect = error
    handler = EvergyLoginHandler(session)
    handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
    handler.id = "mfa-id"
    handler.connectionId = "mfa-connection"
    handler.interactionId = "mfa-interaction"

    with pytest.raises(expected) as exc:
        await EvergyMfaHandler(handler).async_submit_mfa_code("000000")

    assert exc.value.__cause__ is error
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_mfa_completion() -> None:
    """MFA completion returns token and subdomain for a subsequent login."""
    handler = MagicMock(spec=EvergyLoginHandler)
    handler.session = MagicMock()
    handler.submit_mfa_code = AsyncMock()
    handler.postprocessing_api = AsyncMock()
    with patch(
        "opower.utilities.evergy._get_opower_credentials",
        new_callable=AsyncMock,
        return_value=("jwt", "kcpl"),
    ):
        result = await EvergyMfaHandler(handler).async_submit_mfa_code("123456")
    assert result == {"evergy_opower_token": "jwt", "evergy_subdomain": "kcpl"}
    handler.submit_mfa_code.assert_awaited_once_with("123456")
    handler.postprocessing_api.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["postprocessing", "credentials"])
@pytest.mark.parametrize(
    "error",
    [
        pytest.param(aiohttp.ClientResponseError(MagicMock(), (), status=401), id="http-401"),
        pytest.param(aiohttp.ClientConnectionError(), id="network"),
        pytest.param(TimeoutError(), id="timeout"),
        pytest.param(IndexError(), id="index-error"),
        pytest.param(KeyError(), id="key-error"),
        pytest.param(TypeError(), id="type-error"),
        pytest.param(ValueError(), id="value-error"),
    ],
)
async def test_mfa_completion_error(step: str, error: Exception) -> None:
    """Both requests after code verification report failures as CannotConnect."""
    handler = MagicMock(spec=EvergyLoginHandler)
    handler.session = MagicMock()
    handler.postprocessing_api.side_effect = error if step == "postprocessing" else None

    with (
        patch("opower.utilities.evergy._get_opower_credentials", side_effect=error) as get_credentials,
        pytest.raises(CannotConnect) as exc,
    ):
        await EvergyMfaHandler(handler).async_submit_mfa_code("123456")

    assert exc.value.__cause__ is error
    handler.submit_mfa_code.assert_awaited_once_with("123456")
    handler.postprocessing_api.assert_awaited_once()
    if step == "credentials":
        get_credentials.assert_awaited_once_with(handler.session)
    else:
        get_credentials.assert_not_called()


@pytest.mark.asyncio
async def test_login_without_mfa() -> None:
    """Existing direct-token logins still complete without MFA."""
    session = MagicMock()
    session.post.return_value = FakeResponse({"id": "done", "connectionId": "next", "access_token": "secret"})
    handler = EvergyLoginHandler(session)
    handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
    handler.id = "previous"
    handler.connectionId = "previous"
    assert await handler.get_new_connection_id() is True
    assert handler.access_token == "secret"  # noqa: S105
