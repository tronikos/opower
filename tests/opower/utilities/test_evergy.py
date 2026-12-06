"""Tests for Evergy."""

import json
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import ClientConnectionError

from opower import Opower
from opower.const import USER_AGENT
from opower.exceptions import CannotConnect, MfaChallenge
from opower.utilities.evergy import Evergy, EvergyLoginHandler
from tests.mock_http import MockResponse

CUSTOM_HTML_TEMPLATE = "customHTMLTemplate"
SET_COOKIE = "setCookieWithoutUser"
CUSTOMERS_URL = "https://kcpl.opower.com/ei/edge/apis/multi-account-v1/cws/kcpl/customers"
SAVED_LOGIN = {"evergy_opower_token": "saved-jwt", "evergy_subdomain": "kcpl"}

# Trimmed from the screen Evergy shows after the password when MFA is not set up.
MFA_PROMPT: dict[str, Any] = {
    "id": "id-2",
    "connectionId": "connection-2",
    "capabilityName": "customHTMLTemplate",
    "screen": {
        "name": "HTTP",
        "properties": {
            "formFieldsList": {
                "value": [
                    {"propertyName": "buttonValue"},
                    {"propertyName": "secure-account-option", "value": ""},
                ]
            },
            "customHTML": {
                "value": '<input type="radio" id="secure" name="secure-account-option" value="Yes" required checked>'
                '<input type="radio" id="dont-secure" name="secure-account-option" value="No">'
            },
        },
    },
}


# The same prompt with only the customHTML radio buttons, no formFieldsList entry.
MFA_PROMPT_HTML_ONLY: dict[str, Any] = {
    **MFA_PROMPT,
    "screen": {
        "name": "HTTP",
        "properties": {"customHTML": MFA_PROMPT["screen"]["properties"]["customHTML"]},
    },
}


class _MockResponse:
    """Minimal stand-in for aiohttp.ClientResponse."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    async def json(self, **kwargs: Any) -> dict[str, Any]:
        return self._payload

    async def __aenter__(self) -> "_MockResponse":
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _MockSession:
    """Answers the davinci capability endpoints and records which were called."""

    def __init__(self, template_payload: dict[str, Any] | list[dict[str, Any]]) -> None:
        payloads = template_payload if isinstance(template_payload, list) else [template_payload]
        self._template_payloads = list(payloads)
        self.capabilities: list[str] = []
        self.urls: list[str] = []
        self.bodies: list[dict[str, Any]] = []

    def post(self, url: str, **kwargs: Any) -> _MockResponse:
        capability = url.rsplit("/", 1)[1]
        self.capabilities.append(capability)
        self.urls.append(url)
        self.bodies.append(json.loads(kwargs.get("data") or "{}"))
        if capability == CUSTOM_HTML_TEMPLATE:
            payload = self._template_payloads[0]
            if len(self._template_payloads) > 1:
                self._template_payloads.pop(0)
            return _MockResponse(payload)
        return _MockResponse({"id": "id-2", "access_token": "token-from-set-cookie"})


class TestEvergy(unittest.TestCase):
    """Test public methods inherited from UtilityBase."""

    def test_name(self) -> None:
        """Test name."""
        self.assertEqual("Evergy", Evergy().name())

    def test_timezone(self) -> None:
        """Test timezone."""
        self.assertEqual("America/Chicago", Evergy().timezone())


class TestEvergySavedLogin(unittest.IsolatedAsyncioTestCase):
    """Exercise the saved credentials through the Home Assistant login entry point."""

    async def test_valid_saved_token(self) -> None:
        """Reuse the existing token and subdomain after Opower accepts them."""
        session = MagicMock()
        session.get.return_value = MockResponse(payload={"customers": []})
        api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)

        await api.async_login()

        self.assertEqual(api.utility.subdomain(), "kcpl")
        session.get.assert_called_once_with(
            CUSTOMERS_URL,
            params={"offset": "0", "batchSize": "100", "addressFilter": ""},
            headers={"User-Agent": USER_AGENT, "authorization": "Bearer saved-jwt"},
            allow_redirects=False,
            raise_for_status=False,
        )
        session.post.assert_not_called()

    async def test_rejected_saved_token_starts_email_mfa(self) -> None:
        """Run DaVinci after the token is rejected and use the new challenge to submit a code."""
        for status in (401, 403):
            with self.subTest(status=status):
                session = MagicMock()
                session.get.side_effect = [
                    MockResponse(status=status),
                    MockResponse(
                        text='<div class="davinci-widget-wrapper" data-davinci-company-id="company" '
                        'data-davinci-api-root="https://auth.example.com" data-davinci-sk-api-key="key" '
                        'data-davinci-policy-id="policy" data-davinci-post-processing-api="/postprocess" '
                        'data-davinci-datasource-item-id="source"></div>'
                    ),
                    MockResponse(payload={"access_token": "sdk-token"}),
                    MockResponse(
                        payload={"id": "start", "connectionId": "initial", "interactionId": "initial", "flowId": "flow"}
                    ),
                    MagicMock(
                        __aenter__=AsyncMock(return_value=MagicMock(headers={"jwt": "Bearer new-jwt"})),
                    ),
                    MockResponse(payload=[{"oPowerDomain": "kcpl.opower.com"}]),
                ]
                session.post.side_effect = [
                    MockResponse(payload={"id": "form"}),
                    MockResponse(payload={"id": "after-password", "flowId": "flow"}),
                    MockResponse(
                        payload={
                            "id": "mfa-id",
                            "connectionId": "mfa-connection",
                            "interactionId": "mfa-interaction",
                            "capabilityName": CUSTOM_HTML_TEMPLATE,
                            "startUiSubFlow": True,
                            "screen": {"properties": {"formFieldsList": {"value": [{"propertyName": "passcode"}]}}},
                        }
                    ),
                    MockResponse(
                        payload={"id": "done", "capabilityName": "returnSuccessResponseWidget", "access_token": "fresh"}
                    ),
                    MockResponse(),
                ]
                api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)

                with self.assertRaises(MfaChallenge) as challenge:
                    await api.async_login()

                posts = session.post.call_args_list
                self.assertEqual(len(posts), 3)
                self.assertEqual(json.loads(posts[-1].kwargs["data"])["id"], "after-password")
                mfa = challenge.exception.handler
                self.assertEqual(await mfa.async_get_mfa_options(), {})
                self.assertEqual(
                    await mfa.async_submit_mfa_code("123456"),
                    {"evergy_opower_token": "new-jwt", "evergy_subdomain": "kcpl"},
                )
                submit = session.post.call_args_list[3]
                self.assertIn("/connections/mfa-connection/", submit.args[0])
                self.assertEqual(submit.kwargs["json"]["id"], "mfa-id")
                self.assertEqual(submit.kwargs["json"]["interactionId"], "mfa-interaction")

    async def test_token_check_failure_does_not_start_mfa(self) -> None:
        """Keep HTTP and network failures retryable without sending an MFA email."""
        for failure in (MockResponse(status=429), MockResponse(status=503), ClientConnectionError(), TimeoutError()):
            with self.subTest(failure=failure):
                session = MagicMock()
                session.get.side_effect = [failure]
                api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)

                with self.assertRaises(CannotConnect):
                    await api.async_login()

                session.get.assert_called_once()
                session.post.assert_not_called()

    async def test_missing_saved_subdomain_starts_fresh_login(self) -> None:
        """Incomplete saved data can be recovered through a new login."""
        session = MagicMock()
        with (
            patch.object(EvergyLoginHandler, "login", new_callable=AsyncMock) as login,
            patch("opower.utilities.evergy._get_opower_credentials", return_value=("new-jwt", "kcpl")),
        ):
            result = await Evergy().async_login(session, "user", "pw", {"evergy_opower_token": "saved-jwt"})

        self.assertEqual(result, "new-jwt")
        login.assert_awaited_once_with("user", "pw")
        session.get.assert_not_called()


class TestEvergyLoginHandler(unittest.IsolatedAsyncioTestCase):
    """Test the end of the davinci login flow, after the login form is submitted."""

    async def _login(self, template_payload: dict[str, Any] | list[dict[str, Any]]) -> tuple[EvergyLoginHandler, _MockSession]:
        session = _MockSession(template_payload)
        handler = EvergyLoginHandler(session)  # type: ignore[arg-type]
        handler.auth_data = {"api_root": "https://auth.example.com", "company_id": "company"}
        handler.connectionId = "connection-1"
        handler.id = "id-1"
        handler.access_token = "sdk-token"  # noqa: S105
        with (
            patch.object(handler, "get_auth_data", AsyncMock()),
            patch.object(handler, "get_sdktoken", AsyncMock()),
            patch.object(handler, "start_flow", AsyncMock()),
            patch.object(handler, "get_login_form", AsyncMock()),
            patch.object(handler, "submit_login_form", AsyncMock()),
            patch.object(handler, "postprocessing_api", AsyncMock()) as postprocessing_api,
        ):
            await handler.login("user", "pw")
        postprocessing_api.assert_awaited_once()
        return handler, session

    async def test_token_from_custom_html_template_skips_set_cookie(self) -> None:
        """Since Sept 2026 customHTMLTemplate can return the token directly."""
        handler, session = await self._login(
            {"id": "id-2", "connectionId": "connection-2", "access_token": "token-from-template"}
        )
        self.assertEqual(handler.access_token, "token-from-template")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE])

    async def test_no_token_from_custom_html_template_runs_set_cookie_twice(self) -> None:
        """Without a token the older flow calls setCookieWithoutUser twice."""
        handler, session = await self._login({"id": "id-2", "connectionId": "connection-2"})
        self.assertEqual(handler.access_token, "token-from-set-cookie")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE])

    async def test_empty_token_from_custom_html_template_runs_set_cookie_twice(self) -> None:
        """An empty token is not treated as the shorter flow."""
        handler, session = await self._login({"id": "id-2", "connectionId": "connection-2", "access_token": ""})
        self.assertEqual(handler.access_token, "token-from-set-cookie")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE])

    async def test_other_ui_subflow_does_not_start_email_mfa(self) -> None:
        """A subflow without a passcode field continues through the existing login flow."""
        handler, session = await self._login(
            {
                "id": "id-2",
                "connectionId": "connection-2",
                "capabilityName": CUSTOM_HTML_TEMPLATE,
                "startUiSubFlow": True,
                "screen": {
                    "properties": {
                        "formFieldsList": {"value": [{"propertyName": "profile-name"}]},
                        "customHTML": {"value": '<input name="profile-name" data-name="passcode">'},
                    },
                },
            }
        )
        self.assertEqual(handler.access_token, "token-from-set-cookie")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE])

    async def test_mfa_enrollment_prompt_is_declined(self) -> None:
        """The "set up MFA?" screen is answered No, and its reply carries the token."""
        handler, session = await self._login(
            [MFA_PROMPT, {"id": "id-3", "connectionId": "connection-3", "access_token": "token-after-no"}]
        )
        self.assertEqual(handler.access_token, "token-after-no")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, CUSTOM_HTML_TEMPLATE])
        self.assertEqual(session.bodies[1]["parameters"]["secure-account-option"], "No")
        self.assertEqual(session.bodies[1]["id"], "id-2")
        self.assertIn("/connections/connection-2/", session.urls[1])

    async def test_mfa_enrollment_prompt_detected_from_custom_html_only(self) -> None:
        """The prompt is recognised from its radio buttons when formFieldsList is absent."""
        handler, session = await self._login(
            [MFA_PROMPT_HTML_ONLY, {"id": "id-3", "connectionId": "connection-3", "access_token": "token-after-no"}]
        )
        self.assertEqual(handler.access_token, "token-after-no")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, CUSTOM_HTML_TEMPLATE])
        self.assertEqual(session.bodies[1]["parameters"]["secure-account-option"], "No")

    async def test_null_ids_after_decline_keep_previous_ids(self) -> None:
        """Null id/connectionId in the reply do not overwrite the ones already held."""
        handler, session = await self._login([MFA_PROMPT, {"id": None, "connectionId": None}])
        self.assertEqual(handler.access_token, "token-from-set-cookie")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE])
        self.assertIn("/connections/connection-2/", session.urls[2])

    async def test_mfa_enrollment_prompt_then_older_flow(self) -> None:
        """If declining returns no token, the setCookieWithoutUser steps still run."""
        handler, session = await self._login([MFA_PROMPT, {"id": "id-3", "connectionId": "connection-3"}])
        self.assertEqual(handler.access_token, "token-from-set-cookie")
        self.assertEqual(session.capabilities, [CUSTOM_HTML_TEMPLATE, CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE])

    async def test_mfa_enrollment_prompt_repeated_raises(self) -> None:
        """A prompt that comes back after "No" fails clearly instead of looping."""
        with self.assertRaises(CannotConnect):
            await self._login([MFA_PROMPT, MFA_PROMPT])
