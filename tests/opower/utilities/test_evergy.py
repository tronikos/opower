"""Tests for Evergy."""

import base64
import json
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import ClientConnectionError, ClientResponseError, CookieJar

from opower import Opower
from opower.const import USER_AGENT
from opower.exceptions import CannotConnect, InvalidAuth, MfaChallenge
from opower.utilities.evergy import Evergy, EvergyLoginHandler, EvergyMfaHandler
from tests.mock_http import MockResponse

CUSTOM_HTML_TEMPLATE = "customHTMLTemplate"
SET_COOKIE = "setCookieWithoutUser"
CUSTOMERS_URL = "https://kcpl.opower.com/ei/edge/apis/multi-account-v1/cws/kcpl/customers"
JWT_URL = "https://www.evergy.com/api/sso/jwt"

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


def _test_jwt(issued: int, expires: int) -> str:
    """Build a synthetic JWT for the mock HTTP server."""
    claims = json.dumps({"iat": issued, "exp": expires}).encode()
    payload = base64.urlsafe_b64encode(claims).decode().rstrip("=")
    return f"mock.{payload}.signature"


SAVED_ISSUED = 1_800_000_000
SAVED_EXPIRES = SAVED_ISSUED + 7200
SAVED_TOKEN = _test_jwt(SAVED_ISSUED, SAVED_EXPIRES)
SAVED_LOGIN = {"evergy_opower_token": SAVED_TOKEN, "evergy_subdomain": "kcpl"}
REMEMBERED_LOGIN = {
    **SAVED_LOGIN,
    "extended_session_cookie": "remembered",
    "evergy_remembered_cookie_expires": str(SAVED_EXPIRES + 86400),
}


def _jwt_response(token: str, status: int = 200, *, body: str = "") -> MagicMock:
    response = MagicMock(status=status, headers={"jwt": f"Bearer {token}"}, text=AsyncMock(return_value=body))
    response.__aenter__.return_value = response
    return response


class TestEvergySavedLogin(unittest.IsolatedAsyncioTestCase):
    """Exercise the saved credentials through the Home Assistant login entry point."""

    def setUp(self) -> None:
        """Control the JWT and remembered cookie expiry clock."""
        self.now = SAVED_ISSUED + 1800
        self.enterContext(patch("opower.utilities.evergy.time", side_effect=lambda: self.now))

    def _remembered_login_session(self, replacement: str, cookie: str = "rotated") -> MagicMock:
        """Provide a new DaVinci session that issues a replacement cookie and JWT."""
        session = MagicMock()
        session.cookie_jar = CookieJar()
        session.get.side_effect = [
            _jwt_response("", 500, body='{"Message":"Value cannot be null. Parameter name: sessionValid"}'),
            MockResponse(
                text='<div class="davinci-widget-wrapper" data-davinci-company-id="company" '
                'data-davinci-api-root="https://auth.pingone.com/v1" data-davinci-sk-api-key="key" '
                'data-davinci-policy-id="policy" data-davinci-post-processing-api="/postprocess" '
                'data-davinci-datasource-item-id="source"></div>'
            ),
            MockResponse(payload={"access_token": "sdk-token"}),
            MockResponse(payload={"id": "start", "connectionId": "initial", "interactionId": "interaction", "flowId": "flow"}),
            _jwt_response(replacement),
            MockResponse(payload=[{"oPowerDomain": "kcpl.opower.com"}]),
            MockResponse(payload={"customers": []}),
            MockResponse(
                payload={
                    "customers": [
                        {
                            "uuid": "customer-1",
                            "utilityAccounts": [
                                {"uuid": "account-1", "preferredUtilityAccountId": "test-account", "meterType": "ELEC"}
                            ],
                        }
                    ]
                }
            ),
        ]
        session.post.side_effect = [
            MockResponse(payload={"id": "form"}),
            MockResponse(payload={"id": "password-accepted", "flowId": "flow"}),
            MockResponse(
                payload={
                    "id": "cookie-step",
                    "connectionId": "cookie-connection",
                    "capabilityName": SET_COOKIE,
                    "screen": {
                        "properties": {
                            "cookieName": {"value": "extended_session_cookie"},
                            "cookieValue": {"value": cookie},
                            "setCookieClientSide": {"value": True},
                            "cookieExpiresInSeconds": {"value": 86400},
                        }
                    },
                }
            ),
            MockResponse(payload={"access_token": "verified"}),
            MockResponse(),
        ]
        return session

    async def test_restart_restores_and_rotates_remembered_cookie(self) -> None:
        """Restore credentials saved by an earlier process, with an expired JWT."""
        self.now = SAVED_EXPIRES
        replacement = _test_jwt(self.now, self.now + 7200)
        session = self._remembered_login_session(replacement)
        saved = json.loads(json.dumps(REMEMBERED_LOGIN))
        api = Opower(session, "Evergy", "user", "pw", login_data=saved)

        self.assertEqual(len(session.cookie_jar), 0)
        await api.async_login(allow_mfa=False)
        self.assertEqual([account.id for account in await api.async_get_accounts()], ["test-account"])
        self.assertEqual(saved, REMEMBERED_LOGIN)
        self.assertEqual(
            api.get_evergy_login_data(),
            {
                "evergy_opower_token": replacement,
                "evergy_subdomain": "kcpl",
                "evergy_mfa": True,
                "extended_session_cookie": "rotated",
                "evergy_remembered_cookie_expires": str(self.now + 86400),
            },
        )
        self.assertTrue(json.loads(session.post.call_args_list[1].kwargs["data"])["parameters"]["rememberMe"])
        self.assertEqual(
            session.get.call_args_list[3].kwargs["headers"]["origin-cookies"],
            "%7B%22extended_session_cookie%22%3A%22remembered%22%7D",
        )
        self.assertEqual(session.get.call_args.args[0].partition("?")[0], CUSTOMERS_URL)
        self.assertEqual(session.get.call_args.kwargs["headers"]["authorization"], f"Bearer {replacement}")

        self.now += 12 * 3600
        next_token = _test_jwt(self.now, self.now + 7200)
        restarted_session = self._remembered_login_session(next_token, "rotated-again")
        restarted = Opower(
            restarted_session, "Evergy", "user", "pw", login_data=json.loads(json.dumps(api.get_evergy_login_data()))
        )
        self.assertEqual(len(restarted_session.cookie_jar), 0)
        await restarted.async_login(allow_mfa=False)
        self.assertEqual([account.id for account in await restarted.async_get_accounts()], ["test-account"])
        self.assertEqual(
            restarted_session.get.call_args_list[3].kwargs["headers"]["origin-cookies"],
            "%7B%22extended_session_cookie%22%3A%22rotated%22%7D",
        )
        self.assertEqual(restarted.get_evergy_login_data()["extended_session_cookie"], "rotated-again")
        self.assertEqual(restarted.get_evergy_login_data()["evergy_remembered_cookie_expires"], str(self.now + 86400))

    async def test_remembered_cookie_requiring_mfa_requests_reauth_once(self) -> None:
        """A rejected remembered cookie may trigger one email before Core requests reauth."""
        session = MagicMock()
        session.get.return_value = MockResponse(payload={"customers": []})
        api = Opower(session, "Evergy", "user", "pw", login_data=REMEMBERED_LOGIN)
        await api.async_login(allow_mfa=False)
        self.now = SAVED_EXPIRES
        session.get.return_value = _jwt_response("", 401)
        with patch.object(EvergyLoginHandler, "login", side_effect=MfaChallenge("email", MagicMock())) as login:
            for _ in range(2):
                with self.assertRaisesRegex(InvalidAuth, "reauthentication required"):
                    await api.async_login(allow_mfa=False)
        login.assert_awaited_once_with("user", "pw")
        self.assertEqual(api.get_evergy_login_data(), REMEMBERED_LOGIN)

    async def test_valid_saved_token(self) -> None:
        """Reuse the existing token and subdomain after Opower accepts them."""
        session = MagicMock()
        session.get.return_value = MockResponse(payload={"customers": []})
        api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)

        await api.async_login(allow_mfa=False)

        self.assertEqual(api.utility.subdomain(), "kcpl")
        session.get.assert_called_once_with(
            CUSTOMERS_URL,
            params={"offset": "0", "batchSize": "100", "addressFilter": ""},
            headers={"User-Agent": USER_AGENT, "authorization": f"Bearer {SAVED_TOKEN}"},
            allow_redirects=False,
            raise_for_status=False,
        )
        session.post.assert_not_called()

    async def test_rejected_saved_token_only_starts_email_mfa_interactively(self) -> None:
        """Background retries never reach DaVinci. Manual reauth and CLI login can start MFA."""
        for status, login_options in ((401, {"allow_mfa": True}), (403, {})):
            with self.subTest(status=status):
                session = MagicMock()
                api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)
                reloaded_api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)
                session.get.side_effect = [MockResponse(status=status), _jwt_response("", 401)] * 3

                for background_api in (api, api, reloaded_api):
                    with self.assertRaisesRegex(InvalidAuth, "reauthentication required"):
                        await background_api.async_login(allow_mfa=False)

                self.assertEqual([call.args for call in session.get.call_args_list], [(CUSTOMERS_URL,), (JWT_URL,)] * 3)
                session.post.assert_not_called()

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
                        __aenter__=AsyncMock(return_value=MagicMock(status=200, headers={"jwt": "Bearer new-jwt"})),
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
                with self.assertRaises(MfaChallenge) as challenge:
                    await api.async_login(**login_options)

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
                    await api.async_login(allow_mfa=False)

                session.get.assert_called_once()
                session.post.assert_not_called()

    async def test_invalid_customers_response_does_not_start_mfa(self) -> None:
        """An invalid HTTP 200 response is a connection error even when MFA is allowed."""
        for label, response in (
            ("non-json", MockResponse(content_type="text/html")),
            ("malformed-json", MockResponse(raw_json="{")),
            ("non-object", MockResponse(payload=[])),
            ("missing-customers", MockResponse(payload={})),
            ("invalid-customers", MockResponse(payload={"customers": {}})),
        ):
            with self.subTest(response=label):
                session = MagicMock()
                session.get.return_value = response
                utility = Evergy()

                with self.assertRaisesRegex(CannotConnect, "Invalid Opower customers response"):
                    await utility.async_login(session, "user", "pw", SAVED_LOGIN)

                session.get.assert_called_once()
                session.post.assert_not_called()
                with self.assertRaises(CannotConnect):
                    utility.subdomain()

    async def test_background_login_without_saved_mfa_data(self) -> None:
        """Resume a session even when an older entry has never saved a JWT."""
        session = MagicMock()
        session.get.side_effect = [
            _jwt_response(SAVED_TOKEN),
            MockResponse(payload=[{"oPowerDomain": "kcpl.opower.com"}]),
            MockResponse(payload={"customers": []}),
        ]
        api = Opower(session, "Evergy", "user", "pw")

        await api.async_login(allow_mfa=False)

        self.assertEqual(api.get_evergy_login_data(), {**SAVED_LOGIN, "evergy_mfa": False})
        session.post.assert_not_called()

    async def test_missing_or_expired_cookie_requests_reauth_without_sending_email(self) -> None:
        """Known MFA accounts with no usable cookie skip the DaVinci login."""
        self.now = SAVED_EXPIRES
        for login_data in (SAVED_LOGIN, {**REMEMBERED_LOGIN, "evergy_remembered_cookie_expires": str(self.now)}):
            with self.subTest(has_cookie="extended_session_cookie" in login_data):
                session = MagicMock()
                session.get.return_value = _jwt_response("", 500, body='{"sessionValid":false}')
                api = Opower(session, "Evergy", "user", "pw", login_data=login_data)

                with self.assertRaisesRegex(InvalidAuth, "reauthentication required"):
                    await api.async_login(allow_mfa=False)
                self.assertEqual([call.args[0] for call in session.get.call_args_list], [JWT_URL])
                session.post.assert_not_called()

    async def test_restart_with_generic_jwt_error_remains_retryable(self) -> None:
        """A generic 500 from the session probe should not start DaVinci or reauth."""
        self.now = SAVED_EXPIRES
        for login_data in (SAVED_LOGIN, REMEMBERED_LOGIN):
            with self.subTest(has_cookie="extended_session_cookie" in login_data):
                session = MagicMock(cookie_jar=CookieJar())
                session.get.return_value = _jwt_response("", 500, body="<html>Internal Server Error</html>")
                api = Opower(session, "Evergy", "user", "pw", login_data=login_data)

                with self.assertRaisesRegex(CannotConnect, r"\(status 500\)"):
                    await api.async_login(allow_mfa=False)

                self.assertEqual([call.args[0] for call in session.get.call_args_list], [JWT_URL])
                session.post.assert_not_called()

    async def test_transient_failure_preserves_remembered_login_data(self) -> None:
        """Keep the previous credentials when a replacement JWT cannot be validated."""
        self.now = SAVED_EXPIRES
        replacement = _test_jwt(self.now, self.now + 7200)
        session = self._remembered_login_session(replacement)
        responses = list(session.get.side_effect)
        session.get.side_effect = [responses[6]]
        api = Opower(session, "Evergy", "user", "pw", login_data=REMEMBERED_LOGIN)
        self.now -= 1
        await api.async_login(allow_mfa=False)
        self.now += 1
        session.get.side_effect = [*responses[:6], MockResponse(status=503)]

        with self.assertRaises(CannotConnect):
            await api.async_login(allow_mfa=False)

        self.assertEqual(api.get_evergy_login_data(), REMEMBERED_LOGIN)
        post_count = session.post.call_count
        session.get.side_effect = [_jwt_response(replacement), MockResponse(payload={"customers": []})]
        await api.async_login(allow_mfa=False)
        self.assertEqual(api.get_evergy_login_data()["extended_session_cookie"], "rotated")
        self.assertEqual(api.get_evergy_login_data()["evergy_remembered_cookie_expires"], str(self.now + 86400))
        self.assertEqual(session.post.call_count, post_count)

    async def test_non_mfa_login_can_be_repeated_without_remembered_cookie(self) -> None:
        """An older non-MFA entry and its saved successor can perform password login."""
        session = MagicMock()
        session.get.return_value = MockResponse(payload={"customers": []})
        api = Opower(session, "Evergy", "user", "pw")
        with (
            patch.object(EvergyLoginHandler, "login", new_callable=AsyncMock) as login,
            patch.object(Evergy, "_async_resume_session", return_value=None),
            patch("opower.utilities.evergy._get_opower_credentials", return_value=(SAVED_TOKEN, "kcpl")),
        ):
            await api.async_login(allow_mfa=False)

        login.assert_awaited_once_with("user", "pw")
        self.assertEqual(api.get_evergy_login_data(), {**SAVED_LOGIN, "evergy_mfa": False})
        self.now = SAVED_EXPIRES
        replacement = _test_jwt(self.now, self.now + 7200)
        restarted = Opower(session, "Evergy", "user", "pw", login_data=api.get_evergy_login_data())
        with (
            patch.object(EvergyLoginHandler, "login", new_callable=AsyncMock) as login,
            patch.object(Evergy, "_async_resume_session", return_value=None),
            patch("opower.utilities.evergy._get_opower_credentials", return_value=(replacement, "kcpl")),
        ):
            await restarted.async_login(allow_mfa=False)

        login.assert_awaited_once_with("user", "pw")
        self.assertEqual(restarted.get_evergy_login_data()["evergy_opower_token"], replacement)

    async def test_expired_saved_token_can_be_replaced_on_login(self) -> None:
        """An expired saved bearer still permits recovery with a live session."""
        self.now = SAVED_EXPIRES
        replacement = _test_jwt(self.now, self.now + 7200)
        session = MagicMock()
        session.get.side_effect = [_jwt_response(replacement), MockResponse(payload={"customers": []})]
        api = Opower(session, "Evergy", "user", "pw", login_data=SAVED_LOGIN)

        await api.async_login(allow_mfa=False)
        self.assertEqual(api.get_evergy_login_data()["evergy_opower_token"], replacement)
        self.assertEqual([call.args[0] for call in session.get.call_args_list], [JWT_URL, CUSTOMERS_URL])
        session.post.assert_not_called()

    async def test_missing_saved_subdomain_starts_fresh_login(self) -> None:
        """Incomplete saved data can be recovered through a new login."""
        session = MagicMock()
        session.get.return_value = MockResponse(payload={"customers": []})
        with (
            patch.object(EvergyLoginHandler, "login", new_callable=AsyncMock) as login,
            patch("opower.utilities.evergy._get_opower_credentials", return_value=(SAVED_TOKEN, "kcpl")),
        ):
            result = await Evergy().async_login(session, "user", "pw", {"evergy_opower_token": "saved-jwt"})

        self.assertEqual(result, SAVED_TOKEN)
        login.assert_awaited_once_with("user", "pw")
        session.get.assert_called_once()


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


class TestEvergyMfaHandler(unittest.IsolatedAsyncioTestCase):
    """Test detection and completion of Evergy email MFA."""

    def setUp(self) -> None:
        """Set up the DaVinci handler with an active interaction."""
        self.session = MagicMock()
        self.handler = EvergyLoginHandler(self.session)
        self.handler.auth_data = {"api_root": "https://auth.example", "company_id": "company"}
        self.handler.id = "mfa-id"
        self.handler.connectionId = "mfa-connection"
        self.handler.interactionId = "mfa-interaction"

    async def test_email_mfa_challenge(self) -> None:
        """The DaVinci passcode field starts an email MFA challenge."""
        self.session.post.return_value = MockResponse(
            payload={
                "id": "mfa-id",
                "connectionId": "mfa-connection",
                "interactionId": "mfa-interaction",
                "capabilityName": CUSTOM_HTML_TEMPLATE,
                "startUiSubFlow": True,
                "screen": {"properties": {"customHTML": {"value": "<input name='passcode'>"}}},
            }
        )
        self.handler.id = "previous-id"
        self.handler.connectionId = "previous-connection"
        self.handler.interactionId = "previous-interaction"

        with self.assertRaises(MfaChallenge) as challenge:
            await self.handler.get_new_connection_id()

        mfa = challenge.exception.handler
        self.assertIsInstance(mfa, EvergyMfaHandler)
        self.assertEqual(self.handler.id, "mfa-id")
        self.assertEqual(self.handler.connectionId, "mfa-connection")
        self.assertEqual(self.handler.interactionId, "mfa-interaction")
        self.assertEqual(await mfa.async_get_mfa_options(), {})

    async def test_mfa_code_submission(self) -> None:
        """The trimmed code is sent using the observed DaVinci form payload."""
        self.session.post.return_value = MockResponse(
            payload={"id": "success-id", "capabilityName": "returnSuccessResponseWidget", "access_token": "secret"}
        )

        await self.handler.submit_mfa_code(" 123456\t")

        payload = self.session.post.call_args.kwargs["json"]
        self.assertEqual(payload["parameters"], {"buttonType": "form-submit", "buttonValue": "NEXT", "passcode": "123456"})
        self.assertEqual(payload["interactionId"], "mfa-interaction")
        self.assertEqual(self.handler.access_token, "secret")

    async def test_mfa_can_continue_with_set_cookie(self) -> None:
        """Send a single cookie completion request when the MFA response requests it."""
        for access_token in ("test-token", None):
            with self.subTest(has_token=access_token is not None):
                self.session.post.reset_mock()
                self.handler.id = "mfa-id"
                self.handler.connectionId = "mfa-connection"
                self.session.post.side_effect = [
                    MockResponse(
                        payload={"capabilityName": SET_COOKIE, "id": "complete-id", "connectionId": "complete-connection"}
                    ),
                    MockResponse(
                        payload={"id": "cookie-id", "connectionId": "cookie-connection", "access_token": access_token}
                    ),
                ]

                if access_token is None:
                    with self.assertRaises(CannotConnect):
                        await self.handler.submit_mfa_code("123456")
                else:
                    await self.handler.submit_mfa_code("123456")
                    self.assertEqual(self.handler.access_token, access_token)

                self.assertEqual(self.session.post.call_count, 2)
                call = self.session.post.call_args
                self.assertTrue(call.args[0].endswith(f"/complete-connection/capabilities/{SET_COOKIE}"))
                self.assertEqual(
                    json.loads(call.kwargs["data"]), {"eventName": "complete", "parameters": {}, "id": "complete-id"}
                )
                self.assertEqual(self.handler.connectionId, "cookie-connection")

    async def test_mfa_cookie_retry_does_not_resubmit_code(self) -> None:
        """Retry a transient failure after Evergy has accepted the code."""
        self.session.post.side_effect = [
            MockResponse(payload={"capabilityName": SET_COOKIE, "id": "cookie-id", "connectionId": "cookie-connection"}),
            ClientConnectionError(),
            MockResponse(payload={"access_token": "verified"}),
        ]
        with self.assertRaises(CannotConnect):
            await self.handler.submit_mfa_code("123456")
        await self.handler.submit_mfa_code("123456")
        self.assertEqual(self.handler.access_token, "verified")
        self.assertEqual(
            [call.args[0].rsplit("/", 1)[-1] for call in self.session.post.call_args_list],
            [CUSTOM_HTML_TEMPLATE, SET_COOKIE, SET_COOKIE],
        )

    async def test_remembered_cookie_completion_matches_widget(self) -> None:
        """Pass the cookie and current interaction data when completing the widget step."""
        self.handler.remember_username = True
        self.handler.auth_data.update(
            api_root="https://auth.pingone.com/v1", post_processing_api="/postprocess", datasource_item_id="source"
        )
        self.session.post.side_effect = [
            MockResponse(
                payload={
                    "capabilityName": SET_COOKIE,
                    "id": "complete-id",
                    "connectionId": "complete-connection",
                    "interactionId": "complete-interaction",
                    "interactionToken": "complete-token",
                    "screen": {
                        "properties": {
                            "cookieName": {"value": "extended_session_cookie"},
                            "cookieValue": {"value": "remembered"},
                            "setCookieClientSide": {"value": True},
                            "cookieExpiresInSeconds": {"value": "2592000"},
                            "eventName": {"value": "complete-cookie"},
                        }
                    },
                }
            ),
            MockResponse(payload={"access_token": "finished"}),
            MockResponse(),
        ]

        with (
            patch("opower.utilities.evergy.time", return_value=SAVED_ISSUED),
            patch("opower.utilities.evergy._get_opower_credentials", return_value=(SAVED_TOKEN, "kcpl")),
        ):
            login_data = await EvergyMfaHandler(self.handler).async_submit_mfa_code("123456")

        self.assertEqual(
            login_data,
            {
                **SAVED_LOGIN,
                "extended_session_cookie": "remembered",
                "evergy_remembered_cookie_expires": str(SAVED_ISSUED + 2592000),
            },
        )
        self.assertEqual(self.session.post.call_count, 3)
        request = self.session.post.call_args_list[1].kwargs
        self.assertEqual(json.loads(request["data"]), {"eventName": "complete-cookie", "parameters": {}, "id": "complete-id"})
        self.assertEqual(request["headers"]["origin-cookies"], "%7B%22extended_session_cookie%22%3A%22remembered%22%7D")
        self.assertEqual(request["headers"]["Origin"], "https://www.evergy.com")
        self.assertEqual(request["headers"]["interactionId"], "complete-interaction")
        self.assertEqual(request["headers"]["interactionToken"], "complete-token")
        self.assertFalse(request["allow_redirects"])
        self.assertEqual(self.handler.access_token, "finished")

    async def test_mfa_invalid_code(self) -> None:
        """A rejected code updates the IDs used when the same handler retries."""
        self.session.post.side_effect = [
            MockResponse(
                payload={
                    "id": "retry-id",
                    "connectionId": "retry-connection",
                    "interactionId": "retry-interaction",
                    "capabilityName": CUSTOM_HTML_TEMPLATE,
                }
            ),
            MockResponse(payload={"capabilityName": "returnSuccessResponseWidget", "access_token": "secret"}),
        ]
        mfa = EvergyMfaHandler(self.handler)

        with self.assertRaises(InvalidAuth):
            await mfa.async_submit_mfa_code("000000")

        with (
            patch.object(self.handler, "postprocessing_api", new_callable=AsyncMock),
            patch("opower.utilities.evergy._get_opower_credentials", return_value=("jwt", "kcpl")),
        ):
            await mfa.async_submit_mfa_code("123456")

        self.assertEqual(self.session.post.call_count, 2)
        retry = self.session.post.call_args
        self.assertTrue(retry.args[0].endswith(f"/retry-connection/capabilities/{CUSTOM_HTML_TEMPLATE}"))
        self.assertEqual(retry.kwargs["json"]["id"], "retry-id")
        self.assertEqual(retry.kwargs["json"]["interactionId"], "retry-interaction")
        self.assertEqual(retry.kwargs["json"]["parameters"]["passcode"], "123456")

    async def test_mfa_rejection_logs_capability_without_secrets(self) -> None:
        """Report the capability for both JSON form failures and HTTP auth failures."""
        for status in (200, 400):
            with self.subTest(status=status):
                response = MockResponse(
                    status=status,
                    payload={
                        "capabilityName": CUSTOM_HTML_TEMPLATE,
                        "access_token": "private-token",
                        "message": "private-response-message",
                    },
                )
                self.session.post.return_value = response
                error = ClientResponseError(MagicMock(), (), status=status)

                with (
                    patch.object(response, "raise_for_status", side_effect=error, create=True),
                    self.assertLogs("opower.utilities.evergy", level="DEBUG") as logs,
                    self.assertRaises(InvalidAuth),
                ):
                    await self.handler.submit_mfa_code("123456")

                log = "\n".join(logs.output)
                self.assertIn("Submitting Evergy MFA code to DaVinci", log)
                self.assertIn(f"capabilityName={CUSTOM_HTML_TEMPLATE!r}", log)
                self.assertNotIn("123456", log)
                self.assertNotIn("private-token", log)
                self.assertNotIn("private-response-message", log)

    async def test_mfa_ignores_invalid_ids(self) -> None:
        """Invalid replacement IDs leave the active interaction intact."""
        for invalid in (None, "", " \t", 123):
            with self.subTest(invalid=invalid):
                self.session.post.return_value = MockResponse(
                    payload={
                        "capabilityName": CUSTOM_HTML_TEMPLATE,
                        "id": invalid,
                        "connectionId": invalid,
                        "interactionId": invalid,
                    }
                )

                with self.assertRaises(InvalidAuth):
                    await self.handler.submit_mfa_code("000000")

                self.assertEqual(self.handler.id, "mfa-id")
                self.assertEqual(self.handler.connectionId, "mfa-connection")
                self.assertEqual(self.handler.interactionId, "mfa-interaction")

    async def test_mfa_http_rejection_updates_ids(self) -> None:
        """HTTP auth errors can carry replacement IDs or an unreadable body."""
        for status, response in (
            (400, MockResponse(status=400, payload={"connectionId": "retry-connection"})),
            (401, MockResponse(status=401, raw_json="{")),
            (403, MockResponse(status=403, content_type="text/html")),
        ):
            with self.subTest(status=status):
                self.session.post.return_value = response
                error = ClientResponseError(MagicMock(), (), status=status)
                with (
                    patch.object(response, "raise_for_status", side_effect=error, create=True),
                    self.assertRaises(InvalidAuth) as failure,
                ):
                    await self.handler.submit_mfa_code("000000")

                self.assertIs(failure.exception.__cause__, error)
                self.assertEqual(self.handler.connectionId, "retry-connection")

    async def test_mfa_malformed_json(self) -> None:
        """A malformed JSON response is a connection failure."""
        self.session.post.return_value = MockResponse(raw_json="{")

        with self.assertRaises(CannotConnect):
            await EvergyMfaHandler(self.handler).async_submit_mfa_code("123456")

    async def test_mfa_non_object_json(self) -> None:
        """A JSON response must be an object."""
        for raw_json in ("[]", "null", '"success"', "123", "true"):
            with self.subTest(raw_json=raw_json):
                self.session.post.return_value = MockResponse(raw_json=raw_json)

                with self.assertRaises(CannotConnect):
                    await EvergyMfaHandler(self.handler).async_submit_mfa_code("123456")

    async def test_mfa_success_without_id(self) -> None:
        """A success response can contain a token without replacing the IDs."""
        self.session.post.return_value = MockResponse(
            payload={"capabilityName": "returnSuccessResponseWidget", "access_token": "secret", "connectionId": None}
        )

        await self.handler.submit_mfa_code("123456")

        self.assertEqual(self.handler.access_token, "secret")
        self.assertEqual(self.handler.id, "mfa-id")
        self.assertEqual(self.handler.connectionId, "mfa-connection")

    async def test_mfa_success_requires_valid_access_token(self) -> None:
        """A success response requires a non-empty string token."""
        for token_field in ({}, {"access_token": None}, {"access_token": ""}, {"access_token": 123}):
            with self.subTest(token_field=token_field):
                self.session.post.return_value = MockResponse(
                    payload={"capabilityName": "returnSuccessResponseWidget", **token_field}
                )

                with self.assertRaises(CannotConnect):
                    await self.handler.submit_mfa_code("123456")

    async def test_mfa_submission_error(self) -> None:
        """The MFA handler exposes the appropriate error when code submission fails."""
        for label, error, expected in (
            ("http-400", ClientResponseError(MagicMock(), (), status=400), InvalidAuth),
            ("http-401", ClientResponseError(MagicMock(), (), status=401), InvalidAuth),
            ("http-403", ClientResponseError(MagicMock(), (), status=403), InvalidAuth),
            ("http-500", ClientResponseError(MagicMock(), (), status=500), CannotConnect),
            ("network", ClientConnectionError(), CannotConnect),
            ("timeout", TimeoutError(), CannotConnect),
        ):
            with self.subTest(error=label):
                self.session.post.reset_mock()
                self.session.post.return_value.__aenter__.side_effect = error

                with self.assertRaises(expected) as failure:
                    await EvergyMfaHandler(self.handler).async_submit_mfa_code("000000")

                self.assertIs(failure.exception.__cause__, error)
                self.session.post.assert_called_once()

    async def test_mfa_completion(self) -> None:
        """MFA completion returns token and subdomain for a subsequent login."""
        handler = MagicMock(spec=EvergyLoginHandler)
        handler.session = MagicMock()
        handler.remembered_login = {}
        with patch("opower.utilities.evergy._get_opower_credentials", return_value=("jwt", "kcpl")):
            result = await EvergyMfaHandler(handler).async_submit_mfa_code("123456")

        self.assertEqual(result, {"evergy_opower_token": "jwt", "evergy_subdomain": "kcpl"})
        handler.submit_mfa_code.assert_awaited_once_with("123456")
        handler.postprocessing_api.assert_awaited_once()

    async def test_mfa_completion_rejects_invalid_opower_domains(self) -> None:
        """MFA completion must return a subdomain that can be used from saved login data."""
        for domain in (None, 123, "", ".opower.com", "KCPL.opower.com", "bad_domain.opower.com"):
            with self.subTest(domain=domain):
                jwt_response = MagicMock(status=200, headers={"jwt": "Bearer mock-jwt"})
                jwt_response.__aenter__.return_value = jwt_response
                self.session.get.side_effect = [jwt_response, MockResponse(payload=[{"oPowerDomain": domain}])]

                with (
                    patch.object(self.handler, "submit_mfa_code", new_callable=AsyncMock),
                    patch.object(self.handler, "postprocessing_api", new_callable=AsyncMock),
                    self.assertRaisesRegex(CannotConnect, "invalid Opower domain"),
                ):
                    await EvergyMfaHandler(self.handler).async_submit_mfa_code("123456")

    async def test_mfa_completion_error(self) -> None:
        """Both requests after code verification report failures as CannotConnect."""
        for step in ("postprocessing", "credentials"):
            for label, error in (
                ("http-401", ClientResponseError(MagicMock(), (), status=401)),
                ("network", ClientConnectionError()),
                ("timeout", TimeoutError()),
                ("index-error", IndexError()),
                ("key-error", KeyError()),
                ("type-error", TypeError()),
                ("value-error", ValueError()),
            ):
                with self.subTest(step=step, error=label):
                    handler = MagicMock(spec=EvergyLoginHandler)
                    handler.session = MagicMock()
                    handler.postprocessing_api.side_effect = error if step == "postprocessing" else None

                    with (
                        patch("opower.utilities.evergy._get_opower_credentials", side_effect=error) as get_credentials,
                        self.assertRaises(CannotConnect) as failure,
                    ):
                        await EvergyMfaHandler(handler).async_submit_mfa_code("123456")

                    self.assertIs(failure.exception.__cause__, error)
                    handler.submit_mfa_code.assert_awaited_once_with("123456")
                    handler.postprocessing_api.assert_awaited_once()
                    if step == "credentials":
                        get_credentials.assert_awaited_once_with(handler.session)
                    else:
                        get_credentials.assert_not_called()

    async def test_mfa_completion_retry(self) -> None:
        """Retry either post-MFA failure without sending a second code."""
        for step in ("postprocessing", "credentials"):
            with self.subTest(step=step):
                handler = MagicMock(spec=EvergyLoginHandler)
                handler.session = MagicMock()
                handler.remembered_login = {}
                mfa = EvergyMfaHandler(handler)
                error = CannotConnect("Temporary Evergy failure")
                if step == "postprocessing":
                    handler.postprocessing_api.side_effect = [error, None]
                credentials = ("jwt", "kcpl")

                with patch("opower.utilities.evergy._get_opower_credentials", return_value=credentials) as get_credentials:
                    if step == "credentials":
                        get_credentials.side_effect = [error, credentials]
                    with self.assertRaises(CannotConnect):
                        await mfa.async_submit_mfa_code("123456")
                    result = await mfa.async_submit_mfa_code("123456")

                self.assertEqual(result, {"evergy_opower_token": "jwt", "evergy_subdomain": "kcpl"})
                handler.submit_mfa_code.assert_awaited_once_with("123456")
                self.assertEqual(handler.postprocessing_api.await_count, 2)
                self.assertEqual(get_credentials.await_count, 1 if step == "postprocessing" else 2)
