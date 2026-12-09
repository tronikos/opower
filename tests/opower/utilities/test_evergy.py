"""Tests for Evergy."""

import json
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import ClientConnectionError, ClientResponseError

from opower import Opower
from opower.const import USER_AGENT
from opower.exceptions import CannotConnect, InvalidAuth, MfaChallenge
from opower.utilities.evergy import Evergy, EvergyLoginHandler, EvergyMfaHandler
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
        with patch("opower.utilities.evergy._get_opower_credentials", return_value=("jwt", "kcpl")):
            result = await EvergyMfaHandler(handler).async_submit_mfa_code("123456")

        self.assertEqual(result, {"evergy_opower_token": "jwt", "evergy_subdomain": "kcpl"})
        handler.submit_mfa_code.assert_awaited_once_with("123456")
        handler.postprocessing_api.assert_awaited_once()

    async def test_mfa_completion_rejects_invalid_opower_domains(self) -> None:
        """MFA completion must return a subdomain that can be used from saved login data."""
        for domain in (None, 123, "", ".opower.com", "KCPL.opower.com", "bad_domain.opower.com"):
            with self.subTest(domain=domain):
                jwt_response = MagicMock(headers={"jwt": "Bearer mock-jwt"})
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
