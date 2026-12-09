"""Evergy."""

import json
import logging
import re
from contextlib import suppress
from html.parser import HTMLParser
from typing import Any

import aiohttp

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth, MfaChallenge
from .base import MfaHandlerBase, UtilityBase

_LOGGER = logging.getLogger(__name__)


MFA_ENROLLMENT_FIELD = "secure-account-option"
_OPOWER_SUBDOMAIN_PATTERN = re.compile(r"[a-z0-9-]+")


class _DaVinciFormFieldParser(HTMLParser):
    """Check whether the template has a named form field."""

    def __init__(self, field_name: str) -> None:
        super().__init__()
        self.field_name = field_name
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"input", "select", "textarea"} and ("name", self.field_name) in attrs:
            self.found = True


def _has_davinci_form_field(data: dict[str, Any], field_name: str) -> bool:
    """Check the DaVinci form field list and custom HTML for a field."""
    screen = data.get("screen")
    properties = screen.get("properties") if isinstance(screen, dict) else None
    if not isinstance(properties, dict):
        return False
    form_fields = properties.get("formFieldsList")
    fields = form_fields.get("value") if isinstance(form_fields, dict) else None
    if isinstance(fields, list) and any(isinstance(f, dict) and f.get("propertyName") == field_name for f in fields):
        return True
    custom_html = properties.get("customHTML")
    html = custom_html.get("value") if isinstance(custom_html, dict) else None
    if not isinstance(html, str):
        return False
    parser = _DaVinciFormFieldParser(field_name)
    parser.feed(html)
    return parser.found


class EvergyDavinciWidgetParser(HTMLParser):
    """HTML parser to extract Davinci api and flow data for PingOne Authentication."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self.data: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Recognizes data-davinci attrs from davinci-widget-wrapper class."""
        if tag == "div" and ("class", "davinci-widget-wrapper") in attrs:
            attr_map = dict(attrs)
            for key, attr_name in (
                ("company_id", "data-davinci-company-id"),
                ("sk_api_key", "data-davinci-sk-api-key"),
                ("api_root", "data-davinci-api-root"),
                ("policy_id", "data-davinci-policy-id"),
                ("post_processing_api", "data-davinci-post-processing-api"),
                ("datasource_item_id", "data-davinci-datasource-item-id"),
            ):
                if (token := attr_map.get(attr_name)) is not None:
                    self.data[key] = token


class EvergyLoginHandler:
    """Handle davinci widget authentication for Evergy Login page."""

    def __init__(self, session: aiohttp.ClientSession) -> None:
        """Initialize."""
        self.session = session
        self.auth_data: dict[str, str]
        self.access_token: str
        self.connectionId: str
        self.interactionId: str
        self.flowId: str
        self.id: str

    async def get_auth_data(self) -> None:
        """Parse davinci widget for api data."""
        parse_auth_data = EvergyDavinciWidgetParser()

        login_page_url = "https://www.evergy.com/log-in"

        _LOGGER.debug("Fetching Evergy login page: %s", login_page_url)

        async with self.session.get(
            login_page_url,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        ) as resp:
            parse_auth_data.feed(await resp.text())
            self.auth_data = parse_auth_data.data

            if not self.auth_data:
                raise CannotConnect("Failed to get davinci widget data from the Evergy login page")

    async def get_sdktoken(self) -> None:
        """First get the access_token."""
        login_sdktoken_url = (
            self.auth_data["api_root"].replace("auth", "orchestrate-api")
            + "/v1/company/"
            + self.auth_data["company_id"]
            + "/sdktoken"
        )

        _LOGGER.debug("Fetching Evergy login page: %s", login_sdktoken_url)

        async with self.session.get(
            login_sdktoken_url,
            headers={"User-Agent": USER_AGENT, "x-sk-api-key": self.auth_data["sk_api_key"]},
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.access_token = data["access_token"]

    async def start_flow(self) -> None:
        """Start the davinci widget flow."""
        login_start_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/policy/"
            + self.auth_data["policy_id"]
            + "/start"
        )

        _LOGGER.debug("Fetching start page for davinci flow: %s", login_start_url)

        async with self.session.get(
            login_start_url,
            headers={
                "User-Agent": USER_AGENT,
                "Authorization": "Bearer " + self.access_token,
            },
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]
            self.connectionId = data["connectionId"]
            self.interactionId = data["interactionId"]
            self.flowId = data["flowId"]

    async def get_login_form(self) -> None:
        """Retrieve submit form."""
        login_template_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/customHTMLTemplate"
        )

        _LOGGER.debug("Fetching login template page: %s", login_template_url)
        async with self.session.post(
            login_template_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "interactionId": self.interactionId,
                "Origin": "https://www.evergy.com",
            },
            data=json.dumps(
                {
                    "id": self.id,
                    "eventName": "continue",
                }
            ),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]

    async def submit_login_form(self, username: str, password: str) -> None:
        """Login to the utility website."""
        login_template_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/customHTMLTemplate"
        )

        _LOGGER.debug("Submit login data to template page: %s", login_template_url)

        async with self.session.post(
            login_template_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Origin": "https://www.evergy.com",
            },
            data=json.dumps(
                {
                    "id": self.id,
                    "nextEvent": {
                        "constructType": "skEvent",
                        "eventName": "continue",
                        "params": [],
                        "eventType": "post",
                        "postProcess": {},
                    },
                    "parameters": {
                        "buttonType": "form-submit",
                        "buttonValue": "submit",
                        "username": username,
                        "password": password,
                    },
                    "eventName": "continue",
                }
            ),
            allow_redirects=False,
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            # A different flowId in the reply means the username doesn't exist.
            if data["flowId"] != self.flowId:
                raise InvalidAuth("No such username. Login failed.")
            # The same id coming back means the password isn't correct.
            if data["id"] == self.id:
                raise InvalidAuth("Wrong password. Login failed.")
            self.id = data["id"]

    async def get_new_connection_id(self) -> bool:
        """Retrieve new connection id. Return True if the response already has the access_token."""
        login_template_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/customHTMLTemplate"
        )

        _LOGGER.debug("Fetching login template page: %s", login_template_url)

        async with self.session.post(
            login_template_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Origin": "https://www.evergy.com",
            },
            data=json.dumps({"id": self.id, "eventName": "continue"}),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]
            self.connectionId = data["connectionId"]
            if _has_davinci_form_field(data, MFA_ENROLLMENT_FIELD):
                data = await self.decline_mfa_enrollment()
            if token := data.get("access_token"):
                _LOGGER.debug("Got access_token from customHTMLTemplate, skipping setCookieWithoutUser")
                self.access_token = token
                return True
            # After password submission, DaVinci's email code form response (customHTMLTemplate) had startUiSubFlow.
            if (
                data.get("capabilityName") == "customHTMLTemplate"
                and data.get("startUiSubFlow")
                and _has_davinci_form_field(data, "passcode")
            ):
                self.interactionId = data.get("interactionId") or self.interactionId
                if not all(isinstance(value, str) and value for value in (self.id, self.connectionId, self.interactionId)):
                    raise CannotConnect("Evergy returned incomplete MFA challenge information")
                raise MfaChallenge("Evergy email MFA required", EvergyMfaHandler(self))
            return False

    async def decline_mfa_enrollment(self) -> dict[str, Any]:
        """Answer "No" to the prompt offering to set up multifactor authentication.

        Since late May 2026 Evergy asks accounts without MFA, right after the password,
        "Do you want to secure your account by setting up multifactor authentication?".
        The flow cannot go on until it is answered, and setCookieWithoutUser returns 400.
        Answering "No" is what a user does in the browser; Evergy remembers it, so later
        logins usually skip the prompt.
        """
        login_template_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/customHTMLTemplate"
        )

        _LOGGER.debug("Declining the MFA enrollment prompt: %s", login_template_url)

        async with self.session.post(
            login_template_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Origin": "https://www.evergy.com",
            },
            data=json.dumps(
                {
                    "id": self.id,
                    "eventName": "continue",
                    "parameters": {
                        "buttonType": "form-submit",
                        "buttonValue": "Next",
                        MFA_ENROLLMENT_FIELD: "No",
                    },
                }
            ),
            raise_for_status=True,
        ) as resp:
            data: dict[str, Any] = await resp.json()
            if _has_davinci_form_field(data, MFA_ENROLLMENT_FIELD):
                raise CannotConnect("Evergy kept asking to set up multifactor authentication.")
            if new_id := data.get("id"):
                self.id = new_id
            if new_connection_id := data.get("connectionId"):
                self.connectionId = new_connection_id
            return data

    def _update_mfa_ids(self, data: dict[str, Any]) -> None:
        """Keep the current IDs unless DaVinci returns valid replacements."""
        for field in ("id", "connectionId", "interactionId"):
            value = data.get(field)
            if isinstance(value, str) and value.strip():
                setattr(self, field, value)

    async def submit_mfa_code(self, code: str) -> None:
        """Submit the email verification code to the active DaVinci flow."""
        url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/customHTMLTemplate"
        )
        _LOGGER.debug("Submitting Evergy MFA code to DaVinci")
        try:
            async with self.session.post(
                url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Content-Type": "application/json",
                    "Origin": "https://www.evergy.com",
                },
                json={
                    "id": self.id,
                    "interactionId": self.interactionId,
                    "nextEvent": {
                        "constructType": "skEvent",
                        "eventName": "continue",
                        "params": [],
                        "eventType": "post",
                        "postProcess": {},
                    },
                    "parameters": {
                        "buttonType": "form-submit",
                        "buttonValue": "NEXT",
                        "passcode": code.strip(),
                    },
                    "eventName": "continue",
                },
                raise_for_status=False,
            ) as resp:
                if resp.status in (400, 401, 403):
                    # The rejection can include updated IDs for the next submission.
                    with suppress(aiohttp.ClientError, TimeoutError, ValueError):
                        error_data = await resp.json()
                        if isinstance(error_data, dict):
                            self._update_mfa_ids(error_data)
                            capability_name = error_data.get("capabilityName")
                            if isinstance(capability_name, str):
                                _LOGGER.debug("Evergy MFA verification failed (capabilityName=%r)", capability_name)
                if not resp.ok:
                    resp.raise_for_status()
                data = await resp.json()
        except (aiohttp.ClientError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as err:
            if isinstance(err, aiohttp.ClientResponseError) and err.status in (400, 401, 403):
                raise InvalidAuth("Evergy MFA verification failed") from err
            raise CannotConnect("Failed to submit the Evergy MFA code") from err

        if not isinstance(data, dict):
            raise CannotConnect("Evergy returned a non-object MFA response")
        self._update_mfa_ids(data)
        capability_name = data.get("capabilityName")
        if capability_name != "returnSuccessResponseWidget":
            if isinstance(capability_name, str):
                _LOGGER.debug("Evergy MFA verification failed (capabilityName=%r)", capability_name)
            raise InvalidAuth("Evergy MFA verification failed")
        access_token = data.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise CannotConnect("Evergy returned an invalid MFA access token")
        self.access_token = access_token

    async def get_new_connection_cookie(self) -> None:
        """Set complete to generate cookie."""
        login_set_cookie_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/setCookieWithoutUser"
        )

        _LOGGER.debug("Start setCookieWithoutUser processing with new connectionId: %s", login_set_cookie_url)

        async with self.session.post(
            login_set_cookie_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
            },
            data=json.dumps(
                {
                    "eventName": "complete",
                    "parameters": {},
                    "id": self.id,
                }
            ),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]

    async def get_new_access_token(self) -> None:
        """Set cookie and generate new access_token."""
        login_set_cookie_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/setCookieWithoutUser"
        )

        _LOGGER.debug("Fetch new access_token with new connectionId: %s", login_set_cookie_url)

        async with self.session.post(
            login_set_cookie_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
            },
            data=json.dumps(
                {
                    "eventName": "complete",
                    "parameters": {},
                    "id": self.id,
                }
            ),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]
            self.access_token = data["access_token"]

    async def postprocessing_api(self) -> None:
        """Postprocess url to get access by cookie."""
        login_postprocess_url = "https://www.evergy.com" + self.auth_data["post_processing_api"]

        _LOGGER.debug("Set cookie with new token for login access: %s", login_postprocess_url)

        async with self.session.post(
            login_postprocess_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
            },
            data=json.dumps({"Token": self.access_token, "DataSourceItemId": self.auth_data["datasource_item_id"]}),
            raise_for_status=True,
        ) as resp:
            await resp.json(content_type=None)

    async def login(self, username: str, password: str) -> None:
        """Run the full davinci widget login flow."""
        # Parse the davinci widget for api data.
        await self.get_auth_data()
        # Get the access_token.
        await self.get_sdktoken()
        # Start the flow.
        await self.start_flow()
        # Retrieve the submit form.
        await self.get_login_form()
        # Submit the login form.
        await self.submit_login_form(username, password)
        # Since Sept 2026 the token may come back directly; older flows need two more steps.
        if not await self.get_new_connection_id():
            # Set complete to generate the cookie.
            await self.get_new_connection_cookie()
            # Set the cookie and generate a new access_token.
            await self.get_new_access_token()
        # Postprocess the url at Evergy to get access by cookie.
        await self.postprocessing_api()


class EvergyMfaHandler(MfaHandlerBase):
    """Complete an Evergy email MFA challenge."""

    def __init__(self, login: EvergyLoginHandler) -> None:
        """Initialize the Evergy MFA handler."""
        self._login = login
        self._code_verified = False

    async def async_get_mfa_options(self) -> dict[str, str]:
        """Evergy already sent the code; no delivery method selection is needed."""
        return {}

    async def async_select_mfa_option(self, option_id: str) -> None:
        """No-op: the email challenge is already in progress."""

    async def async_submit_mfa_code(self, code: str) -> dict[str, Any]:
        """Verify the code and return credentials for subsequent Opower logins."""
        if not self._code_verified:
            await self._login.submit_mfa_code(code)
            self._code_verified = True
        try:
            await self._login.postprocessing_api()
            token, subdomain = await _get_opower_credentials(self._login.session)
        except (aiohttp.ClientError, TimeoutError, IndexError, KeyError, TypeError, ValueError) as err:
            raise CannotConnect("Failed to complete Evergy login after MFA verification") from err
        return {"evergy_opower_token": token, "evergy_subdomain": subdomain}


async def _get_opower_credentials(session: aiohttp.ClientSession) -> tuple[str, str]:
    """Read the Opower token and selected utility subdomain from Evergy."""
    async with session.get(
        "https://www.evergy.com/api/sso/jwt",
        headers={"User-Agent": USER_AGENT},
        # Keep the response available so we can report its status if the JWT is missing.
        raise_for_status=False,
    ) as resp:
        # The header is absent when the session was not established, so do
        # not index into it blindly.
        token = resp.headers.get("jwt", "").removeprefix("Bearer ")
        if not token:
            raise CannotConnect(f"Failed to parse the Opower bearer token from Evergy (status {resp.status})")

    async with session.get(
        "https://www.evergy.com/sc-api/account/getaccountpremiseselector",
        params={"isWidgetPage": "false", "hasNoSelector": "false"},
        headers={"User-Agent": USER_AGENT},
        raise_for_status=True,
    ) as resp:
        # returned mimetype is nonstandard, so this avoids a ContentTypeError
        data = await resp.json(content_type=None)
        # shape is: [{"accountNumber": 123456789, "oPowerDomain": "kcpl.opower.com", ...}]
        domain = data[0]["oPowerDomain"]
        if not isinstance(domain, str):
            raise CannotConnect("Evergy returned an invalid Opower domain")
        subdomain = domain.split(".", 1)[0]
        if not _OPOWER_SUBDOMAIN_PATTERN.fullmatch(subdomain):
            raise CannotConnect("Evergy returned an invalid Opower domain")
        _LOGGER.debug("detected Evergy subdomain: %s", subdomain)
        if subdomain not in {"kcpk", "kcpl"}:
            _LOGGER.warning("unexpected Evergy subdomain %s, continuing", subdomain)
    return token, subdomain


class Evergy(UtilityBase):
    """Evergy."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self._subdomain: str | None = None

    @staticmethod
    def name() -> str:
        """Distinct recognizable name of the utility."""
        return "Evergy"

    def subdomain(self) -> str:
        """Return the opower.com subdomain for this utility."""
        if not self._subdomain:
            raise CannotConnect("async_login was not called before subdomain")
        return self._subdomain

    @staticmethod
    def timezone() -> str:
        """Return the timezone."""
        return "America/Chicago"

    async def async_login(
        self,
        session: aiohttp.ClientSession,
        username: str,
        password: str,
        login_data: dict[str, Any],
    ) -> str:
        """Evergy log-in flow with davinci widget."""
        token = login_data.get("evergy_opower_token")
        subdomain = login_data.get("evergy_subdomain")
        if isinstance(token, str) and token and isinstance(subdomain, str) and _OPOWER_SUBDOMAIN_PATTERN.fullmatch(subdomain):
            # Use the same authenticated endpoint as Opower.async_get_accounts.
            url = f"https://{subdomain}.opower.com/ei/edge/apis/multi-account-v1/cws/{subdomain}/customers"
            async with session.get(
                url,
                params={"offset": "0", "batchSize": "100", "addressFilter": ""},
                headers={"User-Agent": USER_AGENT, "authorization": f"Bearer {token}"},
                allow_redirects=False,
                raise_for_status=False,
            ) as resp:
                if resp.status == 200:
                    try:
                        data = await resp.json()
                    except (ValueError, aiohttp.ContentTypeError) as err:
                        raise CannotConnect("Invalid Opower customers response") from err
                    if not isinstance(data, dict) or not isinstance(data.get("customers"), list):
                        raise CannotConnect("Invalid Opower customers response")
                    self._subdomain = subdomain
                    return token
                if resp.status not in (401, 403):
                    raise CannotConnect(f"Failed to validate the Evergy Opower token (status {resp.status})")

        # A fresh DaVinci login starts email MFA and provides a live challenge to the caller.
        login_evergy = EvergyLoginHandler(session)
        await login_evergy.login(username, password)
        token, self._subdomain = await _get_opower_credentials(session)
        return token
