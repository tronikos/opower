"""Evergy."""

import base64
import json
import logging
import re
from contextlib import suppress
from html.parser import HTMLParser
from time import time
from typing import Any
from urllib.parse import quote, urlsplit

import aiohttp

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth, MfaChallenge
from .base import MfaHandlerBase, UtilityBase

_LOGGER = logging.getLogger(__name__)

_REMEMBERED_COOKIE = "extended_session_cookie"
_REMEMBERED_COOKIE_EXPIRY = "evergy_remembered_cookie_expires"
_MFA_REQUIRED = "Evergy email MFA reauthentication required"


MFA_ENROLLMENT_FIELD = "secure-account-option"
_OPOWER_SUBDOMAIN_PATTERN = re.compile(r"[a-z0-9-]+")
_JWT_URL = "https://www.evergy.com/api/sso/jwt"


class _EvergySessionUnavailable(CannotConnect):
    """The current HTTP session cannot obtain an Evergy JWT."""


def get_remembered_login_data(login_data: dict[str, Any]) -> dict[str, str]:
    """Return the remembered cookie and expiry if they are still usable."""
    cookie = login_data.get(_REMEMBERED_COOKIE)
    expires = login_data.get(_REMEMBERED_COOKIE_EXPIRY)
    if isinstance(cookie, str) and cookie and isinstance(expires, str):
        with suppress(ValueError):
            if int(expires) > time():
                return {_REMEMBERED_COOKIE: cookie, _REMEMBERED_COOKIE_EXPIRY: expires}
    return {}


def _jwt_is_current(token: str) -> bool:
    """Read exp for renewal scheduling. Opower validates the bearer itself."""
    try:
        _, payload, _ = token.split(".")
        expires = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
    except (ValueError, KeyError, TypeError):
        return False
    return type(expires) in (int, float) and time() < expires < float("inf")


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

    def __init__(self, session: aiohttp.ClientSession, *, remember_username: bool = False) -> None:
        """Initialize."""
        self.session = session
        self.remember_username = remember_username
        self.remembered_login: dict[str, str] = {}
        self._cookie_completion_event = "complete"
        self._mfa_cookie_pending = False
        self.interactionToken: str | None = None
        self.auth_data: dict[str, str]
        self.access_token: str
        self.connectionId: str
        self.interactionId: str
        self.flowId: str
        self.id: str

    def _origin_cookie_headers(self, url: str) -> dict[str, str]:
        """Forward the remembered cookie only to Evergy's PingOne endpoint."""
        target = urlsplit(url)
        cookie = self.remembered_login.get(_REMEMBERED_COOKIE)
        if cookie and target.scheme == "https" and target.netloc == "auth.pingone.com":
            return {"origin-cookies": quote(json.dumps({_REMEMBERED_COOKIE: cookie}, separators=(",", ":")), safe="")}
        return {}

    def _remember_cookie(self, data: dict[str, Any]) -> None:
        """Read the client-side cookie issued by the DaVinci widget."""
        if data.get("capabilityName") != "setCookieWithoutUser":
            return
        screen = data.get("screen")
        properties = screen.get("properties") if isinstance(screen, dict) else None
        if not isinstance(properties, dict):
            return

        def value(name: str) -> Any:
            field = properties.get(name)
            return field.get("value") if isinstance(field, dict) else None

        cookie = value("cookieValue")
        lifetime = value("cookieExpiresInSeconds")
        event = value("eventName")
        self._cookie_completion_event = event if isinstance(event, str) and event else "complete"
        if isinstance(lifetime, str) and lifetime.isascii() and lifetime.isdecimal():
            with suppress(ValueError):
                lifetime = int(lifetime)
        if (
            value("cookieName") == _REMEMBERED_COOKIE
            and value("setCookieClientSide") is True
            and isinstance(cookie, str)
            and cookie.strip()
            and type(lifetime) is int
            and lifetime > 0
        ):
            self.remembered_login = {
                _REMEMBERED_COOKIE: cookie,
                _REMEMBERED_COOKIE_EXPIRY: str(int(time()) + lifetime),
            }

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
                **self._origin_cookie_headers(login_start_url),
            },
            allow_redirects=False,
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]
            self.connectionId = data["connectionId"]
            self.interactionId = data["interactionId"]
            self.flowId = data["flowId"]
            if isinstance(token := data.get("interactionToken"), str):
                self.interactionToken = token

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

        parameters: dict[str, str | bool] = {
            "buttonType": "form-submit",
            "buttonValue": "submit",
            "username": username,
            "password": password,
        }
        if self.remember_username:
            parameters["rememberMe"] = True

        async with self.session.post(
            login_template_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Origin": "https://www.evergy.com",
                **self._origin_cookie_headers(login_template_url),
            },
            allow_redirects=False,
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
                    "parameters": parameters,
                    "eventName": "continue",
                }
            ),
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
                **self._origin_cookie_headers(login_template_url),
            },
            allow_redirects=False,
            data=json.dumps({"id": self.id, "eventName": "continue"}),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self.id = data["id"]
            self.connectionId = data["connectionId"]
            if _has_davinci_form_field(data, MFA_ENROLLMENT_FIELD):
                data = await self.decline_mfa_enrollment()
            if self.remember_username:
                self._update_mfa_ids(data)
            self._remember_cookie(data)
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
        for field in ("id", "connectionId", "interactionId", "interactionToken"):
            value = data.get(field)
            if isinstance(value, str) and value.strip():
                setattr(self, field, value)

    async def submit_mfa_code(self, code: str) -> None:
        """Submit the email verification code to the active DaVinci flow."""
        if self._mfa_cookie_pending:
            await self._complete_mfa_cookie()
            return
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
        if capability_name == "returnSuccessResponseWidget":
            access_token = data.get("access_token")
        elif capability_name == "setCookieWithoutUser" and not _has_davinci_form_field(data, "passcode"):
            self._remember_cookie(data)
            self._mfa_cookie_pending = True
            await self._complete_mfa_cookie()
            return
        else:
            _LOGGER.debug(
                "Evergy MFA verification failed (capabilityName=%r)",
                capability_name if isinstance(capability_name, str) else None,
            )
            raise InvalidAuth("Evergy MFA verification failed")
        if not isinstance(access_token, str) or not access_token:
            raise CannotConnect("Evergy returned an invalid MFA access token")
        self.access_token = access_token

    async def _complete_mfa_cookie(self) -> None:
        """Complete the cookie step without resubmitting an already verified code."""
        try:
            access_token = await self.get_new_connection_cookie()
        except (aiohttp.ClientError, TimeoutError, KeyError, TypeError, ValueError) as err:
            raise CannotConnect("Failed to complete Evergy's cookie step after MFA") from err
        if access_token is None:
            raise CannotConnect("Evergy returned an invalid MFA access token")
        self.access_token = access_token
        self._mfa_cookie_pending = False

    async def get_new_connection_cookie(self) -> str | None:
        """Complete the cookie step and return any access token it provides."""
        login_set_cookie_url = (
            self.auth_data["api_root"]
            + "/"
            + self.auth_data["company_id"]
            + "/davinci/connections/"
            + self.connectionId
            + "/capabilities/setCookieWithoutUser"
        )

        _LOGGER.debug("Start setCookieWithoutUser processing with new connectionId: %s", login_set_cookie_url)

        headers = {
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            **self._origin_cookie_headers(login_set_cookie_url),
        }
        target = urlsplit(login_set_cookie_url)
        if self.remember_username and target.scheme == "https" and target.netloc == "auth.pingone.com":
            headers.setdefault("origin-cookies", "%7B%7D")
            headers["Origin"] = "https://www.evergy.com"
            headers["interactionId"] = self.interactionId
            if self.interactionToken:
                headers["interactionToken"] = self.interactionToken
        async with self.session.post(
            login_set_cookie_url,
            headers=headers,
            allow_redirects=False,
            data=json.dumps(
                {
                    "eventName": self._cookie_completion_event if self.remember_username else "complete",
                    "parameters": {},
                    "id": self.id,
                }
            ),
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
            self._update_mfa_ids(data)
            self._remember_cookie(data)
            access_token = data.get("access_token")
            return access_token if isinstance(access_token, str) and access_token else None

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
                **self._origin_cookie_headers(login_set_cookie_url),
            },
            allow_redirects=False,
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
            self._remember_cookie(data)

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
        # Older flows may require a second cookie completion request.
        if not await self.get_new_connection_id():
            token = await self.get_new_connection_cookie()
            if self.remember_username and token:
                self.access_token = token
            else:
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
        return {"evergy_opower_token": token, "evergy_subdomain": subdomain, **self._login.remembered_login}


async def _get_opower_jwt(session: aiohttp.ClientSession) -> str:
    """Get a bearer using the existing Evergy session."""
    async with session.get(
        _JWT_URL,
        headers={"User-Agent": USER_AGENT},
        allow_redirects=False,
        raise_for_status=False,
    ) as resp:
        _LOGGER.debug("Evergy JWT endpoint HTTP status: %s", resp.status)
        token = resp.headers.get("jwt", "").removeprefix("Bearer ")
        if resp.status != 200 or not token:
            message = f"Failed to parse the Opower bearer token from Evergy (status {resp.status})"
            if resp.status in (200, 401, 403) or 300 <= resp.status < 400:
                raise _EvergySessionUnavailable(message)
            # Evergy can report a missing session as a server error from this endpoint.
            if resp.status == 500 and re.search(r"\bsessionValid\b", await resp.text(errors="replace")):
                raise _EvergySessionUnavailable(message)
            raise CannotConnect(message)
        return token


async def _get_opower_credentials(session: aiohttp.ClientSession) -> tuple[str, str]:
    """Read the Opower token and selected utility subdomain from Evergy."""
    token = await _get_opower_jwt(session)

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


async def _validate_opower_jwt(session: aiohttp.ClientSession, subdomain: str, token: str) -> bool:
    """Check whether the customers endpoint accepts the bearer."""
    url = f"https://{subdomain}.opower.com/ei/edge/apis/multi-account-v1/cws/{subdomain}/customers"
    async with session.get(
        url,
        params={"offset": "0", "batchSize": "100", "addressFilter": ""},
        headers={"User-Agent": USER_AGENT, "authorization": f"Bearer {token}"},
        allow_redirects=False,
        raise_for_status=False,
    ) as resp:
        _LOGGER.debug("Evergy customers validation HTTP status: %s", resp.status)
        if resp.status in (401, 403):
            return False
        if resp.status != 200:
            raise CannotConnect(f"Failed to validate the Evergy Opower token (status {resp.status})")
        try:
            data = await resp.json()
        except (ValueError, aiohttp.ContentTypeError):
            raise CannotConnect("Invalid Opower customers response") from None
        if not isinstance(data, dict) or not isinstance(data.get("customers"), list):
            raise CannotConnect("Invalid Opower customers response")
        return True


class Evergy(UtilityBase):
    """Evergy."""

    def __init__(self, *, remember_username: bool = True) -> None:
        """Initialize."""
        super().__init__()
        self._remember_username = remember_username
        self._subdomain: str | None = None
        self._reauth_required = False
        self._pending_remembered_login: dict[str, str] = {}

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

    async def _async_resume_session(self, session: aiohttp.ClientSession, subdomain: str | None) -> tuple[str, str] | None:
        """Try renewing the JWT using the existing Evergy HTTP session."""
        try:
            if subdomain is None:
                token, subdomain = await _get_opower_credentials(session)
            else:
                token = await _get_opower_jwt(session)
        except _EvergySessionUnavailable:
            return None

        if _jwt_is_current(token) and await _validate_opower_jwt(session, subdomain, token):
            return token, subdomain
        return None

    async def _async_login_with_davinci(
        self, session: aiohttp.ClientSession, username: str, password: str, remembered_login: dict[str, str]
    ) -> tuple[str, str]:
        """Run the password flow and validate the JWT before replacing saved data."""
        handler = EvergyLoginHandler(session, remember_username=self._remember_username)
        handler.remembered_login = remembered_login
        await handler.login(username, password)
        # Keep the rotated cookie for a retry if fetching or validating the JWT fails.
        self._pending_remembered_login = get_remembered_login_data(handler.remembered_login)
        token, subdomain = await _get_opower_credentials(session)
        if not _jwt_is_current(token) or not await _validate_opower_jwt(session, subdomain, token):
            raise CannotConnect("Opower rejected the Evergy JWT after login")
        return token, subdomain

    async def async_login(
        self,
        session: aiohttp.ClientSession,
        username: str,
        password: str,
        login_data: dict[str, Any],
        *,
        allow_mfa: bool = True,
    ) -> str:
        """Reuse a valid JWT or renew it through Evergy's DaVinci flow."""
        token = login_data.get("evergy_opower_token")
        subdomain = login_data.get("evergy_subdomain")
        if not isinstance(subdomain, str) or not _OPOWER_SUBDOMAIN_PATTERN.fullmatch(subdomain):
            subdomain = None
        if (
            isinstance(token, str)
            and subdomain
            and _jwt_is_current(token)
            and await _validate_opower_jwt(session, subdomain, token)
        ):
            self._subdomain = subdomain
            return token

        # Older Core entries only saved login_data for MFA. A password-only
        # login explicitly marks its data so it can fall back to DaVinci.
        mfa_enabled = login_data.get("evergy_mfa", bool(token) or _REMEMBERED_COOKIE in login_data) is True
        if not allow_mfa and self._reauth_required:
            raise InvalidAuth(_MFA_REQUIRED)
        remembered_login = (
            get_remembered_login_data(self._pending_remembered_login or login_data) if self._remember_username else {}
        )
        try:
            resumed = None if allow_mfa else await self._async_resume_session(session, subdomain)
            if resumed is not None:
                token, subdomain = resumed
            else:
                if not allow_mfa and mfa_enabled and not remembered_login:
                    raise InvalidAuth(_MFA_REQUIRED)
                token, subdomain = await self._async_login_with_davinci(session, username, password, remembered_login)
                remembered_login = self._pending_remembered_login
        except MfaChallenge:
            if allow_mfa:
                raise
            self._reauth_required = True
            raise InvalidAuth(_MFA_REQUIRED) from None
        except aiohttp.ClientResponseError as err:
            if err.status in (401, 403):
                raise InvalidAuth("Evergy login was rejected") from None
            raise CannotConnect("Evergy login request failed") from None
        except (aiohttp.ClientError, TimeoutError, IndexError, KeyError, TypeError, ValueError):
            raise CannotConnect("Evergy login request failed") from None

        self._subdomain = subdomain
        self._reauth_required = False
        self._pending_remembered_login = {}
        if not remembered_login:
            login_data.pop(_REMEMBERED_COOKIE, None)
            login_data.pop(_REMEMBERED_COOKIE_EXPIRY, None)
        login_data.update(
            {"evergy_opower_token": token, "evergy_subdomain": subdomain, "evergy_mfa": mfa_enabled, **remembered_login}
        )
        return token
