"""Base Abstract class for American Electric Power."""

import asyncio
import logging
import re
from abc import ABC, abstractmethod
from html.parser import HTMLParser
from typing import Any

import aiohttp

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth

_LOGGER = logging.getLogger(__name__)

# AEP mints the OAuth access token asynchronously after login; ValidToken
# intermittently returns a placeholder (missing/empty token) until it's ready.
_VALID_TOKEN_ATTEMPTS = 5
_VALID_TOKEN_RETRY_DELAY = 2

# A field of an ASP.NET login control, e.g. "ctl00$cphContentMain$ctl00$ctl01$BtnLogin" or
# "ctl00$cphContentMain$ctl00$ctl01$TbUserID$cphContentMain_ctl00_ctl01_TbUserID"; "prefix" names the control.
_LOGIN_FIELD_RE = re.compile(r"^(?P<prefix>.*?)\$(?:TbUserID|TbPassword|CbRememberUserID|BtnLogin)(?:\$.*)?$")
_MAIN_LOGIN_FORM = "cphContentMain"


class AEPLoginParser(HTMLParser):
    """HTML parser to extract login input fields."""

    def __init__(self, username: str, password: str) -> None:
        """Initialize."""
        super().__init__()
        self.inputs: dict[str, str] = {}
        self.username = username
        self.password = password
        self.password_field_found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Try to extract the login input fields."""
        if tag == "input":
            name = ""
            value = ""
            for a in attrs:
                if a[0] == "name" and a[1] is not None:
                    name = a[1]
                if a[0] == "value" and a[1] is not None:
                    value = a[1]
            if "UserID" in name:
                value = self.username
            if "Password" in name:
                value = self.password
                self.password_field_found = True
            self.inputs[name] = value

    def form_data(self) -> dict[str, str]:
        """Return the POST data for a single login form.

        The usage page can hold more than one login control inside its one ASP.NET
        form (the page's own login and a header pop-out login). Posting the fields of
        both, with both submit buttons, makes ASP.NET act on the last button, so the
        main login never runs. Keep only one control's login fields, preferring the
        one in the main content area.
        """
        prefixes: list[str] = []
        for name in self.inputs:
            if (match := _LOGIN_FIELD_RE.match(name)) and match["prefix"] not in prefixes:
                prefixes.append(match["prefix"])
        if len(prefixes) <= 1:
            return dict(self.inputs)
        keep = next((p for p in prefixes if _MAIN_LOGIN_FORM in p), prefixes[0])
        return {
            name: value
            for name, value in self.inputs.items()
            if not ((match := _LOGIN_FIELD_RE.match(name)) and match["prefix"] != keep)
        }


class AEPBase(ABC):
    """Base Abstract class for American Electric Power."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self._subdomain: str | None = None

    def subdomain(self) -> str:
        """Return the opower.com subdomain for this utility."""
        if not self._subdomain:
            raise CannotConnect("async_login was not called before subdomain")
        return self._subdomain

    @staticmethod
    def timezone() -> str:
        """Return the timezone."""
        return "America/New_York"

    @staticmethod
    def uses_graphql_reads() -> bool:
        """AEP's portal serves reads from dsm-graphql-v1.

        Since October 2026 DataBrowser-v1 answers 403 ACCOUNT_ACCESS_FORBIDDEN
        to every AEP request, whatever headers are sent.
        """
        return True

    @staticmethod
    @abstractmethod
    def hostname() -> str:
        """Return the hostname for login."""

    async def async_login(
        self,
        session: aiohttp.ClientSession,
        username: str,
        password: str,
        login_data: dict[str, Any],
    ) -> str:
        """Login in AEP using user/pass and return the Opower access token."""
        # Clear cookies before logging in again, in case old ones are still around
        session.cookie_jar.clear(lambda c: c["domain"].endswith("opower.com"))

        login_parser = AEPLoginParser(username, password)

        # Get the login page and parse the ASP.Net Form Field that have generated names
        usage_url = f"https://www.{self.hostname()}/account/usage/"
        async with session.get(
            usage_url,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        ) as resp:
            text = await resp.text()
            login_parser.feed(text)
            login_parser.close()

        # Post the login page with the user credentials
        async with session.post(
            usage_url,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": usage_url,
            },
            raise_for_status=True,
            data=login_parser.form_data(),
        ) as resp:
            html = await resp.text()

        match = re.search(r'<[^>]*?class="error"[^>]*?>.*?<p>(.*?)</p>', html, re.DOTALL)
        if match:
            raise InvalidAuth(match.group(1).strip())

        match = re.search(r"https://([^.]*).opower.com", html)
        if not match:
            raise CannotConnect("Could not find the opower.com subdomain on the AEP usage page")
        self._subdomain = match.group(1)

        valid_token_url = f"https://www.{self.hostname()}/account/oauth/ValidToken"
        for attempt in range(_VALID_TOKEN_ATTEMPTS):
            async with session.get(
                valid_token_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "X-Requested-With": "XMLHttpRequest",
                    "Referer": usage_url,
                },
                raise_for_status=True,
            ) as token_resp:
                token_data = await token_resp.json()
                if (
                    token_data
                    and isinstance(token_data, list)
                    and (data := token_data[0].get("data"))
                    and data.get("AccessToken")
                ):
                    return str(data["AccessToken"])
            _LOGGER.debug(
                "AEP ValidToken not ready yet (attempt %s/%s); retrying",
                attempt + 1,
                _VALID_TOKEN_ATTEMPTS,
            )
            if attempt < _VALID_TOKEN_ATTEMPTS - 1:
                await asyncio.sleep(_VALID_TOKEN_RETRY_DELAY)

        raise InvalidAuth("Failed to retrieve access token from AEP")
