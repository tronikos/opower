"""Sacramento Municipal Utility District (SMUD)."""

#
# SMUD is a community owned, local monopoly power company in Sacramento, California.
#
# https://smud.org
# https://en.wikipedia.org/wiki/Sacramento_Municipal_Utility_District
# https://www.reddit.com/r/homeassistant/comments/10wnoox/smud_energy_smart_meter_integration/
#
# The web UI for power usage is at:
# https://myaccount.smud.org/manage/opowerresidential/energyusage
#
# OKTA is an enterprise identity/SSO provider
# https://www.okta.com/
#
# To filter FireFox network inspector when logging in:
# `-regexp:woff|beacon|appdynamics|fonts|css|hotjar|usabilla|chat|ico|analytics|promo|nextprofilequestion|trackEvent
# -mime-type:image`
#
# Test with:
# `python -m opower --utility smud --username mysmudloginemail@example.com -v`
#
# Logins linked to several SMUD accounts get an account selection page after sign-in.
# Opower then only serves the selected account. To choose it, pass the SMUD account number
# in login_data, e.g. `--login_data_file smud.json` with `{"account_number": "1234567"}`.
# Without a choice, the first listed account whose energy usage page is available is used.

import logging
from html.parser import HTMLParser
from typing import Any, NamedTuple
from urllib.parse import parse_qs

from aiohttp import ClientResponse, ClientSession
from aiohttp.client_exceptions import ClientResponseError
from yarl import URL

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth
from .base import UtilityBase
from .helpers import Form

_LOGGER = logging.getLogger(__name__)


class SMUDLoginParser(HTMLParser):
    """HTML parser to extract login verification token from SMUD Login page."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self.verification_token: str | None = None
        self.ocis_req_sp: str | None = None
        self.relay_state: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Try to extract the verification token from the login input."""
        attr_map = dict(attrs)
        if tag == "input" and ("name", "__RequestVerificationToken") in attrs:
            token = attr_map.get("value")
            if token is None:
                return
            _LOGGER.debug(
                "SMUD self verify token: %s...%s (%d characters)",
                token[0:5],
                token[-5:],
                len(token),
            )
            self.verification_token = token
        """Try to extract the OCIS_REQ_SP input value from the identity.oraclecloud.com sso HTML"""
        if tag == "input" and ("name", "OCIS_REQ_SP") in attrs:
            token = attr_map.get("value")
            if token is None:
                return
            _LOGGER.debug(
                "OCIS_REQ_SP self verify token: %s...%s (%d characters)",
                token[0:5],
                token[-5:],
                len(token),
            )
            self.ocis_req_sp = token
        """Try to extract the RelayState input value from the smud.okta.com HTML"""
        if tag == "input" and ("name", "RelayState") in attrs:
            token = attr_map.get("value")
            if token is None:
                return
            _LOGGER.debug(
                "RelayState value: %s...%s (%d characters)",
                token[0:5],
                token[-5:],
                len(token),
            )
            self.relay_state = token


class SMUDOktaResponseSamlResponseValueParser(HTMLParser):
    """HTML parser to extract SAMLResponse token from OKTA response for Opower SSO."""

    # <input name="SAMLResponse" type="hidden" value="..."/>
    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self.saml_response: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Try to extract the SAMLResponse value."""
        if tag == "input" and ("name", "SAMLResponse") in attrs:
            self.saml_response = next((value for name, value in attrs if name == "value"), None)


SMUD_HOST = "myaccount.smud.org"
SMUD_ACCOUNT_SELECTION_PATH = "/signin/accountselection"
SMUD_ACCOUNT_SELECTION_URL = f"https://{SMUD_HOST}{SMUD_ACCOUNT_SELECTION_PATH}"
SMUD_ENERGY_USAGE_URL = f"https://{SMUD_HOST}/manage/opowerresidential/energyusage"
# Where the energy usage page sends an account it is not offered for, e.g. a closed account.
SMUD_FEATURE_UNAVAILABLE_PATH = "/manage/user/featureunavailable"
# login_data key holding the SMUD account number to select.
LOGIN_DATA_ACCOUNT_NUMBER = "account_number"
SMUD_IDCS_HOST = "idcs-8d184356671642c58ea38b42e6420ed2.identity.oraclecloud.com"
# Cookies of these domains (and their subdomains) tie the session to the selected account.
SMUD_LOGIN_COOKIE_DOMAINS = ("smud.org", "smud.okta.com", SMUD_IDCS_HOST, "opower.com")


class SMUDAccount(NamedTuple):
    """An account listed on SMUD's account selection page."""

    number: str
    type: str | None


def is_smud_account_selection_url(url: URL) -> bool:
    """Return whether a URL points at SMUD's account selection page (relative URLs included, plain http excluded)."""
    return (
        url.scheme in ("", "https")
        and url.host in (None, SMUD_HOST)
        and url.path.rstrip("/").lower() == SMUD_ACCOUNT_SELECTION_PATH
    )


class SMUDAccountSelectionParser(HTMLParser):
    """HTML parser for the account selection page SMUD shows when a login has several accounts.

    Only the first form posting to /signin/accountselection is collected, and its inputs
    are filtered the way a browser would submit them (see helpers.Form).
    """

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self.form: Form | None = None
        self.accounts: list[SMUDAccount] = []
        self._in_select_form = False

    @property
    def form_action(self) -> str | None:
        """Return the action of the account selection form, if one was found."""
        return self.form.action if self.form else None

    @property
    def form_fields(self) -> dict[str, str]:
        """Return the fields a browser would submit with the account selection form."""
        return dict(self.form.inputs) if self.form else {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Collect the account selection form fields and the listed account numbers."""
        attr_map = dict(attrs)
        if tag == "form":
            # Only the first matching form is used, so a second one cannot mix in its fields.
            self._in_select_form = self.form is None and self._is_select_form_action(attr_map.get("action"))
            if self._in_select_form:
                self.form = Form(attr_map.get("action"))
        elif tag == "input" and self._in_select_form and self.form is not None:
            self.form.add_input(attr_map)
        number = attr_map.get("data-account-number")
        if number and all(known.number != number for known in self.accounts):
            self.accounts.append(SMUDAccount(number, attr_map.get("data-account-type")))

    def handle_endtag(self, tag: str) -> None:
        """Track leaving a form."""
        if tag == "form":
            self._in_select_form = False

    @staticmethod
    def _is_select_form_action(action: str | None) -> bool:
        if not action:
            return False
        try:
            return is_smud_account_selection_url(URL(action))
        except ValueError:
            # A malformed action, likely on an unrelated form.
            return False


class SMUD(UtilityBase):
    """Sacramento Municipal Utility District (SMUD)."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        # Store cookies so we can log what is new after each request.
        self.cookies: dict[str, list[str]] = {}
        # Accounts listed on SMUD's account selection page at the last login (empty for single-account
        # logins), and the one selected. Callers can offer these as the choice for login_data.
        self.accounts: list[SMUDAccount] = []
        self.selected_account: SMUDAccount | None = None

    @staticmethod
    def name() -> str:
        """Distinct recognizable name of the utility."""
        return "Sacramento Municipal Utility District (SMUD)"

    def subdomain(self) -> str:
        """Return the opower.com subdomain for this utility."""
        return "smud"

    @staticmethod
    def timezone() -> str:
        """Return the timezone."""
        return "America/Los_Angeles"

    async def async_login(
        self,
        session: ClientSession,
        username: str,
        password: str,
        login_data: dict[str, Any],
    ) -> None:
        """Login to the utility website and authorize opower."""
        account_number = str(login_data.get(LOGIN_DATA_ACCOUNT_NUMBER) or "").strip() or None

        # The session may be shared and still be logged in with another account. Unless this instance
        # selected the requested one, start over, since the early return below would keep serving the other.
        if account_number is not None and (self.selected_account is None or self.selected_account.number != account_number):
            for domain in SMUD_LOGIN_COOKIE_DOMAINS:
                session.cookie_jar.clear_domain(domain)

        # If we already have a cookie, return early if it is valid.
        if len(session.cookie_jar.filter_cookies(URL("https://smud.opower.com/ei"))) > 0:
            try:
                async with session.get(
                    "https://smud.opower.com/ei/edge/apis/multi-account-v1/cws/smud/customers",
                    headers={"User-Agent": USER_AGENT},
                    raise_for_status=True,
                ):
                    return
            except ClientResponseError:
                _LOGGER.debug("Failed to login to SMUD with existing cookies")
                session.cookie_jar.clear()

        smud_login_page_url = "https://myaccount.smud.org/"

        _LOGGER.debug("Fetching SMUD login page: %s", smud_login_page_url)

        myaccount_response = await session.get(
            smud_login_page_url,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        )

        await self.log_response(myaccount_response, session)

        # Parse the verification token which will be used during login.
        # NB: Although the response cookies contain a `__RequestVerificationToken`, it does not match
        # the one contained in the HTML and results in a 500 server error from SMUD during login.
        login_parser = SMUDLoginParser()
        login_parser.feed(await myaccount_response.text())
        requestVerificationToken = login_parser.verification_token

        _LOGGER.debug("Performing SMUD login to: %s", smud_login_page_url)

        # Do the SMUD login which will set cookies in the session.
        login_response = await session.post(
            smud_login_page_url,
            data={
                "Lang": "en",
                "UserID": username,
                "Password": password,
                "__RequestVerificationToken": requestVerificationToken,
            },
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        )

        await self.log_response(login_response, session)

        okta_login_2_url = await self.async_check_login_response(session, login_response, account_number)

        _LOGGER.debug("Fetching second OKTA login page: %s", okta_login_2_url)

        smud_okta_response = await session.get(
            okta_login_2_url,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        )

        await self.log_response(smud_okta_response, session)

        parser = SMUDOktaResponseSamlResponseValueParser()
        parser.feed(await smud_okta_response.text())
        saml_response = parser.saml_response
        if not saml_response:
            raise CannotConnect("Could not find the SAMLResponse in the SMUD Okta response")

        _LOGGER.debug(
            "Parsed SAMLResponse: %s...%s (%d characters)",
            saml_response[0:5],
            saml_response[-5:],
            len(saml_response),
        )

        # This step is done in the web browser but doesn't seem to matter here.
        smud_ssotransition_url = "https://myaccount.smud.org/signin/ssotransition"

        _LOGGER.debug("Fetching SMUD ssotransition page: %s", smud_ssotransition_url)
        smud_ssotransition_response = await session.get(
            smud_ssotransition_url,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        )

        await self.log_response(smud_ssotransition_response, session)

        # This is the action of the #appForm form in the smud_okta_response HTML.
        opower_sso_url = f"https://{SMUD_IDCS_HOST}/fed/v1/sp/sso"

        _LOGGER.debug("POSTing opower sso page with SAMLResponse: %s", opower_sso_url)

        opower_sso_response = await session.post(
            opower_sso_url,
            data={
                "SAMLResponse": saml_response,
                "RelayState": "https://smud.opower.com/ei/app/myEnergyUse",
            },
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
            allow_redirects=True,
        )
        await self.log_response(opower_sso_response, session)

        login_parser.feed(await opower_sso_response.text())
        ocis_req_sp = login_parser.ocis_req_sp

        identity_oraclecloud_login_url = f"https://{SMUD_IDCS_HOST}/sso/v1/user/login"

        _LOGGER.debug(
            "POSTing opower sso login page with OCIS_REQ_SP: %s",
            identity_oraclecloud_login_url,
        )

        identity_oraclecloud_login_response = await session.post(
            identity_oraclecloud_login_url,
            data={
                "OCIS_REQ_SP": ocis_req_sp,
            },
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
            allow_redirects=True,
            max_redirects=10,
        )

        await self.log_response(identity_oraclecloud_login_response, session)

        okta_saml_request_url = identity_oraclecloud_login_response.real_url
        _LOGGER.debug(
            "RESPONSE from opower sso login page with OCIS_REQ_SP, RelayState: %s",
            okta_saml_request_url,
        )

        return

    async def async_check_login_response(
        self, session: ClientSession, login_response: ClientResponse, account_number: str | None = None
    ) -> str:
        """Raise on bad credentials, select an account if SMUD asks for one, and return the Okta URL to open next."""
        login_response_body = await login_response.text()
        if "could not be authenticated" in login_response_body:
            raise InvalidAuth("Username/Password are invalid")

        self.accounts = []
        self.selected_account = None

        # Logins with more than one account land on an account selection page.
        # Until an account is selected, the energy usage page redirects back to sign-in.
        if is_smud_account_selection_url(login_response.url):
            return await self.async_select_account(session, login_response_body, account_number)

        okta_url = await self.async_open_energy_usage(session)
        if okta_url is None:
            raise CannotConnect("The SMUD energy usage page is not available for this account")
        return okta_url

    async def async_select_account(
        self, session: ClientSession, account_selection_html: str, account_number: str | None = None
    ) -> str:
        """Select an account on SMUD's account selection page and return the Okta URL to open next.

        Opower only serves the selected account. With account_number, that account is selected.
        Otherwise the listed accounts are tried in page order, skipping those whose energy usage
        page is unavailable (e.g. closed accounts, which SMUD keeps listing).
        """
        parser = self._parse_account_selection(account_selection_html)
        self.accounts = list(parser.accounts)

        if account_number is None:
            candidates = self.accounts
        else:
            candidates = [account for account in self.accounts if account.number == account_number]
            if not candidates:
                raise CannotConnect(
                    f"SMUD account number ending in {account_number[-4:]} is not on this login, "
                    f"it has accounts ending in {', '.join(account.number[-4:] for account in self.accounts)}"
                )

        for index, account in enumerate(candidates):
            if index > 0:
                # The previous account was selected, so go back to the selection page for a fresh form.
                parser = await self._async_reopen_account_selection(session)
            await self._async_post_account_selection(session, parser, account)
            okta_url = await self.async_open_energy_usage(session)
            if okta_url is not None:
                self.selected_account = account
                # NB: these are SMUD's account numbers; Opower identifies the account by its own, different number.
                listed_numbers = ", ".join(listed.number[-4:] for listed in self.accounts)
                if account_number is None:
                    # INFO so that users with several accounts can see which one is imported and how to change it.
                    _LOGGER.info(
                        "SMUD login has accounts ending in %s, using the account ending in %s; "
                        "set login_data[%r] to the SMUD account number to choose another",
                        listed_numbers,
                        account.number[-4:],
                        LOGIN_DATA_ACCOUNT_NUMBER,
                    )
                else:
                    _LOGGER.debug(
                        "SMUD login has accounts ending in %s, using the chosen account ending in %s",
                        listed_numbers,
                        account.number[-4:],
                    )
                return okta_url
            _LOGGER.info("SMUD account ending in %s has no energy usage page (e.g. a closed account)", account.number[-4:])

        if account_number is not None:
            raise CannotConnect(f"The SMUD energy usage page is not available for the account ending in {account_number[-4:]}")
        raise CannotConnect(f"The SMUD energy usage page is not available for any of the {len(self.accounts)} accounts")

    async def async_open_energy_usage(self, session: ClientSession) -> str | None:
        """Open the energy usage page and return the Okta URL it redirects to.

        Return None when SMUD does not offer the page for the selected account.
        """
        _LOGGER.debug("Opening SMUD energy usage page: %s", SMUD_ENERGY_USAGE_URL)
        async with session.get(
            SMUD_ENERGY_USAGE_URL,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        ) as energyusage_response:
            await self.log_response(energyusage_response, session)
            if energyusage_response.url.path.rstrip("/").lower() == SMUD_FEATURE_UNAVAILABLE_PATH:
                return None
            return self.get_okta_url_from_response_redirect(energyusage_response)

    @staticmethod
    def _parse_account_selection(account_selection_html: str) -> SMUDAccountSelectionParser:
        parser = SMUDAccountSelectionParser()
        parser.feed(account_selection_html)
        parser.close()
        if not parser.form_action or not parser.accounts:
            raise CannotConnect("Could not parse the SMUD account selection page")
        return parser

    async def _async_reopen_account_selection(self, session: ClientSession) -> SMUDAccountSelectionParser:
        async with session.get(
            SMUD_ACCOUNT_SELECTION_URL,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        ) as selection_page:
            await self.log_response(selection_page, session)
            if not is_smud_account_selection_url(selection_page.url):
                raise CannotConnect(
                    f"Could not return to the SMUD account selection page, it redirected to {selection_page.url.path}"
                )
            return self._parse_account_selection(await selection_page.text())

    async def _async_post_account_selection(
        self, session: ClientSession, parser: SMUDAccountSelectionParser, account: SMUDAccount
    ) -> None:
        data = dict(parser.form_fields)
        data["SelectedAccountNumber"] = account.number
        if account.type:
            data["SelectedAccountType"] = account.type

        async with session.post(
            str(URL(f"https://{SMUD_HOST}/").join(URL(str(parser.form_action)))),
            data=data,
            headers={"User-Agent": USER_AGENT},
            raise_for_status=True,
        ) as selection_response:
            await self.log_response(selection_response, session)
            selection_path = selection_response.url.path

        # A rejected selection lands back on a sign-in page (the selection page itself or the login).
        if selection_path.lower().startswith("/signin"):
            raise CannotConnect(f"SMUD did not accept the account selection, it redirected to {selection_path}")

    @staticmethod
    def get_okta_url_from_response_redirect(energyusage_response: ClientResponse) -> str:
        """Get the OKTA URL to open next from the last redirect of the previous response."""
        # https://smud.okta.com/login/sessionCookieRedirect
        #   ?token=20111...6QJMn
        #   &redirectUrl=https://smud.okta.com/app/sacramentomunicipalutilitydistrict_opower_1/exk2i...cF0x7/sso/saml
        #       ?RelayState=https://smud.opower.com/ei/app/myEnergyUse
        # history holds the intermediate responses only: its last entry is the Okta
        # sessionCookieRedirect hop above, while response.url is where the redirects ended.
        if not energyusage_response.history:
            raise CannotConnect(
                f"SMUD energy usage page did not redirect to Okta, it ended at {energyusage_response.url.path}"
            )

        energyUsageResponseRedirectedFinalUrl = energyusage_response.history[-1].url

        query_parts = parse_qs(energyUsageResponseRedirectedFinalUrl.query_string)

        if "redirectUrl" not in query_parts:
            raise CannotConnect(f"SMUD energy usage page redirected to {energyusage_response.url.path} instead of Okta")

        return str(query_parts["redirectUrl"][0])

    async def log_response(self, response: ClientResponse, session: ClientSession) -> None:
        """Log any redirects and new cookies. Log full HTML when -vv is set."""
        host = response.host  # Is this the request URL or the final redirected url?

        redirects = [r.url for r in response.history]
        if len(redirects) > 1:
            _LOGGER.debug("Performed %d redirects", len(redirects) - 1)
            for redirect in redirects[1:]:
                _LOGGER.debug("-> %s", redirect.__str__())

        if len(session.cookie_jar.filter_cookies(response.url)) > 0:
            response_cookie_names = list(session.cookie_jar.filter_cookies(response.url).keys())
            last_cookie_names = self.cookies.get(host, [])
            response_new_cookie_names = set(response_cookie_names) - set(last_cookie_names)

            if len(response_new_cookie_names) > 0:
                _LOGGER.debug("Set new cookies: `%s`", "`, `".join(response_new_cookie_names))

                self.cookies[host] = last_cookie_names + response_cookie_names

        response_html = await response.text()
        _LOGGER.log(logging.DEBUG - 1, "Response %s:", response.url)
        _LOGGER.log(logging.DEBUG - 1, response_html)
