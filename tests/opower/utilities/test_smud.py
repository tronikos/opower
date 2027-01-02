"""Tests for SMUD."""

import os
import unittest
from collections.abc import Generator
from typing import Any
from unittest.mock import AsyncMock

import aiohttp
import pytest
from dotenv import load_dotenv
from yarl import URL

from opower.exceptions import CannotConnect, InvalidAuth
from opower.utilities.smud import (
    SMUD,
    SMUD_ENERGY_USAGE_URL,
    SMUD_IDCS_HOST,
    SMUDAccount,
    SMUDAccountSelectionParser,
    SMUDLoginParser,
    SMUDOktaResponseSamlResponseValueParser,
)
from tests.mock_http import MockResponse, MockSession

REQUEST_VERIFICATION_TOKEN_HTML_FILENAME = os.path.join(os.path.dirname(__file__), "smud/myAccountResponse.html")
OKTA_SAML_RESPONSE_HTML_FILENAME = os.path.join(os.path.dirname(__file__), "smud/smudOkta.html")
ENV_SECRET_PATH = os.path.join(os.path.dirname(__file__), "../../../.env.secret")


class TestSMUD(unittest.IsolatedAsyncioTestCase):
    """Test public methods inherited from UtilityBase."""

    def test_name(self) -> None:
        """Test name."""
        smud = SMUD()

        self.assertEqual("Sacramento Municipal Utility District (SMUD)", smud.name())

    def test_subdomain(self) -> None:
        """Test subdomain."""
        smud = SMUD()

        self.assertEqual("smud", smud.subdomain())

    def test_timezone(self) -> None:
        """Test timezone."""
        smud = SMUD()

        self.assertEqual("America/Los_Angeles", smud.timezone())

    @pytest.mark.network
    async def test_real_login(self) -> None:
        """Perform a live test against the SMUD, OKTA and Opower websites."""
        load_dotenv(dotenv_path=ENV_SECRET_PATH)

        username = os.getenv("SMUD_USERNAME")
        password = os.getenv("SMUD_PASSWORD")

        if username is None or password is None:
            self.skipTest("Add `SMUD_USERNAME=` and `SMUD_PASSWORD=` to `.env.secret` to run live SMUD test.")

        smud = SMUD()
        session = aiohttp.ClientSession()
        self.addCleanup(session.close)

        await smud.async_login(session, username, password, {})

        # Confirm opower cookies have been set.
        self.assertTrue(len(session.cookie_jar.filter_cookies(URL("https://smud.opower.com/ei"))) > 0)


class TestSMUDLoginParser(unittest.TestCase):
    """Test parsing the Request Verification Token from the SMUD login page."""

    def test_parse(self) -> None:
        """Test finding the input __RequestVerificationToken value."""
        loginParser = SMUDLoginParser()
        with open(REQUEST_VERIFICATION_TOKEN_HTML_FILENAME) as f:
            html = f.read()
        loginParser.feed(html)
        result = loginParser.verification_token
        assert result is not None
        self.assertEqual("O04jy", result[0:5])
        self.assertEqual("5fWQ1", result[-5:])


class TestSMUDOktaResponseSamlResponseValueParser(unittest.TestCase):
    """Test parsing the SamlResponse input value from the OKTA HTML."""

    def test_parse(self) -> None:
        """Test parsing the input SamlResponse value."""
        samlResponseParser = SMUDOktaResponseSamlResponseValueParser()
        with open(OKTA_SAML_RESPONSE_HTML_FILENAME) as f:
            html = f.read()
        samlResponseParser.feed(html)
        result = samlResponseParser.saml_response
        assert result is not None
        self.assertEqual("PD94b", result[0:5])
        self.assertEqual("uc2U+", result[-5:])

    def test_parse_is_independent_of_attribute_order(self) -> None:
        """The value must be looked up by name, not by its position in the tag."""
        for html in (
            '<input name="SAMLResponse" type="hidden" value="TOKEN"/>',
            '<input name="SAMLResponse" value="TOKEN" type="hidden"/>',
            '<input type="hidden" name="SAMLResponse" value="TOKEN"/>',
            '<input name="SAMLResponse" value="TOKEN"/>',
        ):
            with self.subTest(html=html):
                parser = SMUDOktaResponseSamlResponseValueParser()
                parser.feed(html)
                self.assertEqual("TOKEN", parser.saml_response)

    def test_parse_without_saml_response(self) -> None:
        """A page with no SAMLResponse yields None rather than raising."""
        parser = SMUDOktaResponseSamlResponseValueParser()
        parser.feed("<html><body>Login failed</body></html>")
        self.assertIsNone(parser.saml_response)


# A trimmed stand-in for SMUD's account selection page: one form posting to
# /signin/accountselection, an unrelated search form, and one entry per account.
ACCOUNT_SELECTION_HTML = """
<html><body>
<form action="/search" method="get"><input name="q" value="ignored"/></form>
<form action="/signin/accountselection" method="post">
  <input name="__RequestVerificationToken" type="hidden" value="TOKEN"/>
  <input name="SelectedAccountNumber" type="hidden" value=""/>
  <input name="SelectedAccountType" type="hidden" value=""/>
  <input name="RememberChoice" type="checkbox" value="true"/>
  <input name="Continue" type="submit" value="Continue"/>
  <input name="Cancel" type="submit" value="Cancel"/>
  <input name="Reset" type="reset" value="Reset"/>
  <button type="button" data-account-number="1111222233" data-account-type="Residential">Home</button>
  <button type="button" data-account-number="4444555566" data-account-type="Residential">Old home</button>
</form>
</body></html>
"""

ACCOUNT_SELECTION_URL = "https://myaccount.smud.org/signin/accountselection"
OKTA_TARGET = "https://smud.okta.com/app/smud_opower_1/abc/sso/saml?RelayState=x"
FEATURE_UNAVAILABLE_URL = "https://myaccount.smud.org/manage/user/featureunavailable"
DASHBOARD_URL = "https://myaccount.smud.org/manage/dashboard"
LOGIN_URL = "https://myaccount.smud.org/"
SSO_TRANSITION_URL = "https://myaccount.smud.org/signin/ssotransition"
IDCS_SSO_URL = f"https://{SMUD_IDCS_HOST}/fed/v1/sp/sso"
IDCS_LOGIN_URL = f"https://{SMUD_IDCS_HOST}/sso/v1/user/login"
CUSTOMERS_URL = "https://smud.opower.com/ei/edge/apis/multi-account-v1/cws/smud/customers"
LOGIN_HOSTS = ("myaccount.smud.org", "smud.okta.com", SMUD_IDCS_HOST, "smud.opower.com")


class FakeResponse(MockResponse):
    """MockResponse with the url and history attributes smud.py reads."""

    def __init__(self, *, url: str, history: tuple["FakeResponse", ...] = (), **kwargs: Any) -> None:
        """Set the final url and the intermediate redirect responses."""
        super().__init__(real_url=url, **kwargs)
        self.url = URL(url)
        self.history = history

    def __await__(self) -> Generator[None, None, "FakeResponse"]:
        """Support `await session.get(...)` besides `async with`."""
        return self
        yield


def okta_redirect() -> "FakeResponse":
    """Return an energy usage response that went through Okta's sessionCookieRedirect, as for an available account."""
    okta_hop = f"https://smud.okta.com/login/sessionCookieRedirect?token=t&redirectUrl={URL(OKTA_TARGET)!s}"
    return FakeResponse(
        url=OKTA_TARGET,
        history=(FakeResponse(url=SMUD_ENERGY_USAGE_URL), FakeResponse(url=str(URL(okta_hop)))),
    )


def feature_unavailable() -> "FakeResponse":
    """Return an energy usage response for an account SMUD does not offer the page for."""
    return FakeResponse(url=FEATURE_UNAVAILABLE_URL, history=(FakeResponse(url=SMUD_ENERGY_USAGE_URL),))


class SequenceSession(MockSession):
    """MockSession that serves a URL's responses in order, for URLs requested more than once."""

    cookie_jar: aiohttp.CookieJar

    def __init__(self, responses: dict[str, list[FakeResponse]]) -> None:
        """Serve each URL's responses in order."""
        super().__init__({})
        self.queues = responses

    def _handle(self, method: str, url: str, **kwargs: Any) -> MockResponse:
        self.requests.append({"method": method, "url": url, **kwargs})
        return self.queues[url].pop(0)

    def posted_accounts(self) -> list[str]:
        """Return the account numbers posted to the selection page, in order."""
        return [r["data"]["SelectedAccountNumber"] for r in self.requests if r["method"] == "POST"]


def make_smud() -> SMUD:
    """Return a SMUD instance whose response logging is a no-op (MockSession has no cookie jar)."""
    smud = SMUD()
    smud.log_response = AsyncMock()  # type: ignore[method-assign]
    return smud


class TestSMUDAccountSelectionParser(unittest.TestCase):
    """Test parsing SMUD's account selection page."""

    def parse(self, html: str) -> SMUDAccountSelectionParser:
        """Feed html to a new parser."""
        parser = SMUDAccountSelectionParser()
        parser.feed(html)
        parser.close()
        return parser

    def test_multiple_accounts(self) -> None:
        """All accounts are listed in page order, each once, with their type."""
        parser = self.parse(ACCOUNT_SELECTION_HTML + '<a data-account-number="1111222233">again</a>')
        self.assertEqual("/signin/accountselection", parser.form_action)
        self.assertEqual(
            [("1111222233", "Residential"), ("4444555566", "Residential")],
            parser.accounts,
        )

    def test_fields_follow_browser_submission_rules(self) -> None:
        """Unchecked boxes, reset buttons and all but the first submit button are not submitted."""
        parser = self.parse(ACCOUNT_SELECTION_HTML)
        self.assertEqual(
            {
                "__RequestVerificationToken": "TOKEN",
                "SelectedAccountNumber": "",
                "SelectedAccountType": "",
                "Continue": "Continue",
            },
            parser.form_fields,
        )

    def test_only_first_selection_form_is_used(self) -> None:
        """A second form posting to the selection page does not mix in its fields."""
        parser = self.parse(
            '<form action="/signin/accountselection"><input name="a" value="1"/></form>'
            '<form action="/signin/accountselection/"><input name="b" value="2"/></form>'
        )
        self.assertEqual("/signin/accountselection", parser.form_action)
        self.assertEqual({"a": "1"}, parser.form_fields)

    def test_action_variants(self) -> None:
        """Absolute, trailing-slash and differently-cased actions on SMUD's host are recognized."""
        for action in (
            "https://myaccount.smud.org/signin/accountselection",
            "/SignIn/AccountSelection/",
            "/signin/accountselection?returnUrl=%2F",
        ):
            with self.subTest(action=action):
                parser = self.parse(f'<form action="{action}"><input name="a" value="1"/></form>')
                self.assertEqual(action, parser.form_action)
                self.assertEqual({"a": "1"}, parser.form_fields)

    def test_ignores_other_hosts_and_malformed_actions(self) -> None:
        """Forms posting elsewhere, over plain http, or with an unparsable action, are not the selection form."""
        for action in (
            "http://myaccount.smud.org/signin/accountselection",
            "https://evil.example.com/signin/accountselection",
            "http://[invalid/signin/accountselection",
            "",
        ):
            with self.subTest(action=action):
                parser = self.parse(f'<form action="{action}"><input name="a" value="1"/></form>')
                self.assertIsNone(parser.form_action)
                self.assertEqual({}, parser.form_fields)

    def test_missing_form_or_accounts(self) -> None:
        """A page without the form or without accounts yields nothing to submit."""
        no_form = self.parse('<div data-account-number="1111222233"></div>')
        self.assertIsNone(no_form.form_action)
        self.assertEqual([("1111222233", None)], no_form.accounts)

        no_accounts = self.parse('<form action="/signin/accountselection"><input name="a" value="1"/></form>')
        self.assertEqual("/signin/accountselection", no_accounts.form_action)
        self.assertEqual([], no_accounts.accounts)


class TestSMUDAccountSelection(unittest.IsolatedAsyncioTestCase):
    """Test async_check_login_response and async_select_account."""

    async def test_invalid_credentials(self) -> None:
        """SMUD's error text raises InvalidAuth before anything else is requested."""
        session = MockSession({})
        login_response = FakeResponse(
            url="https://myaccount.smud.org/",
            text="Your user ID or password could not be authenticated.",
        )
        with self.assertRaises(InvalidAuth):
            await make_smud().async_check_login_response(session, login_response)  # type: ignore[arg-type]
        self.assertEqual([], session.requests)

    async def test_single_account_passthrough(self) -> None:
        """A login that does not land on the selection page posts nothing and goes on to Okta."""
        session = MockSession({SMUD_ENERGY_USAGE_URL: okta_redirect()})
        login_response = FakeResponse(url=DASHBOARD_URL, text="<html></html>")
        smud = make_smud()
        okta_url = await smud.async_check_login_response(session, login_response)  # type: ignore[arg-type]
        self.assertEqual(OKTA_TARGET, okta_url)
        self.assertEqual([("GET", SMUD_ENERGY_USAGE_URL)], [(r["method"], r["url"]) for r in session.requests])
        self.assertEqual([], smud.accounts)
        self.assertIsNone(smud.selected_account)

    async def test_single_account_unavailable(self) -> None:
        """A single-account login whose energy usage page is unavailable raises CannotConnect."""
        session = MockSession({SMUD_ENERGY_USAGE_URL: feature_unavailable()})
        login_response = FakeResponse(url=DASHBOARD_URL, text="<html></html>")
        with self.assertRaisesRegex(CannotConnect, "not available for this account"):
            await make_smud().async_check_login_response(session, login_response)  # type: ignore[arg-type]

    async def test_multi_account_posts_first_account(self) -> None:
        """The selection page is submitted with the first account and the form's own fields."""
        session = MockSession({ACCOUNT_SELECTION_URL: FakeResponse(url=DASHBOARD_URL), SMUD_ENERGY_USAGE_URL: okta_redirect()})
        for path in ("/signin/accountselection", "/signin/accountselection/", "/SignIn/AccountSelection"):
            with self.subTest(path=path):
                session.requests.clear()
                login_response = FakeResponse(url=f"https://myaccount.smud.org{path}", text=ACCOUNT_SELECTION_HTML)
                smud = make_smud()
                with self.assertLogs("opower.utilities.smud", level="INFO") as logs:
                    okta_url = await smud.async_check_login_response(session, login_response)  # type: ignore[arg-type]
                self.assertEqual(OKTA_TARGET, okta_url)
                self.assertIn("using the account ending in 2233", logs.output[0])
                self.assertEqual(SMUDAccount("1111222233", "Residential"), smud.selected_account)
                self.assertEqual(
                    [SMUDAccount("1111222233", "Residential"), SMUDAccount("4444555566", "Residential")], smud.accounts
                )
                self.assertEqual(
                    [("POST", ACCOUNT_SELECTION_URL), ("GET", SMUD_ENERGY_USAGE_URL)],
                    [(r["method"], r["url"]) for r in session.requests],
                )
                request = session.requests[0]
                self.assertEqual("POST", request["method"])
                self.assertEqual(ACCOUNT_SELECTION_URL, request["url"])
                self.assertEqual(
                    {
                        "__RequestVerificationToken": "TOKEN",
                        "SelectedAccountNumber": "1111222233",
                        "SelectedAccountType": "Residential",
                        "Continue": "Continue",
                    },
                    request["data"],
                )

    async def test_account_without_type(self) -> None:
        """SelectedAccountType keeps the form's value when the account has no type."""
        html = (
            '<form action="/signin/accountselection"><input name="SelectedAccountType" value="X"/></form>'
            '<div data-account-number="1111222233"></div>'
        )
        session = MockSession({ACCOUNT_SELECTION_URL: FakeResponse(url=DASHBOARD_URL), SMUD_ENERGY_USAGE_URL: okta_redirect()})
        await make_smud().async_select_account(session, html)  # type: ignore[arg-type]
        self.assertEqual({"SelectedAccountType": "X", "SelectedAccountNumber": "1111222233"}, session.requests[0]["data"])

    async def test_rejected_selection(self) -> None:
        """Landing back on a sign-in page after the POST raises CannotConnect."""
        for final_url in (ACCOUNT_SELECTION_URL, "https://myaccount.smud.org/signin"):
            with self.subTest(final_url=final_url):
                session = MockSession({ACCOUNT_SELECTION_URL: FakeResponse(url=final_url)})
                with self.assertRaisesRegex(CannotConnect, "did not accept"):
                    await make_smud().async_select_account(session, ACCOUNT_SELECTION_HTML)  # type: ignore[arg-type]

    async def test_unparsable_selection_page(self) -> None:
        """A selection page without the form or without accounts raises CannotConnect without posting."""
        for html in (
            '<div data-account-number="1111222233"></div>',
            '<form action="/signin/accountselection"><input name="a" value="1"/></form>',
        ):
            with self.subTest(html=html):
                session = MockSession({})
                with self.assertRaisesRegex(CannotConnect, "Could not parse"):
                    await make_smud().async_select_account(session, html)  # type: ignore[arg-type]
                self.assertEqual([], session.requests)

    async def test_skips_unavailable_account(self) -> None:
        """An account without an energy usage page (e.g. closed) is skipped for the next listed one."""
        session = SequenceSession(
            {
                ACCOUNT_SELECTION_URL: [
                    FakeResponse(url=DASHBOARD_URL),
                    FakeResponse(url=ACCOUNT_SELECTION_URL, text=ACCOUNT_SELECTION_HTML.replace("TOKEN", "TOKEN2")),
                    FakeResponse(url=DASHBOARD_URL),
                ],
                SMUD_ENERGY_USAGE_URL: [feature_unavailable(), okta_redirect()],
            }
        )
        smud = make_smud()
        okta_url = await smud.async_select_account(session, ACCOUNT_SELECTION_HTML)  # type: ignore[arg-type]
        self.assertEqual(OKTA_TARGET, okta_url)
        self.assertEqual(["1111222233", "4444555566"], session.posted_accounts())
        self.assertEqual(
            [
                ("POST", ACCOUNT_SELECTION_URL),
                ("GET", SMUD_ENERGY_USAGE_URL),
                ("GET", ACCOUNT_SELECTION_URL),
                ("POST", ACCOUNT_SELECTION_URL),
                ("GET", SMUD_ENERGY_USAGE_URL),
            ],
            [(r["method"], r["url"]) for r in session.requests],
        )
        # The second selection uses the reopened page's form, not the stale one.
        self.assertEqual("TOKEN2", session.requests[3]["data"]["__RequestVerificationToken"])
        self.assertEqual(SMUDAccount("4444555566", "Residential"), smud.selected_account)

    async def test_no_available_account(self) -> None:
        """When no listed account has an energy usage page, CannotConnect says so."""
        session = SequenceSession(
            {
                ACCOUNT_SELECTION_URL: [
                    FakeResponse(url=DASHBOARD_URL),
                    FakeResponse(url=ACCOUNT_SELECTION_URL, text=ACCOUNT_SELECTION_HTML),
                    FakeResponse(url=DASHBOARD_URL),
                ],
                SMUD_ENERGY_USAGE_URL: [feature_unavailable(), feature_unavailable()],
            }
        )
        smud = make_smud()
        with self.assertRaisesRegex(CannotConnect, "not available for any of the 2 accounts"):
            await smud.async_select_account(session, ACCOUNT_SELECTION_HTML)  # type: ignore[arg-type]
        self.assertIsNone(smud.selected_account)

    async def test_reopen_selection_page_fails(self) -> None:
        """If SMUD does not show the selection page again, CannotConnect names where it went."""
        session = SequenceSession(
            {
                ACCOUNT_SELECTION_URL: [FakeResponse(url=DASHBOARD_URL), FakeResponse(url=DASHBOARD_URL)],
                SMUD_ENERGY_USAGE_URL: [feature_unavailable()],
            }
        )
        with self.assertRaisesRegex(CannotConnect, "Could not return to the SMUD account selection page"):
            await make_smud().async_select_account(session, ACCOUNT_SELECTION_HTML)  # type: ignore[arg-type]

    async def test_chosen_account(self) -> None:
        """With an account number, that account is selected directly, even if it is not listed first."""
        session = SequenceSession(
            {ACCOUNT_SELECTION_URL: [FakeResponse(url=DASHBOARD_URL)], SMUD_ENERGY_USAGE_URL: [okta_redirect()]}
        )
        smud = make_smud()
        # The INFO hint about choosing an account is for users who have not chosen one.
        with self.assertNoLogs("opower.utilities.smud", level="INFO"):
            okta_url = await smud.async_select_account(session, ACCOUNT_SELECTION_HTML, "4444555566")  # type: ignore[arg-type]
        self.assertEqual(OKTA_TARGET, okta_url)
        self.assertEqual(["4444555566"], session.posted_accounts())
        self.assertEqual(SMUDAccount("4444555566", "Residential"), smud.selected_account)

    async def test_chosen_account_unavailable(self) -> None:
        """A chosen account without an energy usage page raises CannotConnect instead of using another one."""
        session = SequenceSession(
            {ACCOUNT_SELECTION_URL: [FakeResponse(url=DASHBOARD_URL)], SMUD_ENERGY_USAGE_URL: [feature_unavailable()]}
        )
        with self.assertRaisesRegex(CannotConnect, "not available for the account ending in 5566"):
            await make_smud().async_select_account(session, ACCOUNT_SELECTION_HTML, "4444555566")  # type: ignore[arg-type]
        self.assertEqual(["4444555566"], session.posted_accounts())

    async def test_chosen_account_not_listed(self) -> None:
        """A chosen account that is not on the login raises CannotConnect listing the accounts, without posting."""
        session = SequenceSession({})
        smud = make_smud()
        with self.assertRaisesRegex(
            CannotConnect, "ending in 9999 is not on this login, it has accounts ending in 2233, 5566"
        ):
            await smud.async_select_account(session, ACCOUNT_SELECTION_HTML, "0000009999")  # type: ignore[arg-type]
        self.assertEqual([], session.requests)
        self.assertEqual(2, len(smud.accounts))

    async def test_account_number_from_login_data(self) -> None:
        """async_check_login_response passes the chosen account through to the selection."""
        session = SequenceSession(
            {ACCOUNT_SELECTION_URL: [FakeResponse(url=DASHBOARD_URL)], SMUD_ENERGY_USAGE_URL: [okta_redirect()]}
        )
        login_response = FakeResponse(url=ACCOUNT_SELECTION_URL, text=ACCOUNT_SELECTION_HTML)
        await make_smud().async_check_login_response(session, login_response, "4444555566")  # type: ignore[arg-type]
        self.assertEqual(["4444555566"], session.posted_accounts())


class TestSMUDExistingCookies(unittest.IsolatedAsyncioTestCase):
    """Test when async_login reuses the cookies already in the session."""

    HOME = "1111222233"
    OLD_HOME = "4444555566"

    def make_session(self) -> SequenceSession:
        """Return a session with valid cookies of an earlier login, serving the cookie check and one full login."""
        session = SequenceSession(
            {
                CUSTOMERS_URL: [FakeResponse(url=CUSTOMERS_URL)],
                LOGIN_URL: [
                    FakeResponse(url=LOGIN_URL, text='<input name="__RequestVerificationToken" value="TOKEN"/>'),
                    FakeResponse(url=ACCOUNT_SELECTION_URL, text=ACCOUNT_SELECTION_HTML),
                ],
                ACCOUNT_SELECTION_URL: [FakeResponse(url=DASHBOARD_URL)],
                SMUD_ENERGY_USAGE_URL: [okta_redirect()],
                OKTA_TARGET: [FakeResponse(url=OKTA_TARGET, text='<input name="SAMLResponse" value="SAML"/>')],
                SSO_TRANSITION_URL: [FakeResponse(url=SSO_TRANSITION_URL)],
                IDCS_SSO_URL: [FakeResponse(url=IDCS_SSO_URL, text='<input name="OCIS_REQ_SP" value="OCIS"/>')],
                IDCS_LOGIN_URL: [FakeResponse(url="https://smud.opower.com/ei/app/myEnergyUse")],
            }
        )
        session.cookie_jar = aiohttp.CookieJar()
        for host in (*LOGIN_HOSTS, "example.com"):
            session.cookie_jar.update_cookies({"session": "old"}, URL(f"https://{host}/"))
        return session

    def cookie_hosts(self, session: SequenceSession) -> set[str]:
        """Return the hosts the session still has cookies for."""
        return {cookie["domain"] for cookie in session.cookie_jar}

    async def login(self, smud: SMUD, session: SequenceSession, login_data: dict[str, Any]) -> None:
        """Log in with the given login_data."""
        await smud.async_login(session, "user", "password", login_data)  # type: ignore[arg-type]

    async def test_reused_without_a_choice(self) -> None:
        """Without an account number, valid cookies are reused."""
        session = self.make_session()
        await self.login(make_smud(), session, {})
        self.assertEqual([CUSTOMERS_URL], [r["url"] for r in session.requests])

    async def test_reused_for_the_selected_account(self) -> None:
        """Valid cookies are reused when this instance already selected the requested account."""
        session = self.make_session()
        smud = make_smud()
        smud.selected_account = SMUDAccount(self.HOME, "Residential")
        await self.login(smud, session, {"account_number": int(self.HOME)})
        self.assertEqual([CUSTOMERS_URL], [r["url"] for r in session.requests])
        self.assertEqual({*LOGIN_HOSTS, "example.com"}, self.cookie_hosts(session))

    async def test_not_reused_for_another_account(self) -> None:
        """Requesting an account this instance did not select clears the login's cookies and logs in again."""
        for selected in (None, SMUDAccount(self.HOME, "Residential")):
            with self.subTest(selected=selected):
                session = self.make_session()
                smud = make_smud()
                smud.selected_account = selected
                await self.login(smud, session, {"account_number": self.OLD_HOME})
                urls = [r["url"] for r in session.requests]
                self.assertNotIn(CUSTOMERS_URL, urls)
                self.assertEqual(IDCS_LOGIN_URL, urls[-1])
                self.assertEqual(SMUDAccount(self.OLD_HOME, "Residential"), smud.selected_account)
                self.assertEqual(2, len(smud.accounts))
                # Cookies of other sites sharing the session are kept.
                self.assertEqual({"example.com"}, self.cookie_hosts(session))


class TestSMUDGetOktaUrl(unittest.TestCase):
    """Test get_okta_url_from_response_redirect."""

    ENERGY_USAGE_URL = "https://myaccount.smud.org/manage/opowerresidential/energyusage"
    OKTA_TARGET = "https://smud.okta.com/app/smud_opower_1/abc/sso/saml?RelayState=x"

    def test_okta_redirect(self) -> None:
        """The redirectUrl is read from the last intermediate (Okta sessionCookieRedirect) hop."""
        okta_hop = f"https://smud.okta.com/login/sessionCookieRedirect?token=t&redirectUrl={URL(self.OKTA_TARGET)!s}"
        response = FakeResponse(
            url=self.OKTA_TARGET,
            history=(FakeResponse(url=self.ENERGY_USAGE_URL), FakeResponse(url=str(URL(okta_hop)))),
        )
        self.assertEqual(self.OKTA_TARGET, SMUD.get_okta_url_from_response_redirect(response))  # type: ignore[arg-type]

    def test_no_redirect(self) -> None:
        """No redirect at all raises CannotConnect naming where the request ended."""
        response = FakeResponse(url=self.ENERGY_USAGE_URL)
        with self.assertRaisesRegex(CannotConnect, "did not redirect to Okta, it ended at /manage/opowerresidential"):
            SMUD.get_okta_url_from_response_redirect(response)  # type: ignore[arg-type]

    def test_redirect_to_signin(self) -> None:
        """A redirect back to sign-in raises CannotConnect naming the final path, not the requested one."""
        response = FakeResponse(
            url="https://myaccount.smud.org/signin",
            history=(FakeResponse(url=self.ENERGY_USAGE_URL),),
        )
        with self.assertRaisesRegex(CannotConnect, "redirected to /signin instead of Okta"):
            SMUD.get_okta_url_from_response_redirect(response)  # type: ignore[arg-type]
