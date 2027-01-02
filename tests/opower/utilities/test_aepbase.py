"""Tests for the shared AEP login flow."""

import unittest
from typing import Any
from unittest.mock import patch

from opower.exceptions import InvalidAuth
from opower.utilities.aepbase import _VALID_TOKEN_ATTEMPTS, AEPLoginParser
from opower.utilities.aepohio import AEPOHio

USAGE_URL = "https://www.aepohio.com/account/usage/"
VALID_TOKEN_URL = "https://www.aepohio.com/account/oauth/ValidToken"  # noqa: S105
LOGIN_HTML = "<html><body>Redirecting to https://aepo.opower.com/</body></html>"
TWO_LOGIN_FORMS_HTML = """
<form method="post" action="./" id="form1">
<input type="hidden" name="__VIEWSTATE" value="vs" />
<input type="hidden" name="__EVENTVALIDATION" value="ev" />
<input name="ctl00$ctl04$SiteSearchInput" type="text" />
<input name="ctl00$ctl05$ctl05$ctl00$TbUserID$ctl05_ctl05_ctl00_TbUserID" type="text" />
<input name="ctl00$ctl05$ctl05$ctl00$TbPassword$ctl05_ctl05_ctl00_TbPassword" type="password" />
<input name="ctl00$ctl05$ctl05$ctl00$CbRememberUserID$ctl05_ctl05_ctl00_CbRememberUserID" type="checkbox" />
<input type="submit" name="ctl00$ctl05$ctl05$ctl00$BtnLogin" value="GO" />
<input name="ctl00$cphContentMain$ctl00$ctl01$TbUserID$cphContentMain_ctl00_ctl01_TbUserID" type="text" />
<input name="ctl00$cphContentMain$ctl00$ctl01$TbPassword$cphContentMain_ctl00_ctl01_TbPassword" type="password" />
<input name="ctl00$cphContentMain$ctl00$ctl01$CbRememberUserID$cphContentMain_ctl00_ctl01_CbRememberUserID" type="checkbox" />
<input type="submit" name="ctl00$cphContentMain$ctl00$ctl01$BtnLogin" value="Log in" />
</form>
"""


class _MockResponse:
    """Minimal stand-in for aiohttp.ClientResponse."""

    def __init__(self, *, text: str = "", payload: Any = None) -> None:
        self.status = 200
        self._text = text
        self._payload = payload

    async def text(self) -> str:
        return self._text

    async def json(self) -> Any:
        return self._payload

    async def __aenter__(self) -> "_MockResponse":
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _MockSession:
    """Returns queued responses per URL; each GET/POST pops the next one."""

    def __init__(self, responses: dict[str, list[_MockResponse]]) -> None:
        self._responses = responses
        self.cookie_jar = _MockCookieJar()
        self.posted_data: list[dict[str, str]] = []

    def get(self, url: str, **kwargs: Any) -> _MockResponse:
        return self._responses[url].pop(0)

    def post(self, url: str, **kwargs: Any) -> _MockResponse:
        if isinstance(data := kwargs.get("data"), dict):
            self.posted_data.append(data)
        return self._responses[url].pop(0)


class _MockCookieJar:
    def clear(self, predicate: Any) -> None:
        return None


class TestAEPBaseValidTokenRetry(unittest.IsolatedAsyncioTestCase):
    """Test the ValidToken retry loop added for the intermittent empty-token race."""

    async def test_retries_until_access_token_present_then_succeeds(self) -> None:
        """A transiently empty AccessToken must be retried, not fail the login."""
        responses = {
            USAGE_URL: [
                _MockResponse(text=LOGIN_HTML),
                _MockResponse(text=LOGIN_HTML),
            ],
            VALID_TOKEN_URL: [
                _MockResponse(payload=[{"data": {"AccessToken": ""}}]),
                _MockResponse(payload=[{"data": {"AccessToken": "real_token"}}]),
            ],
        }
        session = _MockSession(responses)

        with patch("opower.utilities.aepbase.asyncio.sleep") as mock_sleep:
            token = await AEPOHio().async_login(session, "user", "pass", {})  # type: ignore[arg-type]

        self.assertEqual(token, "real_token")
        mock_sleep.assert_called_once()

    async def test_raises_invalid_auth_after_exhausting_retries(self) -> None:
        """If AEP never mints a token within the retry budget, raise InvalidAuth."""
        responses = {
            USAGE_URL: [
                _MockResponse(text=LOGIN_HTML),
                _MockResponse(text=LOGIN_HTML),
            ],
            VALID_TOKEN_URL: [_MockResponse(payload=[{"data": {"AccessToken": ""}}]) for _ in range(_VALID_TOKEN_ATTEMPTS)],
        }
        session = _MockSession(responses)

        with patch("opower.utilities.aepbase.asyncio.sleep"), self.assertRaises(InvalidAuth):
            await AEPOHio().async_login(session, "user", "pass", {})  # type: ignore[arg-type]

    async def test_async_login_posts_only_the_main_login_form(self) -> None:
        """async_login posts only the main login control when the usage page has two."""
        responses = {
            USAGE_URL: [
                _MockResponse(text=TWO_LOGIN_FORMS_HTML),
                _MockResponse(text=LOGIN_HTML),
            ],
            VALID_TOKEN_URL: [
                _MockResponse(payload=[{"data": {"AccessToken": "real_token"}}]),
            ],
        }
        session = _MockSession(responses)

        token = await AEPOHio().async_login(session, "user@example.com", "secret", {})  # type: ignore[arg-type]

        self.assertEqual(token, "real_token")
        self.assertEqual(len(session.posted_data), 1)
        data = session.posted_data[0]
        self.assertEqual(
            data["ctl00$cphContentMain$ctl00$ctl01$TbUserID$cphContentMain_ctl00_ctl01_TbUserID"], "user@example.com"
        )
        self.assertEqual(data["ctl00$cphContentMain$ctl00$ctl01$TbPassword$cphContentMain_ctl00_ctl01_TbPassword"], "secret")
        self.assertEqual(data["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"], "Log in")
        self.assertEqual([name for name in data if "ctl05" in name], [])
        self.assertEqual([name for name in data if name.endswith("$BtnLogin")], ["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"])


class TestAEPLoginParser(unittest.TestCase):
    """Test extracting POST data from AEP's ASP.NET login page."""

    def test_posts_only_the_main_login_form(self) -> None:
        """With a header login and a main login on the page, only the main one is posted."""
        parser = AEPLoginParser("user@example.com", "secret")
        parser.feed(TWO_LOGIN_FORMS_HTML)
        parser.close()

        data = parser.form_data()

        self.assertEqual(
            data["ctl00$cphContentMain$ctl00$ctl01$TbUserID$cphContentMain_ctl00_ctl01_TbUserID"], "user@example.com"
        )
        self.assertEqual(data["ctl00$cphContentMain$ctl00$ctl01$TbPassword$cphContentMain_ctl00_ctl01_TbPassword"], "secret")
        self.assertEqual(data["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"], "Log in")
        self.assertEqual([name for name in data if "ctl05" in name], [])
        self.assertEqual([name for name in data if name.endswith("$BtnLogin")], ["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"])
        self.assertEqual(data["__VIEWSTATE"], "vs")
        self.assertEqual(data["__EVENTVALIDATION"], "ev")
        self.assertIn("ctl00$ctl04$SiteSearchInput", data)

    def test_single_login_form_is_unchanged(self) -> None:
        """A page with one login form is posted exactly as parsed."""
        parser = AEPLoginParser("user@example.com", "secret")
        parser.feed(
            '<input type="hidden" name="__VIEWSTATE" value="vs" />'
            '<input name="ctl00$ctl05$ctl05$ctl00$TbUserID$ctl05_ctl05_ctl00_TbUserID" type="text" />'
            '<input name="ctl00$ctl05$ctl05$ctl00$TbPassword$ctl05_ctl05_ctl00_TbPassword" type="password" />'
            '<input type="submit" name="ctl00$ctl05$ctl05$ctl00$BtnLogin" value="GO" />'
        )
        parser.close()

        self.assertEqual(parser.form_data(), parser.inputs)
        self.assertEqual(parser.inputs["ctl00$ctl05$ctl05$ctl00$TbUserID$ctl05_ctl05_ctl00_TbUserID"], "user@example.com")
