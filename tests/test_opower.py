"""Tests for Opower."""

import asyncio
import base64
import dataclasses
import json
import logging
import os
from collections.abc import Callable, Sequence
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import Mock
from zoneinfo import ZoneInfo

import aiohttp
import pytest
from dotenv import dotenv_values

from opower import (
    Account,
    AggregateType,
    CannotConnect,
    CostRead,
    MeterType,
    MfaChallenge,
    MfaHandlerBase,
    Opower,
    ReadResolution,
    UnitOfMeasure,
    create_cookie_jar,
    get_supported_utilities,
    get_supported_utility_names,
    select_utility,
)
from opower.exceptions import ApiException, InvalidAuth
from opower.opower import Customer, _jwt_expiration, _to_cost_read
from opower.utilities.aepbase import AEPLoginParser
from opower.utilities.pge import PGE, _aura_community_action_execute
from tests.mock_http import MockResponse

if TYPE_CHECKING:
    from opower.utilities import UtilityBase


@pytest.mark.network
@pytest.mark.parametrize("utility", get_supported_utilities())
@pytest.mark.asyncio
async def test_invalid_auth(utility: type["UtilityBase"]) -> None:
    """Test invalid username/password raises InvalidAuth.

    This performs a real failed login against every supported utility's live
    website, so it is excluded from the default run (see the "network" marker
    in pyproject.toml) and must be requested explicitly with `-m network`.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            utility.name(),
            username="test",
            password="test",  # noqa: S106
            optional_totp_secret=None,
        )
        with pytest.raises(InvalidAuth):
            await opower.async_login()


def _load_live_config() -> tuple[str | None, str | None, str | None, str | None, dict[str, Any] | None]:
    """Load live test credentials and optional MFA login data from .env files or environment."""
    repo_root = Path(__file__).resolve().parent.parent
    config = {**dotenv_values(repo_root / ".env.secret"), **dotenv_values(repo_root / ".env"), **os.environ}
    utility = config.get("OPOWER_UTILITY")
    username = config.get("OPOWER_USERNAME")
    password = config.get("OPOWER_PASSWORD")
    totp_secret = config.get("OPOWER_TOTP_SECRET")
    login_data: dict[str, Any] | None = None
    login_data_file = config.get("OPOWER_LOGIN_DATA_FILE")
    login_data_path = Path(login_data_file) if login_data_file else repo_root / "login_data.txt"
    if not login_data_path.is_absolute():
        login_data_path = repo_root / login_data_path
    if login_data_path.is_file():
        login_data = json.loads(login_data_path.read_text(encoding="utf-8"))
    return utility, username, password, totp_secret, login_data


@pytest.mark.network
@pytest.mark.asyncio
async def test_live_opower() -> None:
    """Exercise the live Opower API end-to-end using credentials from .env and login_data.txt."""
    utility, username, password, totp_secret, login_data = _load_live_config()
    if not utility or not username or not password:
        pytest.skip("OPOWER_UTILITY, OPOWER_USERNAME, or OPOWER_PASSWORD not set in .env or environment")

    start_date = datetime.now() - timedelta(days=7)
    end_date = datetime.now()
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            utility,
            username,
            password,
            totp_secret,
            login_data,
        )
        await opower.async_login()

        forecasts = await opower.async_get_forecast()
        assert len(forecasts) > 0

        accounts = await opower.async_get_accounts()
        assert len(accounts) > 0

        for account in accounts:
            cost_reads = await opower.async_get_cost_reads(account, AggregateType.DAY, start_date, end_date)
            assert len(cost_reads) > 0
            usage_reads = await opower.async_get_usage_reads(account, AggregateType.DAY, start_date, end_date)
            assert len(usage_reads) > 0

        bills = await opower.async_get_bills()
        assert len(bills) > 0


async def _no_register_streams(*args: object, **kwargs: object) -> None:
    """Stand in for the registers probe in tests whose fixtures are REST-only."""
    return


@pytest.mark.asyncio
async def test_cost_reads_falls_back_to_usage_on_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cost endpoint errors fall back to usage-only reads for non-bill aggregations."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        account = Account(
            customer=Mock(),
            uuid="test-uuid",
            utility_account_id="test-id",
            id="test-id",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.HOUR,
        )

        call_log: list[bool] = []  # tracks usage_only values

        async def fake_get_dated_data(
            acc: object,
            agg: AggregateType,
            start: object,
            end: object,
            usage_only: bool = False,
        ) -> list[dict[str, object]]:
            call_log.append(usage_only)
            if not usage_only:
                raise ApiException(message="HTTP Error: 500", url="http://example.com")
            return [
                {
                    "startTime": "2026-01-01T00:00:00-05:00",
                    "endTime": "2026-01-02T00:00:00-05:00",
                    "consumption": {"value": 10.0},
                }
            ]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        # Daily reads are enriched from GraphQL; these fixtures are REST-only.
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(account, AggregateType.DAY, None, None)
        # Should have tried cost first, then fallen back to usage-only
        assert call_log == [False, True]
        assert len(result) == 1
        assert result[0].consumption == 10.0
        assert result[0].provided_cost is None  # usage-only: not priced


def _day_read(day: int, value: float, cost: float | None = None) -> dict[str, object]:
    """Build a daily read: a cost read when cost is given, a usage-only read otherwise."""
    read: dict[str, object] = {
        "startTime": f"2026-10-{day:02d}T00:00:00.000-07:00",
        "endTime": f"2026-10-{day + 1:02d}T00:00:00.000-07:00",
    }
    if cost is None:
        read["consumption"] = {"value": value}
    else:
        read["value"] = value
        read["providedCost"] = cost
    return read


def _gas_day_account() -> Account:
    return Account(
        customer=Mock(),
        uuid="gas-uuid",
        utility_account_id="gas-id",
        id="gas-id",
        meter_type=MeterType.GAS,
        read_resolution=ReadResolution.DAY,
    )


@pytest.mark.asyncio
async def test_cost_reads_append_usage_published_after_the_last_cost_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Usage newer than the last costed read is appended without cost (e.g. PG&E gas)."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106
        calls: list[tuple[bool, object]] = []

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            calls.append((usage_only, start))
            if not usage_only:
                # Cost lags usage: costed through the 4th, then unpublished zero rows.
                return [_day_read(1, 1.0, 2.5), _day_read(2, 0, 0), _day_read(4, 1.0, 2.6), _day_read(5, 0, 0.0)]
            return [
                _day_read(4, 1.0),
                _day_read(5, 0),
                _day_read(10, 1.04),
                _day_read(12, 3.1),
                _day_read(13, 0),
                _day_read(14, 0),
            ]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 20)
        )

        # Usage is only requested from the end of the last costed read.
        assert calls == [(False, datetime(2026, 10, 1)), (True, result[2].end_time)]
        assert [(r.start_time.day, r.consumption, r.provided_cost) for r in result] == [
            (1, 1.0, 2.5),
            (2, 0, 0.0),  # an explicit zero cost stays 0.0
            (4, 1.0, 2.6),
            (5, 0, None),  # usage-only reads, newer than the last costed read: not priced
            (10, 1.04, None),
            (12, 3.1, None),  # trailing empty usage reads are trimmed like cost reads
        ]


@pytest.mark.asyncio
async def test_cost_reads_skip_usage_request_when_cost_covers_the_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No extra request when the cost reads already reach the end of the range."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106
        calls: list[bool] = []

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            calls.append(usage_only)
            return [_day_read(1, 1.0, 2.5), _day_read(2, 1.0, 2.5)]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 2)
        )

        assert calls == [False]
        assert len(result) == 2


@pytest.mark.asyncio
async def test_cost_reads_keep_cost_reads_when_usage_request_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failing usage endpoint must not lose the cost reads already fetched."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            if usage_only:
                raise ApiException(message="HTTP Error: 500", url="http://example.com")
            return [_day_read(1, 1.0, 2.5)]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 20)
        )

        assert [(r.start_time.day, r.provided_cost) for r in result] == [(1, 2.5)]


def test_cost_read_provided_cost_is_none_only_when_the_utility_gave_none() -> None:
    """A missing or null providedCost is not priced (None); an explicit zero stays a zero cost."""
    tz = ZoneInfo("America/Los_Angeles")
    base = {"startTime": "2026-10-01T00:00:00.000-07:00", "endTime": "2026-10-02T00:00:00.000-07:00", "value": 1.0}
    assert _to_cost_read(base, tz).provided_cost is None
    assert _to_cost_read({**base, "providedCost": None}, tz).provided_cost is None
    assert _to_cost_read({**base, "providedCost": 0}, tz).provided_cost == 0.0
    assert _to_cost_read({**base, "providedCost": 2.5}, tz).provided_cost == 2.5


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "utility_method",
    [pytest.param("uses_graphql_reads", id="graphql"), pytest.param("uses_bill_trends_for_reads", id="bill_trends")],
)
async def test_cost_reads_skip_usage_request_for_graphql_and_bill_trends(
    monkeypatch: pytest.MonkeyPatch, utility_method: str
) -> None:
    """GraphQL reads already carry unpriced intervals and bill trends have no usage endpoint: no /reads tail."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106
        calls: list[bool] = []

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            calls.append(usage_only)
            return [_day_read(1, 1.0, 2.5)]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)
        monkeypatch.setattr(opower.utility, utility_method, staticmethod(lambda: True))

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 20)
        )

        assert calls == [False]
        assert [(r.start_time.day, r.provided_cost) for r in result] == [(1, 2.5)]


@pytest.mark.asyncio
async def test_cost_reads_compare_days_in_the_utility_timezone(monkeypatch: pytest.MonkeyPatch) -> None:
    """A caught-up account makes no /reads request, even when end_date is given in another timezone.

    The last costed read ends at 2026-10-04 00:00 Pacific; end_date is 2026-10-05 02:00 UTC, which is still
    2026-10-04 in Pacific time, so there is no later day to fill (a naive date comparison would see the 5th).
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106
        calls: list[bool] = []

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            calls.append(usage_only)
            return [_day_read(2, 1.0, 2.5), _day_read(3, 1.0, 2.5)]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        await opower.async_get_cost_reads(
            _gas_day_account(),
            AggregateType.DAY,
            datetime(2026, 10, 1, tzinfo=ZoneInfo("UTC")),
            datetime(2026, 10, 5, 2, tzinfo=ZoneInfo("UTC")),
        )

        assert calls == [False]


@pytest.mark.asyncio
async def test_cost_reads_keep_zero_net_solar_reads_in_the_usage_tail(monkeypatch: pytest.MonkeyPatch) -> None:
    """A trailing usage read whose net is zero but which imported and exported energy is kept, not trimmed."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            if not usage_only:
                return [_day_read(1, 1.0, 2.5)]
            return [_day_read(2, 1.5), _day_read(3, 0), _day_read(4, 0)]

        tz = ZoneInfo("America/Los_Angeles")
        register_calls: list[tuple[datetime, datetime]] = []

        async def fake_register_reads(
            acc: object, agg: AggregateType, start: datetime, end: datetime
        ) -> dict[tuple[float, float], tuple[float, float]]:
            register_calls.append((start, end))
            # Day 3: as much exported as imported, so the net is zero; day 4: nothing at all.
            day3 = (datetime(2026, 10, 3, tzinfo=tz).timestamp(), datetime(2026, 10, 4, tzinfo=tz).timestamp())
            return {day3: (4.0, 4.0)}

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "async_get_interval_register_reads", fake_register_reads)

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 20)
        )

        assert [(r.start_time.day, r.consumption, r.provided_cost, r.imported, r.exported) for r in result] == [
            (1, 1.0, 2.5, None, None),
            (2, 1.5, None, None, None),
            (3, 0, None, 4.0, 4.0),  # zero net, but not empty
        ]
        # One register lookup for the costed reads and the usage tail together.
        assert len(register_calls) == 1


@pytest.mark.asyncio
async def test_a_failing_usage_tail_keeps_the_cost_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    """A malformed /reads response for the usage tail doesn't discard the cost reads already fetched."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "Pacific Gas and Electric Company (PG&E)", username="test", password="test")  # noqa: S106

        async def fake_get_dated_data(
            acc: object, agg: AggregateType, start: object, end: object, usage_only: bool = False
        ) -> list[dict[str, object]]:
            if not usage_only:
                return [_day_read(1, 1.0, 2.5)]
            return [{"startTime": "2026-10-02T00:00:00.000-07:00", "endTime": "2026-10-03T00:00:00.000-07:00"}]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(
            _gas_day_account(), AggregateType.DAY, datetime(2026, 10, 1), datetime(2026, 10, 20)
        )

        assert [(r.start_time.day, r.provided_cost) for r in result] == [(1, 2.5)]


@pytest.mark.asyncio
async def test_graphql_cost_reads_do_not_retry_an_empty_window_as_usage_only() -> None:
    """GraphQL serves cost and usage from one query, so an empty window is not asked for again."""
    router = _ReadsRouter(_net_usage_response([]))
    opower = _aep(_FakeSession({"dsm-graphql-v1": router}))
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    result = await opower.async_get_cost_reads(
        _elec_account(), AggregateType.DAY, datetime(2026, 10, 9), datetime(2026, 10, 11)
    )

    assert result == []
    assert len(router.read_variables) == 1


def test_non_numeric_provided_cost_is_no_cost() -> None:
    """A providedCost that is not a finite number is treated as missing rather than failing the read."""
    tz = ZoneInfo("America/Los_Angeles")
    for bad in ("n/a", "NaN", float("inf")):
        read = _day_read(1, 1.0, 0.0)
        read["providedCost"] = bad
        assert _to_cost_read(read, tz).provided_cost is None


@pytest.mark.asyncio
async def test_graphql_reads_without_a_rating_have_no_cost() -> None:
    """GraphQL netUsage reads whose monetaryAmount is null carry no cost; rated ones keep theirs, zero included."""
    router = _ReadsRouter(
        lambda variables: _net_usage_response(
            [
                ("2026-06-01T00:00:00-04:00/2026-06-01T01:00:00-04:00", 1.0, 0.25),
                ("2026-06-01T01:00:00-04:00/2026-06-01T02:00:00-04:00", 1.0, 0.0),
                ("2026-06-01T02:00:00-04:00/2026-06-01T03:00:00-04:00", 1.0),
            ]
        )
    )
    opower = _aep(_FakeSession({"dsm-graphql-v1": router}))
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    reads = await opower._async_fetch_graphql_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 6, 1), datetime(2026, 6, 1)
    )

    assert [read["providedCost"] for read in reads] == [0.25, 0.0, None]


@pytest.mark.asyncio
async def test_cost_reads_bill_does_not_fall_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bill-level cost endpoint errors should not fall back; they should raise."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        account = Account(
            customer=Mock(),
            uuid="test-uuid",
            utility_account_id="test-id",
            id="test-id",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.HOUR,
        )

        async def fake_get_dated_data(*args: object, **kwargs: object) -> list[object]:
            raise ApiException(message="HTTP Error: 500", url="http://example.com")

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        # Daily reads are enriched from GraphQL; these fixtures are REST-only.
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        with pytest.raises(ApiException):
            await opower.async_get_cost_reads(account, AggregateType.BILL, None, None)


@pytest.mark.asyncio
async def test_cost_reads_parse_read_components(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parse readComponents (TOU/tier breakdown) when present, default to empty otherwise."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Sacramento Municipal Utility District (SMUD)",
            username="test",
            password="test",  # noqa: S106
        )

        account = Account(
            customer=Mock(),
            uuid="test-uuid",
            utility_account_id="test-id",
            id="test-id",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.HOUR,
        )

        async def fake_get_dated_data(*args: object, **kwargs: object) -> list[dict[str, object]]:
            return [
                # Real (redacted) SMUD read on a time-of-use rate.
                {
                    "startTime": "2026-06-17T00:00:00.000-07:00",
                    "endTime": "2026-06-18T00:00:00.000-07:00",
                    "value": 33.732,
                    "readType": "ACTUAL",
                    "providedCost": 6.9044064,
                    "readComponents": [
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": None,
                            "season": "SUMMER",
                            "dayPart": "ON_PEAK+RT02/TOD",
                            "cost": 0.8195652,
                            "value": 2.1768,
                        },
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": None,
                            "season": "SUMMER",
                            "dayPart": "OFF_PEAK+RT02/TOD",
                            "cost": 1.749516,
                            "value": 11.2872,
                        },
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": None,
                            "season": "SUMMER",
                            "dayPart": "PART_PEAK+RT02/TOD",
                            "cost": 4.3353252,
                            "value": 20.268,
                        },
                    ],
                },
                # Read without components (not all utilities return them).
                {
                    "startTime": "2026-06-18T00:00:00.000-07:00",
                    "endTime": "2026-06-19T00:00:00.000-07:00",
                    "value": 31.104,
                    "readType": "ACTUAL",
                    "providedCost": 6.4527,
                },
            ]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        # Daily reads are enriched from GraphQL; these fixtures are REST-only.
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(account, AggregateType.DAY, None, None)
        assert len(result) == 2

        components = result[0].read_components
        assert len(components) == 3
        assert components[0].tier_type == "ORDINAL"
        assert components[0].tier_number is None
        assert components[0].season == "SUMMER"
        assert components[0].day_part == "ON_PEAK+RT02/TOD"
        assert components[0].cost == 0.8195652
        assert components[0].consumption == 2.1768
        # Components sum to the read's totals.
        assert sum(c.consumption for c in components) == pytest.approx(result[0].consumption)
        assert sum(c.cost for c in components) == pytest.approx(result[0].provided_cost)

        assert result[1].read_components == []


@pytest.mark.asyncio
async def test_cost_reads_parse_tiered_read_components(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parse readComponents on a tiered rate, and treat a null readComponents as empty."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        account = Account(
            customer=Mock(),
            uuid="test-uuid",
            utility_account_id="test-id",
            id="test-id",
            meter_type=MeterType.GAS,
            read_resolution=ReadResolution.DAY,
        )

        async def fake_get_dated_data(*args: object, **kwargs: object) -> list[dict[str, object]]:
            return [
                # Real (redacted) PG&E gas reads on a tiered rate: tierNumber is an
                # integer and dayPart is null, the mirror image of a time-of-use rate.
                {
                    "startTime": "2026-07-23T00:00:00.000-07:00",
                    "endTime": "2026-07-24T00:00:00.000-07:00",
                    "value": 1.055975,
                    "readType": "ACTUAL",
                    "providedCost": 2.5,
                    "readComponents": [
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": 1,
                            "season": "SUMMER",
                            "dayPart": None,
                            "cost": 2.5,
                            "value": 1.055975,
                        }
                    ],
                    "rebateAmount": 0,
                    "milesDriven": 0,
                    "isPeakPeriod": False,
                },
                # A day that starts a tier accounting segment carries both tiers.
                {
                    "startTime": "2026-06-30T00:00:00.000-07:00",
                    "endTime": "2026-07-01T00:00:00.000-07:00",
                    "value": 1.062021,
                    "readType": "ACTUAL",
                    "providedCost": 2.7,
                    "readComponents": [
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": 2,
                            "season": "SUMMER",
                            "dayPart": None,
                            "cost": 1.1,
                            "value": 0.388,
                        },
                        {
                            "tierType": "ORDINAL",
                            "tierNumber": 1,
                            "season": "SUMMER",
                            "dayPart": None,
                            "cost": 1.6,
                            "value": 0.674021,
                        },
                    ],
                    "rebateAmount": 0,
                    "milesDriven": 0,
                    "isPeakPeriod": False,
                },
                # Bill-level reads return readComponents as null rather than a list.
                {
                    "startTime": "2026-06-13T00:00:00.000-07:00",
                    "endTime": "2026-07-15T00:00:00.000-07:00",
                    "value": 10.0,
                    "readType": "ACTUAL",
                    "providedCost": 25.51,
                    "readComponents": None,
                    "rebateAmount": None,
                    "milesDriven": None,
                    "isPeakPeriod": None,
                },
            ]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(account, AggregateType.DAY, None, None)
        assert len(result) == 3

        components = result[0].read_components
        assert len(components) == 1
        assert components[0].tier_type == "ORDINAL"
        assert components[0].tier_number == 1
        assert components[0].day_part is None
        assert components[0].consumption == 1.055975
        assert components[0].cost == 2.5

        components = result[1].read_components
        assert [c.tier_number for c in components] == [2, 1]
        assert sum(c.consumption for c in components) == pytest.approx(result[1].consumption)
        assert sum(c.cost for c in components) == pytest.approx(result[1].provided_cost)

        assert result[2].read_components == []


@pytest.mark.asyncio
async def test_five_minute_read_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parse five-minute accounts and allow existing fine-grained aggregations."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Consolidated Edison (ConEd)",
            username="test",
            password="test",  # noqa: S106
        )

        async def fake_get_customers() -> list[dict[str, object]]:
            return [
                {
                    "uuid": "customer-uuid",
                    "utilityAccounts": [
                        {
                            "uuid": "account-uuid",
                            "preferredUtilityAccountId": "account-id",
                            "meterType": "ELEC",
                            "readResolution": "FIVE_MINUTE",
                        }
                    ],
                }
            ]

        calls: list[AggregateType] = []

        async def fake_async_fetch(
            account: Account,
            aggregate_type: AggregateType,
            start_date: datetime | None = None,
            end_date: datetime | None = None,
            usage_only: bool = False,
        ) -> tuple[list[dict[str, object]], bool]:
            calls.append(aggregate_type)
            return [
                {
                    "startTime": start_date.isoformat() if start_date else None,
                    "start": start_date,
                    "end": end_date,
                    "usage_only": usage_only,
                }
            ], False

        monkeypatch.setattr(opower, "_async_get_customers", fake_get_customers)
        monkeypatch.setattr(opower, "_async_fetch", fake_async_fetch)

        accounts = await opower.async_get_accounts()

        assert len(accounts) == 1
        assert accounts[0].read_resolution is ReadResolution.FIVE_MINUTE
        await opower._async_get_dated_data(
            accounts[0],
            AggregateType.QUARTER_HOUR,
            datetime(2026, 1, 1),
            datetime(2026, 1, 1),
        )
        assert calls == [AggregateType.QUARTER_HOUR]


@pytest.mark.asyncio
async def test_dss_bill_trends_fallback_is_not_refetched_per_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The bill-trends fallback must not be re-fetched once per date batch.

    DSS utilities whose DataBrowser-v1 is inaccessible fall back to
    bill-trends, which returns the full bill history regardless of the
    requested window. Batching the request across a multi-year range would
    otherwise return every bill once per window.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "City of Austin Utilities",
            username="test",
            password="test",  # noqa: S106
        )
        opower._user_accounts = [{"accountId": "123", "premises": ["p"]}]

        requested_urls: list[str] = []

        async def fake_get_request(url: str, params: dict[str, str], headers: dict[str, str]) -> Any:
            requested_urls.append(url)
            if "DataBrowser-v1" in url:
                raise ApiException("HTTP Error: 403", url=url, status=403)
            return {
                "bills": [
                    {"billDate": "2024-03-15", "cost": 120.0},
                    {"billDate": "2024-02-15", "cost": 110.0},
                    {"billDate": "2024-01-15", "cost": 100.0},
                ]
            }

        monkeypatch.setattr(opower, "_async_get_request", fake_get_request)

        account = Account(
            customer=Mock(uuid="customer-uuid"),
            uuid="sa1",
            utility_account_id="123",
            id="123",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.DAY,
        )

        # A three-year range spans several 363-day batches.
        result = await opower.async_get_cost_reads(account, AggregateType.DAY, datetime(2023, 1, 1), datetime(2025, 12, 31))

        # Two periods derived from three bills, each returned exactly once.
        assert [(read.provided_cost, read.start_time.date().isoformat()) for read in result] == [
            (110.0, "2024-01-16"),
            (120.0, "2024-02-16"),
        ]
        assert sum("billHistory" in url for url in requested_urls) == 1


@pytest.mark.asyncio
async def test_concurrent_fetches_do_not_share_dss_fallback_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whether a fetch fell back to bill-trends must not leak between callers.

    _async_fetch reports the fallback through its return value. Tracking it on
    the client instead would let a usage-only fetch observe a concurrent cost
    fetch's fallback and stop batching after a single window.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "City of Austin Utilities",
            username="test",
            password="test",  # noqa: S106
        )
        opower._user_accounts = [{"accountId": "123", "premises": ["p"]}]

        usage_windows: list[str] = []
        cost_fell_back = asyncio.Event()

        async def fake_get_request(url: str, params: dict[str, str], headers: dict[str, str]) -> Any:
            if "cost/utilityAccount" in url:
                # DataBrowser-v1 is inaccessible for this DSS utility.
                raise ApiException("HTTP Error: 403", url=url, status=403)
            if "billHistory" in url:
                cost_fell_back.set()
                return {"bills": [{"billDate": "2024-02-15", "cost": 110.0}, {"billDate": "2024-01-15", "cost": 100.0}]}
            usage_windows.append(params["startDate"])
            # Hold the first usage window open until the cost call has fallen
            # back, so the two are guaranteed to interleave.
            if len(usage_windows) == 1:
                await cost_fell_back.wait()
            return {
                "reads": [
                    {"startTime": "2024-01-01T00:00:00", "endTime": "2024-01-02T00:00:00", "consumption": {"value": 1.0}}
                ]
            }

        monkeypatch.setattr(opower, "_async_get_request", fake_get_request)

        account = Account(
            customer=Mock(uuid="customer-uuid"),
            uuid="sa1",
            utility_account_id="123",
            id="123",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.DAY,
        )
        start, end = datetime(2023, 1, 1), datetime(2025, 12, 31)

        await asyncio.gather(
            opower.async_get_usage_reads(account, AggregateType.DAY, start, end),
            opower.async_get_cost_reads(account, AggregateType.DAY, start, end),
        )

        # The usage call must keep batching across its own windows regardless of
        # what the concurrent cost call did.
        assert len(usage_windows) > 1


@pytest.mark.asyncio
async def test_meters_are_cached_per_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """Meters are fetched per account, so the cache must be keyed by account.

    A customer typically has both an electricity and a gas account; a single
    shared cache would serve the first account's meters for every other one.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Consolidated Edison (ConEd)",
            username="test",
            password="test",  # noqa: S106
        )

        async def fake_get_request(url: str, params: dict[str, str], headers: dict[str, str]) -> Any:
            account_uuid = url.split("/accounts/")[1].split("/", maxsplit=1)[0]
            return {"meters_ids": [f"meter-for-{account_uuid}"]}

        monkeypatch.setattr(opower, "_async_get_request", fake_get_request)

        def account(uuid: str) -> Account:
            return Account(
                customer=Mock(uuid="customer-uuid"),
                uuid=uuid,
                utility_account_id=uuid,
                id=uuid,
                meter_type=MeterType.ELEC,
                read_resolution=ReadResolution.QUARTER_HOUR,
            )

        assert await opower._async_get_meters(account("elec")) == ["meter-for-elec"]
        assert await opower._async_get_meters(account("gas")) == ["meter-for-gas"]
        # Still cached: a repeat lookup must not re-request.
        monkeypatch.setattr(opower, "_async_get_request", None)
        assert await opower._async_get_meters(account("elec")) == ["meter-for-elec"]


@pytest.mark.asyncio
async def test_naive_read_times_localized_to_utility_timezone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reads without a UTC offset are localized to the utility's timezone.

    Some utilities (e.g. City of Austin) return timestamps with no offset.
    Statistics consumers (such as Home Assistant's recorder) require
    timezone-aware datetimes, so naive values must be localized rather than
    passed through unchanged.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "City of Austin Utilities",
            username="test",
            password="test",  # noqa: S106
        )

        account = Account(
            customer=Mock(),
            uuid="test-uuid",
            utility_account_id="test-id",
            id="test-id",
            meter_type=MeterType.ELEC,
            read_resolution=ReadResolution.DAY,
        )

        async def fake_get_dated_data(
            *args: object,
            **kwargs: object,
        ) -> list[dict[str, object]]:
            return [
                {
                    "startTime": "2026-06-01T00:00:00",
                    "endTime": "2026-06-02T00:00:00",
                    "consumption": {"value": 10.0},
                    "providedCost": 1.23,
                }
            ]

        monkeypatch.setattr(opower, "_async_get_dated_data", fake_get_dated_data)
        # Daily reads are enriched from GraphQL; these fixtures are REST-only.
        monkeypatch.setattr(opower, "_async_get_register_streams", _no_register_streams)

        result = await opower.async_get_cost_reads(account, AggregateType.DAY, None, None)

        tz = ZoneInfo("America/Chicago")
        assert len(result) == 1
        assert result[0].start_time == datetime(2026, 6, 1, tzinfo=tz)
        assert result[0].end_time == datetime(2026, 6, 2, tzinfo=tz)
        assert result[0].start_time.tzinfo is not None
        assert result[0].end_time.tzinfo is not None


# --- Fake session --------------------------------------------------------
#
# The tests below drive the client through its real request layer so that URL
# construction, headers, batching and the fallbacks between endpoints are
# covered too. The payloads mirror the shape of real PG&E responses; the
# identifiers and values in them are made up.


class _FakeResponse:
    """Minimal stand-in for aiohttp.ClientResponse."""

    def __init__(self, payload: Any, status: int = 200) -> None:
        """Initialize with the payload to serve and the HTTP status."""
        self.status = status
        self._payload = payload

    @property
    def ok(self) -> bool:
        """Mimic aiohttp: any status below 400 is a success."""
        return self.status < 400

    async def json(self) -> Any:
        """Return the canned payload."""
        return self._payload

    async def text(self) -> str:
        """Return the canned payload serialized, as aiohttp would."""
        return json.dumps(self._payload)

    async def __aenter__(self) -> "_FakeResponse":
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _FakeSession:
    """Serves canned responses keyed by URL substring and records requests.

    A route value is either a payload, a `_FakeResponse` (to serve an error
    status) or a callable taking the query parameters and returning either.
    """

    def __init__(self, routes: dict[str, Any]) -> None:
        """Initialize with the routes to serve."""
        self._routes = routes
        self.requests: list[dict[str, Any]] = []

    def _handle(self, method: str, url: str, **kwargs: Any) -> _FakeResponse:
        self.requests.append({"method": method, "url": url, **kwargs})
        for substring, route in self._routes.items():
            if substring in url:
                if getattr(route, "wants_request", False):
                    result = route(kwargs)
                elif callable(route):
                    result = route(kwargs.get("params") or {})
                else:
                    result = route
                return result if isinstance(result, _FakeResponse) else _FakeResponse(result)
        if url.endswith("/reads"):
            # async_get_cost_reads asks the usage endpoint for reads past the last
            # costed one; tests that don't route it have no newer usage to serve.
            return _FakeResponse({"reads": []})
        raise AssertionError(f"Unexpected request to {url}")

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        """Serve a GET request."""
        return self._handle("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        """Serve a POST request."""
        return self._handle("POST", url, **kwargs)


_CUSTOMER_UUID = "11111111-1111-11e5-bf2b-000000000001"
_ELEC_ACCOUNT_UUID = "22222222-2222-11e5-bf2b-000000000002"
_GAS_ACCOUNT_UUID = "33333333-3333-11e5-bf2b-000000000003"

# Shape of a real pge.opower.com multi-account-v1 response.
_CUSTOMERS_RESPONSE = {
    "customers": [
        {
            "id": 10000001,
            "uuid": _CUSTOMER_UUID,
            "legacyOpowerId": "3f-1-000000",
            "accountNumber": "1000000001",
            "accountName": "TEST RES 1000000001",
            "address": {
                "uuid": "44444444-4444-11e3-9228-000000000004",
                "streetNumber": "1",
                "streetName": "MAIN ST",
                "subpremise": None,
                "postalCode": "94000",
                "city": "TESTVILLE",
                "country": "US",
                "state": "CA",
            },
            "type": "RESIDENTIAL",
            "utilityAccounts": [
                {
                    "id": 20000001,
                    "uuid": _ELEC_ACCOUNT_UUID,
                    "utilityAccountId": "1000000002",
                    "utilityAccountId2": "1000000003",
                    "servicePointId": 3000001,
                    "meterType": "ELEC",
                    "preferredUtilityAccountId": "1000000003",
                    "readResolution": "QUARTER_HOUR",
                }
            ],
        }
    ],
    "offset": 0,
    "batchSize": 100,
    "total": 1,
}


_ACCESS_TOKEN = "test-token"  # noqa: S105


def _pge(session: _FakeSession) -> Opower:
    """Return a PG&E client wired to a fake session and already "logged in"."""
    opower = Opower(
        session,  # type: ignore[arg-type]
        "Pacific Gas and Electric Company (PG&E)",
        username="test",
        password="test",  # noqa: S106
    )
    opower._access_token = _ACCESS_TOKEN
    return opower


def _coned(session: _FakeSession) -> Opower:
    """Return a ConEd client wired to a fake session and already logged in."""
    opower = Opower(
        session,  # type: ignore[arg-type]
        "Consolidated Edison (ConEd)",
        "test",
        "test",
    )
    opower._access_token = _ACCESS_TOKEN
    return opower


@pytest.mark.asyncio
async def test_get_accounts_parses_customers_response() -> None:
    """Parse accounts out of a multi-account-v1 response."""
    session = _FakeSession({"multi-account-v1": _CUSTOMERS_RESPONSE})
    accounts = await _pge(session).async_get_accounts()

    assert len(accounts) == 1
    account = accounts[0]
    assert account.customer.uuid == _CUSTOMER_UUID
    assert account.uuid == _ELEC_ACCOUNT_UUID
    # preferredUtilityAccountId, not utilityAccountId, and unique so it is the id.
    assert account.utility_account_id == "1000000003"
    assert account.id == "1000000003"
    assert account.meter_type is MeterType.ELEC
    assert account.read_resolution is ReadResolution.QUARTER_HOUR

    request = session.requests[0]
    assert request["url"].startswith("https://pge.opower.com/ei/edge/apis/multi-account-v1/cws/pge/customers")
    assert request["headers"]["authorization"] == f"Bearer {_ACCESS_TOKEN}"
    # The customer is not known yet, so no customer claim is sent for this request.
    assert "Opower-Selected-Entities" not in request["headers"]


@pytest.mark.asyncio
async def test_get_accounts_falls_back_to_uuid_for_duplicate_utility_account_id() -> None:
    """Accounts sharing a preferredUtilityAccountId are identified by uuid.

    Electricity and gas on one bill can share the utility account id, which
    would otherwise give both accounts the same id.
    See https://github.com/home-assistant/core/issues/108260.
    """
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000003",
                        "meterType": "ELEC",
                        "readResolution": "QUARTER_HOUR",
                    },
                    {
                        "uuid": _GAS_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000003",
                        "meterType": "GAS",
                        "readResolution": "DAY",
                    },
                ],
            }
        ]
    }
    accounts = await _pge(_FakeSession({"multi-account-v1": customers})).async_get_accounts()

    assert [account.id for account in accounts] == [_ELEC_ACCOUNT_UUID, _GAS_ACCOUNT_UUID]
    assert [account.utility_account_id for account in accounts] == ["1000000003", "1000000003"]
    assert [account.meter_type for account in accounts] == [MeterType.ELEC, MeterType.GAS]


@pytest.mark.asyncio
async def test_get_accounts_raises_when_no_customers() -> None:
    """An empty customers list is not a usable login."""
    opower = _pge(_FakeSession({"multi-account-v1": {"customers": []}}))
    with pytest.raises(CannotConnect):
        await opower.async_get_accounts()


@pytest.mark.asyncio
async def test_login_uses_a_token_per_utility_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """Customers are fetched, and later queried, with the token of their utility account.

    A PG&E token only covers the billing account selected on the PG&E website,
    so a user with several billing accounts gets a token per account.
    """
    second_customer_uuid = "55555555-5555-11e5-bf2b-000000000005"
    second_customers = json.loads(json.dumps(_CUSTOMERS_RESPONSE))
    second_customers["customers"][0]["uuid"] = second_customer_uuid

    def customers_route(request: dict[str, Any]) -> Any:
        if request["headers"]["authorization"] == "Bearer second-token":
            return second_customers
        return _CUSTOMERS_RESPONSE

    customers_route.wants_request = True  # type: ignore[attr-defined]

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        for token in ("first-token", "second-token"):
            yield token

    session = _FakeSession({"multi-account-v1": customers_route})
    opower = _pge(session)
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()
    accounts = await opower.async_get_accounts()

    assert [account.customer.uuid for account in accounts] == [_CUSTOMER_UUID, second_customer_uuid]
    assert [request["headers"]["authorization"] for request in session.requests] == [
        "Bearer first-token",
        "Bearer second-token",
    ]
    assert opower._get_headers(_CUSTOMER_UUID)["authorization"] == "Bearer first-token"
    assert opower._get_headers(second_customer_uuid)["authorization"] == "Bearer second-token"
    assert opower._get_headers()["authorization"] == f"Bearer {_ACCESS_TOKEN}"


@pytest.mark.asyncio
async def test_login_skips_a_utility_account_whose_customers_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failure to fetch the customers of one utility account does not fail the login."""

    def customers_route(request: dict[str, Any]) -> Any:
        if request["headers"]["authorization"] == "Bearer first-token":
            return _FakeResponse({"error": "not found"}, status=404)
        return _CUSTOMERS_RESPONSE

    customers_route.wants_request = True  # type: ignore[attr-defined]

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        for token in ("first-token", "second-token"):
            yield token

    opower = _pge(_FakeSession({"multi-account-v1": customers_route}))
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()
    accounts = await opower.async_get_accounts()

    assert {account.customer.uuid for account in accounts} == {_CUSTOMER_UUID}
    assert opower._get_headers(_CUSTOMER_UUID)["authorization"] == "Bearer second-token"


@pytest.mark.asyncio
async def test_login_drops_the_customers_of_the_previous_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """Logging in again does not keep the per-account tokens of the previous login."""
    account_tokens = ["old-token"]

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        for token in account_tokens:
            yield token

    session = _FakeSession({"multi-account-v1": _CUSTOMERS_RESPONSE})
    opower = _pge(session)
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()
    assert opower._get_headers(_CUSTOMER_UUID)["authorization"] == "Bearer old-token"

    account_tokens.clear()
    await opower.async_login()
    await opower.async_get_accounts()

    assert opower._get_headers(_CUSTOMER_UUID)["authorization"] == f"Bearer {_ACCESS_TOKEN}"
    assert session.requests[-1]["headers"]["authorization"] == f"Bearer {_ACCESS_TOKEN}"


@pytest.mark.asyncio
async def test_login_keeps_customers_without_tokens_per_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """Logging in again keeps customers fetched with the login token, as before multi-account support."""

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        return
        yield

    session = _FakeSession({"multi-account-v1": _CUSTOMERS_RESPONSE})
    opower = _pge(session)
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()
    await opower.async_get_accounts()
    await opower.async_login()
    await opower.async_get_accounts()

    assert len(session.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "second_login_tokens",
    [
        ["first-token", None],
        ["first-token", "failing-token"],
        # Listing the utility accounts failed.
        [None],
    ],
    ids=["token_failed", "customers_failed", "listing_failed"],
)
async def test_login_fails_when_a_known_utility_account_fails(
    monkeypatch: pytest.MonkeyPatch, second_login_tokens: list[str | None]
) -> None:
    """A failed utility account that loaded before fails the login instead of dropping its customers."""
    second_customer_uuid = "55555555-5555-11e5-bf2b-000000000005"
    second_customers = json.loads(json.dumps(_CUSTOMERS_RESPONSE))
    second_customers["customers"][0]["uuid"] = second_customer_uuid

    def customers_route(request: dict[str, Any]) -> Any:
        authorization = request["headers"]["authorization"]
        if authorization == "Bearer failing-token":
            return _FakeResponse({"error": "unavailable"}, status=503)
        if authorization == "Bearer second-token":
            return second_customers
        return _CUSTOMERS_RESPONSE

    customers_route.wants_request = True  # type: ignore[attr-defined]
    account_tokens: list[str | None] = ["first-token", "second-token"]

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        for token in account_tokens:
            yield token

    opower = _pge(_FakeSession({"multi-account-v1": customers_route}))
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()

    account_tokens[:] = second_login_tokens
    with pytest.raises(CannotConnect):
        await opower.async_login()

    assert [customer["uuid"] for customer in opower._customers] == [_CUSTOMER_UUID, second_customer_uuid]
    assert opower._get_headers(second_customer_uuid)["authorization"] == "Bearer second-token"


@pytest.mark.asyncio
async def test_login_skips_a_failed_utility_account_that_never_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    """A utility account that always fails, e.g. a closed one, does not fail the next logins."""

    async def login(*args: object) -> str:
        return _ACCESS_TOKEN

    async def iter_account_tokens(session: object) -> Any:
        for token in ("first-token", None):
            yield token

    opower = _pge(_FakeSession({"multi-account-v1": _CUSTOMERS_RESPONSE}))
    monkeypatch.setattr(opower.utility, "async_login", login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", iter_account_tokens)
    await opower.async_login()
    await opower.async_login()
    accounts = await opower.async_get_accounts()

    assert {account.customer.uuid for account in accounts} == {_CUSTOMER_UUID}
    assert opower._get_headers(_CUSTOMER_UUID)["authorization"] == "Bearer first-token"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("account_numbers", "expected_tokens"),
    [
        (["1000000001", "1000000002"], ["token-1000000001", "token-1000000002"]),
        (["1000000001", "1000000002", "1000000001"], ["token-1000000001", "token-1000000002"]),
        # A single account is covered by the token from login.
        (["1000000001"], []),
    ],
)
async def test_pge_yields_a_token_per_billing_account(
    monkeypatch: pytest.MonkeyPatch, account_numbers: list[str], expected_tokens: list[str]
) -> None:
    """PG&E selects each billing account on its website and returns its Opower token."""
    selected: list[str] = []

    async def action(
        session: object, aura_token: str, classname: str, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if method == "getSessionCacheVarLWC":
            user_accounts = [{"value": number, "label": f"{number}-0"} for number in account_numbers]
            return {"state": "SUCCESS", "returnValue": {"returnValue": {"userAccounts": json.dumps(user_accounts)}}}
        assert method == "setBillingAccountSelection"
        assert params is not None
        selected.append(params["ccspAccountId"])
        return {"state": "SUCCESS", "returnValue": None}

    async def opower_token(self: PGE, session: object) -> str:
        return f"token-{selected[-1]}"

    monkeypatch.setattr("opower.utilities.pge._aura_community_action_execute", action)
    monkeypatch.setattr(PGE, "_async_get_opower_token", opower_token)

    tokens = [token async for token in PGE().async_iter_account_tokens(Mock())]

    assert tokens == expected_tokens


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("select_response", "token_error"),
    [
        ({"state": "ERROR", "error": "inactive account"}, None),
        (ValueError("not json"), None),
        (["not", "a", "dict"], None),
        (TimeoutError(), None),
        ({"state": "SUCCESS", "returnValue": None}, InvalidAuth("no token")),
    ],
)
async def test_pge_skips_a_billing_account_that_fails(
    monkeypatch: pytest.MonkeyPatch, select_response: dict[str, Any] | list[str] | Exception, token_error: Exception | None
) -> None:
    """An unusable billing account, e.g. a closed one, does not hide the others, but is reported as failed."""
    selected: list[str] = []

    async def action(
        session: object, aura_token: str, classname: str, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if method == "getSessionCacheVarLWC":
            user_accounts = [{"value": number} for number in ("1000000001", "1000000002", "1000000003")]
            return {"state": "SUCCESS", "returnValue": {"returnValue": {"userAccounts": json.dumps(user_accounts)}}}
        assert params is not None
        selected.append(params["ccspAccountId"])
        if params["ccspAccountId"] == "1000000002" and token_error is None:
            if isinstance(select_response, Exception):
                raise select_response
            return cast("dict[str, Any]", select_response)
        return {"state": "SUCCESS", "returnValue": None}

    async def opower_token(self: PGE, session: object) -> str:
        if selected[-1] == "1000000002" and token_error is not None:
            raise token_error
        return f"token-{selected[-1]}"

    monkeypatch.setattr("opower.utilities.pge._aura_community_action_execute", action)
    monkeypatch.setattr(PGE, "_async_get_opower_token", opower_token)

    tokens = [token async for token in PGE().async_iter_account_tokens(Mock())]

    assert tokens == ["token-1000000001", None, "token-1000000003"]


@pytest.mark.asyncio
async def test_pge_action_without_result_raises_cannot_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """A dashboard reply without an action result is a connection error, not a crash."""

    async def apex_action(session: object, body: dict[str, Any]) -> dict[str, Any]:
        return {"actions": []}

    monkeypatch.setattr("opower.utilities.pge._aura_apex_action_execute", apex_action)

    with pytest.raises(CannotConnect):
        await _aura_community_action_execute(Mock(), "aura-token", "Class", "method")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        {"state": "ERROR", "error": "boom"},
        {"state": "SUCCESS", "returnValue": None},
        {"state": "SUCCESS", "returnValue": {"returnValue": {"userAccounts": "not json"}}},
        # The session cache was not filled: seen with a multi-account login, 2026-10-30 and 2026-11-19.
        {"state": "SUCCESS", "returnValue": {"returnValue": {}}},
        {"state": "SUCCESS", "returnValue": {"returnValue": {"userAccounts": ""}}},
        aiohttp.ClientError("connection reset"),
    ],
)
async def test_pge_falls_back_to_the_selected_account_when_listing_fails(
    monkeypatch: pytest.MonkeyPatch, response: dict[str, Any] | Exception
) -> None:
    """A failure to list billing accounts does not fail the login, but is reported as failed."""

    async def action(
        session: object, aura_token: str, classname: str, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        assert method == "getSessionCacheVarLWC"
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr("opower.utilities.pge._aura_community_action_execute", action)

    tokens = [token async for token in PGE().async_iter_account_tokens(Mock())]

    assert tokens == [None]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("gas_unit", "expected_gas_unit"),
    [
        ("TH", UnitOfMeasure.THERM),
        ("THERM", UnitOfMeasure.THERM),
        ("CCF", UnitOfMeasure.CCF),
    ],
)
async def test_get_forecast_parses_graphql_response(
    gas_unit: str, expected_gas_unit: UnitOfMeasure, caplog: pytest.LogCaptureFixture
) -> None:
    """Parse explicit electric and gas units, including the "TH" alias."""
    caplog.set_level(logging.WARNING, logger="opower.opower")
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000003",
                        "meterType": "ELEC",
                        "readResolution": "QUARTER_HOUR",
                    },
                    {
                        "uuid": _GAS_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000004",
                        "servicePointId": "not-a-utility-account-id",
                        "meterType": "GAS",
                        "readResolution": "DAY",
                    },
                ],
            }
        ]
    }
    graphql = {
        "data": {
            "billingAccountsConnection": {
                "edges": [
                    {
                        "node": {
                            "billForecast": {
                                "timeInterval": "2026-07-30T00:00:00-07:00/2026-08-31T00:00:00-07:00",
                                "currentDateTime": "2026-08-15T00:00:00-07:00",
                                "segments": [
                                    {
                                        "serviceAgreement": {"uuid": _ELEC_ACCOUNT_UUID},
                                        "estimatedUsage": {"value": 500.0, "unit": "KWH"},
                                        "estimatedUsageCharges": {"value": 150.0},
                                        "soFarUsage": {"value": 240.0},
                                        "soFarUsageCharges": {"value": 72.0},
                                        "priorYearUsage": {"value": 480.0},
                                        "priorYearUsageCharges": {"value": 140.0},
                                    },
                                    {
                                        "serviceAgreement": {"uuid": _GAS_ACCOUNT_UUID},
                                        "estimatedUsage": {"value": 12.0, "unit": gas_unit},
                                        "estimatedUsageCharges": {"value": 30.0},
                                        "soFarUsage": {"value": 6.0},
                                        "soFarUsageCharges": {"value": 15.0},
                                        "priorYearUsage": {"value": 11.0},
                                        "priorYearUsageCharges": {"value": 28.0},
                                    },
                                ],
                            }
                        }
                    }
                ]
            }
        }
    }
    session = _FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": graphql})
    forecasts = await _pge(session).async_get_forecast()

    assert len(forecasts) == 2
    elec, gas = forecasts
    assert elec.account.uuid == _ELEC_ACCOUNT_UUID
    assert elec.start_date == date(2026, 7, 30)
    assert elec.end_date == date(2026, 8, 31)
    assert elec.current_date == date(2026, 8, 15)
    assert elec.unit_of_measure is UnitOfMeasure.KWH
    assert (elec.usage_to_date, elec.cost_to_date) == (240.0, 72.0)
    assert (elec.forecasted_usage, elec.forecasted_cost) == (500.0, 150.0)
    assert (elec.typical_usage, elec.typical_cost) == (480.0, 140.0)
    assert gas.unit_of_measure is expected_gas_unit
    assert gas.forecasted_usage == 12.0
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]

    graphql_request = next(r for r in session.requests if "dsm-graphql-v1" in r["url"])
    assert graphql_request["method"] == "POST"
    assert "billForecast" in graphql_request["json"]["query"]


@pytest.mark.asyncio
@pytest.mark.parametrize("client_factory", [_pge, _coned], ids=["pge", "coned"])
@pytest.mark.parametrize(
    ("meter_type", "estimate_fields", "expected_usage", "expected_unit", "expected_warning"),
    [
        pytest.param(MeterType.ELEC, {}, 0.0, UnitOfMeasure.KWH, None, id="absent-estimate"),
        pytest.param(MeterType.ELEC, {"estimatedUsage": None}, 0.0, UnitOfMeasure.KWH, None, id="null-estimate"),
        pytest.param(MeterType.ELEC, {"estimatedUsage": {"value": 12.0}}, 12.0, UnitOfMeasure.KWH, None, id="absent-unit"),
        pytest.param(
            MeterType.ELEC, {"estimatedUsage": {"value": 12.0, "unit": None}}, 12.0, UnitOfMeasure.KWH, None, id="null-unit"
        ),
        pytest.param(
            MeterType.ELEC, {"estimatedUsage": {"value": 12.0, "unit": ""}}, 12.0, UnitOfMeasure.KWH, None, id="empty-unit"
        ),
        pytest.param(
            MeterType.GAS,
            {"estimatedUsage": None},
            0.0,
            UnitOfMeasure.THERM,
            "Missing unit of measure, defaulting to THERM",
            id="missing-gas-unit",
        ),
        pytest.param(
            MeterType.WATER,
            {"estimatedUsage": None},
            0.0,
            UnitOfMeasure.KWH,
            "Missing unit of measure, defaulting to KWH",
            id="missing-water-unit",
        ),
        pytest.param(
            MeterType.ELEC,
            {"estimatedUsage": {"value": 12.0, "unit": 0}},
            12.0,
            UnitOfMeasure.KWH,
            "Missing unit of measure, defaulting to KWH",
            id="invalid-zero-unit",
        ),
        pytest.param(
            MeterType.ELEC,
            {"estimatedUsage": {"value": 12.0, "unit": False}},
            12.0,
            UnitOfMeasure.KWH,
            "Missing unit of measure, defaulting to KWH",
            id="invalid-false-unit",
        ),
    ],
)
async def test_get_forecast_infers_only_missing_electric_units(
    client_factory: "Callable[[_FakeSession], Opower]",
    meter_type: MeterType,
    estimate_fields: dict[str, Any],
    expected_usage: float,
    expected_unit: UnitOfMeasure,
    expected_warning: str | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Infer missing electric units without hiding unresolved or malformed units."""
    caplog.set_level(logging.WARNING, logger="opower.opower")
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000003",
                        "meterType": str(meter_type),
                        "readResolution": "DAY",
                    }
                ],
            }
        ]
    }
    graphql = {
        "data": {
            "billingAccountsConnection": {
                "edges": [
                    {
                        "node": {
                            "billForecast": {
                                "timeInterval": "2026-08-31T00:00:00-07:00/2026-10-01T00:00:00-07:00",
                                "currentDateTime": "2026-09-02T00:00:00-07:00",
                                "segments": [
                                    {
                                        "serviceAgreement": {"uuid": _ELEC_ACCOUNT_UUID},
                                        **estimate_fields,
                                        "estimatedUsageCharges": None,
                                        "soFarUsage": {"value": 0.0},
                                        "soFarUsageCharges": {"value": 0.0},
                                        "priorYearUsage": {"value": 241.0},
                                        "priorYearUsageCharges": {"value": 51.0},
                                    }
                                ],
                            }
                        }
                    }
                ]
            }
        }
    }
    session = _FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": graphql})
    forecasts = await client_factory(session).async_get_forecast()

    assert len(forecasts) == 1
    assert forecasts[0].account.uuid == _ELEC_ACCOUNT_UUID
    assert forecasts[0].account.meter_type is meter_type
    assert forecasts[0].unit_of_measure is expected_unit
    assert forecasts[0].forecasted_usage == expected_usage
    assert forecasts[0].forecasted_cost == 0
    assert forecasts[0].typical_usage == 241.0
    warnings = [record.message for record in caplog.records if record.levelno >= logging.WARNING]
    assert warnings == ([expected_warning] if expected_warning is not None else [])


@pytest.mark.asyncio
async def test_get_forecast_skips_unusable_segments(caplog: pytest.LogCaptureFixture) -> None:
    """Skip forecasts for unknown accounts, and nodes without a usable interval."""
    caplog.set_level(logging.WARNING, logger="opower.opower")
    graphql = {
        "data": {
            "billingAccountsConnection": {
                "edges": [
                    {"node": {"billForecast": None}},
                    {"node": {"billForecast": {"timeInterval": "", "segments": []}}},
                    {
                        "node": {
                            "billForecast": {
                                "timeInterval": "2026-07-30T00:00:00-07:00/2026-08-31T00:00:00-07:00",
                                "currentDateTime": "2026-08-15T00:00:00-07:00",
                                "segments": [
                                    # A service agreement that is not one of the user's accounts.
                                    {
                                        "serviceAgreement": {"uuid": _GAS_ACCOUNT_UUID},
                                        "estimatedUsage": {"value": 1.0, "unit": "KWH"},
                                    },
                                    {
                                        "serviceAgreement": {"uuid": _ELEC_ACCOUNT_UUID},
                                        # An unrecognized unit falls back to the meter type default.
                                        "estimatedUsage": {"value": 2.0, "unit": "BTU"},
                                    },
                                ],
                            }
                        }
                    },
                ]
            }
        }
    }
    session = _FakeSession({"multi-account-v1": _CUSTOMERS_RESPONSE, "dsm-graphql-v1": graphql})
    forecasts = await _pge(session).async_get_forecast()

    assert len(forecasts) == 1
    assert forecasts[0].account.uuid == _ELEC_ACCOUNT_UUID
    assert forecasts[0].unit_of_measure is UnitOfMeasure.KWH
    assert forecasts[0].forecasted_usage == 2.0
    # Absent values default to 0 rather than raising.
    assert forecasts[0].cost_to_date == 0
    assert [record.message for record in caplog.records if record.levelno >= logging.WARNING] == [
        "Unknown unit of measure: BTU, defaulting to KWH"
    ]


@pytest.mark.asyncio
async def test_get_forecast_ignores_graphql_errors() -> None:
    """A GraphQL error yields no forecasts instead of failing the update."""
    session = _FakeSession(
        {
            "multi-account-v1": _CUSTOMERS_RESPONSE,
            "dsm-graphql-v1": {"errors": [{"message": "Not authorized"}]},
        }
    )
    assert await _pge(session).async_get_forecast() == []


@pytest.mark.asyncio
async def test_get_bills_parses_segments_and_preserves_nulls(caplog: pytest.LogCaptureFixture) -> None:
    """Parse completed bills using exact UUID and utility ID account matches."""
    caplog.set_level(logging.DEBUG)
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000004",
                        "meterType": "ELEC",
                        "readResolution": "QUARTER_HOUR",
                    },
                    {
                        "uuid": _GAS_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "1000000004",
                        "meterType": "GAS",
                        "readResolution": "DAY",
                    },
                ],
            }
        ]
    }
    older_bill = {
        "billDate": "2026-08-21",
        "timeInterval": "2026-06-23T00:00:00/2026-07-23T00:00:00",
        "usageCharges": {"value": "NaN"},
        "segments": [
            {
                "serviceAgreement": {
                    "uuid": _ELEC_ACCOUNT_UUID,
                    "utilityId": "different-electric-id",
                    "serviceType": "ELECTRICITY",
                },
                "currentAmount": {"value": 120},
                "serviceQuantities": [],
            }
        ],
    }
    graphql = {
        "data": {
            "billingAccountsConnection": {
                "pageInfo": {"hasNextPage": False},
                "edges": [
                    {
                        "node": {
                            "urn": "billing-account",
                            "bills": [
                                older_bill,
                                {
                                    "billDate": "2026-08-21T00:00:00Z",
                                    "timeInterval": "2026-07-23T04:00:00Z/2026-08-21T04:00:00Z",
                                    "usageCharges": {"value": 146.29},
                                    "segments": [
                                        {
                                            "serviceAgreement": {
                                                "uuid": _ELEC_ACCOUNT_UUID,
                                                "utilityId": "different-electric-id",
                                                "serviceType": "ELECTRICITY",
                                            },
                                            "currentAmount": {"value": 189.37},
                                            "serviceQuantities": [
                                                {
                                                    "unit": "kWh",
                                                    "serviceQuantityIdentifier": "NET_USAGE",
                                                    "serviceQuantity": {"value": 448},
                                                },
                                                {"unit": "HCF", "serviceQuantity": {"value": 1}},
                                                {"unit": "MCF", "serviceQuantity": {"value": 2}},
                                                {"unit": "mcf", "serviceQuantity": {"value": 3}},
                                            ],
                                        },
                                        {
                                            "serviceAgreement": {
                                                "uuid": _ELEC_ACCOUNT_UUID,
                                                "utilityId": "different-electric-id",
                                                "serviceType": "ELECTRICITY",
                                            },
                                            "currentAmount": {"value": 5},
                                            "serviceQuantities": [],
                                        },
                                        {
                                            "serviceAgreement": {
                                                "uuid": "different-gas-uuid",
                                                "utilityId": "0001000000004",
                                                "serviceType": "NATURAL_GAS",
                                            },
                                            "currentAmount": None,
                                            "serviceQuantities": [
                                                {
                                                    "unit": "TH",
                                                    "serviceQuantityIdentifier": "DELIVERED",
                                                    "serviceQuantity": None,
                                                }
                                            ],
                                        },
                                    ],
                                },
                                {
                                    "billDate": "not-a-date",
                                    "timeInterval": "invalid",
                                    "segments": [],
                                },
                            ],
                        }
                    }
                ],
            }
        }
    }
    billing_account_edges = cast("list[dict[str, Any]]", graphql["data"]["billingAccountsConnection"]["edges"])
    billing_account_edges.append(billing_account_edges[0])
    session = _FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": graphql})

    bills = await _pge(session).async_get_bills(count_per_billing_account=3)

    assert len(bills) == 2
    bill = bills[0]
    assert bill.bill_date == date(2026, 8, 21)
    assert bill.start_time == datetime(2026, 7, 23, 4, tzinfo=ZoneInfo("UTC"))
    assert bill.end_time == datetime(2026, 8, 21, 4, tzinfo=ZoneInfo("UTC"))
    assert bill.usage_charges == 146.29
    assert [segment.account.uuid for segment in bill.segments] == [
        _ELEC_ACCOUNT_UUID,
        _ELEC_ACCOUNT_UUID,
        _GAS_ACCOUNT_UUID,
    ]
    assert bill.segments[0].current_amount == 189.37
    assert bill.segments[0].service_quantities[0].unit_of_measure is UnitOfMeasure.KWH
    assert bill.segments[0].service_quantities[0].service_quantity_identifier == "NET_USAGE"
    assert bill.segments[0].service_quantities[0].value == 448
    assert bill.segments[0].service_quantities[1].unit_of_measure is UnitOfMeasure.CCF
    assert bill.segments[0].service_quantities[2].unit_of_measure is None
    assert "Unknown completed bill unit of measure" in caplog.text
    assert bill.segments[2].current_amount is None
    assert bill.segments[2].service_quantities[0].unit_of_measure is UnitOfMeasure.THERM
    assert bill.segments[2].service_quantities[0].value is None
    assert bills[1].bill_date == date(2026, 8, 21)
    assert bills[1].end_time == datetime(2026, 7, 23, 7, tzinfo=ZoneInfo("UTC"))
    assert bills[1].usage_charges is None
    assert "Ignoring completed bill with invalid dates" in caplog.text
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]

    graphql_request = next(request for request in session.requests if "dsm-graphql-v1" in request["url"])
    assert graphql_request["json"]["variables"] == {"last": 3}
    assert "bills(last: $last, orderBy: ASCENDING)" in graphql_request["json"]["query"]
    assert "serviceAgreement { uuid utilityId serviceType }" in graphql_request["json"]["query"]
    assert "usageCharges" in graphql_request["json"]["query"]
    assert "currentAmount" in graphql_request["json"]["query"]


@pytest.mark.asyncio
async def test_get_bills_skips_ambiguous_and_invalid_bills(caplog: pytest.LogCaptureFixture) -> None:
    """Do not guess when a bill segment does not identify one account."""
    second_electric_uuid = "44444444-4444-11e5-bf2b-000000000004"
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "shared",
                        "meterType": "ELEC",
                        "readResolution": "DAY",
                    },
                    {
                        "uuid": _GAS_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "shared",
                        "meterType": "GAS",
                        "readResolution": "DAY",
                    },
                    {
                        "uuid": second_electric_uuid,
                        "preferredUtilityAccountId": "shared",
                        "meterType": "ELEC",
                        "readResolution": "DAY",
                    },
                ],
            }
        ]
    }
    graphql = {
        "data": {
            "billingAccountsConnection": {
                "pageInfo": {"hasNextPage": False},
                "edges": [
                    {
                        "node": {
                            "bills": [
                                {
                                    "billDate": "2026-08-21",
                                    "timeInterval": "2026-07-23T04:00:00Z/2026-08-21T04:00:00Z",
                                    "usageCharges": None,
                                    "segments": [
                                        {
                                            "serviceAgreement": {
                                                "uuid": _GAS_ACCOUNT_UUID,
                                                "utilityId": "shared",
                                                "serviceType": "NATURAL_GAS",
                                            },
                                            "currentAmount": {"value": 10},
                                            "serviceQuantities": [],
                                        },
                                        {
                                            "serviceAgreement": {
                                                "uuid": "unknown",
                                                "utilityId": "shared",
                                                "serviceType": "ELECTRICITY",
                                            },
                                            "currentAmount": None,
                                            "serviceQuantities": [],
                                        },
                                    ],
                                },
                                {
                                    "billDate": "not-a-date",
                                    "timeInterval": "invalid",
                                    "segments": [],
                                },
                                {
                                    "billDate": "2026-07-21",
                                    "timeInterval": 20260721,
                                    "segments": [],
                                },
                                {
                                    "billDate": "2026-05-21",
                                    "timeInterval": "2026-04-21T04:00:00Z/2026-05-21T04:00:00Z",
                                    "segments": [],
                                },
                                {
                                    "billDate": "2026-04-21",
                                    "timeInterval": "2026-03-21T04:00:00Z/2026-04-21T04:00:00Z",
                                    "segments": [
                                        {
                                            "serviceAgreement": {
                                                "uuid": "unknown",
                                                "utilityId": "not-a-utility-account-id",
                                                "serviceType": "NATURAL_GAS",
                                            },
                                            "serviceQuantities": [],
                                        }
                                    ],
                                },
                                {
                                    "billDate": "2026-06-21",
                                    "timeInterval": "2026-05-21T04:00:00Z/2026-06-21T04:00:00Z",
                                    "segments": [
                                        {
                                            "serviceAgreement": {
                                                "uuid": "unknown",
                                                "utilityId": "shared",
                                                "serviceType": "STEAM",
                                            },
                                            "serviceQuantities": [],
                                        }
                                    ],
                                },
                            ]
                        }
                    }
                ],
            }
        }
    }

    caplog.set_level(logging.DEBUG)
    opower = _pge(_FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": graphql}))
    bills = await opower.async_get_bills()
    repeated_bills = await opower.async_get_bills()

    assert bills == []
    assert repeated_bills == bills
    assert "a segment cannot be mapped to an account" in caplog.text
    assert "invalid dates" in caplog.text
    assert "without segments" in caplog.text
    warning_records = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warning_records) == 1
    assert all("6 bill(s) could not be parsed or mapped safely" in record.message for record in warning_records)


@pytest.mark.asyncio
async def test_get_bills_scopes_account_mapping_per_customer() -> None:
    """Map identical utility account IDs only within the selected customer."""
    second_customer_uuid = "55555555-5555-11e5-bf2b-000000000005"
    second_account_uuid = "66666666-6666-11e5-bf2b-000000000006"
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "preferredUtilityAccountId": "shared",
                        "meterType": "ELEC",
                        "readResolution": "DAY",
                    }
                ],
            },
            {
                "uuid": second_customer_uuid,
                "utilityAccounts": [
                    {
                        "uuid": second_account_uuid,
                        "preferredUtilityAccountId": "shared",
                        "utilityAccountId2": "only-second",
                        "meterType": "ELEC",
                        "readResolution": "DAY",
                    }
                ],
            },
        ]
    }

    def bill_response(bill_date: str, billing_account_urn: str = "billing-account") -> dict[str, Any]:
        return {
            "data": {
                "billingAccountsConnection": {
                    "pageInfo": {"hasNextPage": False},
                    "edges": [
                        {
                            "node": {
                                "urn": billing_account_urn,
                                "bills": [
                                    {
                                        "billDate": bill_date,
                                        "timeInterval": f"{bill_date}T00:00:00Z/{bill_date}T01:00:00Z",
                                        "usageCharges": {"value": 1},
                                        "segments": [
                                            {
                                                "serviceAgreement": {
                                                    "uuid": "different",
                                                    "utilityId": "shared",
                                                    "serviceType": "ELECTRICITY",
                                                },
                                                "currentAmount": {"value": 2},
                                                "serviceQuantities": [],
                                            }
                                        ],
                                    }
                                ],
                            }
                        }
                    ],
                }
            }
        }

    def graphql_route(request: dict[str, Any]) -> dict[str, Any]:
        selected_entities = request["headers"]["Opower-Selected-Entities"]
        if second_customer_uuid in selected_entities:
            return bill_response("2026-08-02")
        return bill_response("2026-08-01")

    graphql_route.wants_request = True  # type: ignore[attr-defined]
    bills = await _pge(
        _FakeSession(
            {
                "multi-account-v1": customers,
                "dsm-graphql-v1": graphql_route,
            }
        )
    ).async_get_bills()

    assert [bill.bill_date for bill in bills] == [date(2026, 8, 2), date(2026, 8, 1)]
    assert bills[0].segments[0].account.uuid == second_account_uuid
    assert bills[1].segments[0].account.uuid == _ELEC_ACCOUNT_UUID

    duplicate_response = bill_response("2026-08-03")
    agreement = duplicate_response["data"]["billingAccountsConnection"]["edges"][0]["node"]["bills"][0]["segments"][0][
        "serviceAgreement"
    ]
    agreement["uuid"] = _ELEC_ACCOUNT_UUID
    agreement["utilityId"] = "ignored"
    duplicate_bills = await _pge(
        _FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": duplicate_response})
    ).async_get_bills()

    assert len(duplicate_bills) == 1
    assert duplicate_bills[0].segments[0].account.uuid == _ELEC_ACCOUNT_UUID

    urnless_response = bill_response("2026-08-03", " ")
    urnless_bills = await _pge(
        _FakeSession({"multi-account-v1": customers, "dsm-graphql-v1": urnless_response})
    ).async_get_bills()

    assert len(urnless_bills) == 2


@pytest.mark.asyncio
async def test_get_bills_rejects_nonpositive_count() -> None:
    """A bill history request must ask for at least one bill."""
    with pytest.raises(ValueError, match="greater than zero"):
        await _pge(_FakeSession({})).async_get_bills(count_per_billing_account=0)


@pytest.mark.asyncio
async def test_normalized_account_identifiers_ignore_falsy_metadata() -> None:
    """Falsy account metadata is excluded from normalized identifiers."""
    customers = {
        "customers": [
            {
                "uuid": _CUSTOMER_UUID,
                "utilityAccounts": [
                    {
                        "uuid": _ELEC_ACCOUNT_UUID,
                        "utilityAccountId": "1000000004",
                        "utilityAccountId2": "",
                        "preferredUtilityAccountId": "1000000004",
                        "servicePointId": 0,
                        "meterType": "ELEC",
                        "readResolution": "DAY",
                    }
                ],
            }
        ]
    }
    opower = _pge(_FakeSession({"multi-account-v1": customers}))
    account = (await opower.async_get_accounts())[0]

    assert "0" not in opower._normalized_account_identifiers(account)


@pytest.mark.asyncio
async def test_get_bills_ignores_graphql_errors_and_keeps_truncated_connections(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """GraphQL failures return no bills, but fetched bills remain usable."""
    caplog.set_level(logging.DEBUG)
    error_session = _FakeSession(
        {
            "multi-account-v1": _CUSTOMERS_RESPONSE,
            "dsm-graphql-v1": {"errors": [{"message": "Not authorized"}]},
        }
    )
    assert await _pge(error_session).async_get_bills() == []
    assert "Ignoring GraphQL completed bills error" in caplog.text
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]

    malformed_session = _FakeSession(
        {
            "multi-account-v1": _CUSTOMERS_RESPONSE,
            "dsm-graphql-v1": {"data": []},
        }
    )
    assert await _pge(malformed_session).async_get_bills() == []

    truncated = {
        "data": {
            "billingAccountsConnection": {
                "pageInfo": {"hasNextPage": True},
                "edges": [
                    {
                        "node": {
                            "urn": "truncated-billing-account",
                            "bills": [
                                {
                                    "billDate": "2026-08-21",
                                    "timeInterval": "2026-07-23T04:00:00Z/2026-08-21T04:00:00Z",
                                    "usageCharges": 10,
                                    "segments": {
                                        "serviceAgreement": {"uuid": _ELEC_ACCOUNT_UUID},
                                        "currentAmount": 12,
                                        "serviceQuantities": {
                                            "unit": "KWH",
                                            "serviceQuantity": 3,
                                        },
                                    },
                                }
                            ],
                        }
                    }
                ],
            }
        }
    }
    truncated_session = _FakeSession(
        {
            "multi-account-v1": _CUSTOMERS_RESPONSE,
            "dsm-graphql-v1": truncated,
        }
    )
    truncated_bills = await _pge(truncated_session).async_get_bills()
    assert len(truncated_bills) == 1
    assert truncated_bills[0].usage_charges is None
    assert truncated_bills[0].segments[0].current_amount is None
    assert truncated_bills[0].segments[0].service_quantities[0].value is None


@pytest.mark.asyncio
async def test_cost_reads_parse_tiered_and_time_of_use_components() -> None:
    """Parse a daily cost response with per-tier, per-TOU-period components."""
    cost_response = {
        "servicePointId": "9000000001",
        "utilityAccountUuid": _ELEC_ACCOUNT_UUID,
        "unit": "KWH",
        "siteTimeZoneId": "America/Los_Angeles",
        "reads": [
            {
                "startTime": "2026-07-01T00:00:00.000-07:00",
                "endTime": "2026-07-02T00:00:00.000-07:00",
                "value": 29.4584,
                "readType": "ACTUAL",
                "providedCost": 9.632872208,
                "readComponents": [
                    {
                        "tierType": "ORDINAL",
                        "tierNumber": 1,
                        "season": "SUMMER",
                        "dayPart": "OFF_PEAK",
                        "cost": 6.724775951,
                        "value": 21.6701,
                    },
                    {
                        "tierType": "ORDINAL",
                        "tierNumber": 2,
                        "season": "SUMMER",
                        "dayPart": "ON_PEAK",
                        "cost": 2.908096257,
                        "value": 7.7883,
                    },
                ],
                "rebateAmount": 0,
                "milesDriven": 49,
                "isPeakPeriod": False,
            },
            # Trailing all-zero reads are days that have not been metered yet.
            {
                "startTime": "2026-07-02T00:00:00.000-07:00",
                "endTime": "2026-07-03T00:00:00.000-07:00",
                "value": 0,
                "readType": "ACTUAL",
                "providedCost": 0,
                "readComponents": None,
                "rebateAmount": None,
                "milesDriven": 0,
                "isPeakPeriod": None,
            },
        ],
        "seriesComponents": None,
        "ratePlans": None,
    }
    session = _FakeSession(
        {
            # REST-only fixture: no registers to enrich the daily reads with.
            "dsm-graphql-v1": _NO_REGISTERS_RESPONSE,
            "cost/utilityAccount": cost_response,
        }
    )
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    result = await _pge(session).async_get_cost_reads(account, AggregateType.DAY, datetime(2026, 7, 1), datetime(2026, 7, 2))

    # The trailing zero read is dropped.
    assert len(result) == 1
    tz = ZoneInfo("America/Los_Angeles")
    assert result[0].start_time == datetime(2026, 7, 1, tzinfo=tz)
    assert result[0].consumption == 29.4584
    assert result[0].provided_cost == 9.632872208
    assert [(c.tier_number, c.day_part, c.cost, c.consumption) for c in result[0].read_components] == [
        (1, "OFF_PEAK", 6.724775951, 21.6701),
        (2, "ON_PEAK", 2.908096257, 7.7883),
    ]

    headers = session.requests[0]["headers"]
    assert headers["authorization"] == f"Bearer {_ACCESS_TOKEN}"
    assert json.loads(headers["Opower-Selected-Entities"]) == [f"urn:opower:customer:uuid:{_CUSTOMER_UUID}"]

    # The cost endpoint takes full timestamps, unlike the usage endpoint.
    params = session.requests[0]["params"]
    assert params == {
        "aggregateType": "day",
        "startDate": "2026-07-01T00:00:00-07:00",
        "endDate": "2026-07-03T00:00:00-07:00",
    }


@pytest.mark.asyncio
async def test_cost_reads_fall_back_to_usage_when_cost_response_is_empty() -> None:
    """An empty cost response falls back to the usage endpoint.

    PG&E returns no reads from the cost endpoint for recent days on some rate
    plans, while the usage endpoint still has the consumption.
    """
    usage_response = {
        "startDate": "2026-08-25",
        "endDate": "2026-08-27",
        "reads": [
            {
                "startTime": "2026-08-25T00:00:00.000-07:00",
                "endTime": "2026-08-26T00:00:00.000-07:00",
                "providedCost": None,
                "milesDriven": 25,
                "demand": None,
                "consumption": {"value": 15.0677, "type": "ACTUAL"},
                "exported": None,
                "grossConsumption": None,
                "grossGeneration": None,
                "imported": None,
                "reactivePower": None,
            },
            {
                "startTime": "2026-08-26T00:00:00.000-07:00",
                "endTime": "2026-08-27T00:00:00.000-07:00",
                "providedCost": None,
                "milesDriven": 19,
                "demand": None,
                "consumption": {"value": 11.4372, "type": "ACTUAL"},
                "exported": None,
                "grossConsumption": None,
                "grossGeneration": None,
                "imported": None,
                "reactivePower": None,
            },
        ],
    }
    cost_response = {
        "servicePointId": "9000000001",
        "utilityAccountUuid": _ELEC_ACCOUNT_UUID,
        "unit": "KWH",
        "siteTimeZoneId": "America/Los_Angeles",
        "reads": [],
        "seriesComponents": [],
        "ratePlans": [
            {
                "code": "HETOUC/NEM2/CCA",
                "name": None,
                "meterType": "ELEC",
                "startDate": "2023-06-12T00:00:00.000-07:00",
                "endDate": None,
                "series": {},
            }
        ],
    }
    session = _FakeSession(
        {
            # REST-only fixture: no registers to enrich the daily reads with.
            "dsm-graphql-v1": _NO_REGISTERS_RESPONSE,
            "cost/utilityAccount": cost_response,
            "/reads": usage_response,
        }
    )
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    result = await _pge(session).async_get_cost_reads(account, AggregateType.DAY, datetime(2026, 8, 25), datetime(2026, 8, 26))

    assert [read.consumption for read in result] == [15.0677, 11.4372]
    # No cost is available on this path.
    assert {read.provided_cost for read in result} == {None}

    assert [r["url"].rsplit("/ei/edge/apis/", maxsplit=1)[1] for r in session.requests] == [
        f"DataBrowser-v1/cws/cost/utilityAccount/{_ELEC_ACCOUNT_UUID}",
        f"DataBrowser-v1/cws/utilities/pge/utilityAccounts/{_ELEC_ACCOUNT_UUID}/reads",
        # Then the registers probe, which this meter answers with a net register only.
        "dsm-graphql-v1/cws/graphql",
    ]
    # The usage endpoint takes plain dates.
    assert session.requests[1]["params"] == {
        "aggregateType": "day",
        "startDate": "2026-08-25",
        "endDate": "2026-08-27",
    }


@pytest.mark.asyncio
async def test_usage_reads_parse_reads() -> None:
    """Usage reads read consumption from the nested consumption object."""
    usage_response = {
        "startDate": "2026-07-10",
        "endDate": "2026-07-11",
        "reads": [
            {
                "startTime": "2026-07-10T00:00:00.000-07:00",
                "endTime": "2026-07-10T01:00:00.000-07:00",
                "providedCost": None,
                "consumption": {"value": 0.58, "type": "ACTUAL"},
            },
            {
                "startTime": "2026-07-10T01:00:00.000-07:00",
                "endTime": "2026-07-10T02:00:00.000-07:00",
                "providedCost": None,
                "consumption": {"value": 0.4942, "type": "ACTUAL"},
            },
        ],
    }
    session = _FakeSession({"/reads": usage_response, "dsm-graphql-v1": _NO_REGISTERS_RESPONSE})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    result = await _pge(session).async_get_usage_reads(
        account, AggregateType.HOUR, datetime(2026, 7, 10), datetime(2026, 7, 10)
    )

    tz = ZoneInfo("America/Los_Angeles")
    assert [read.consumption for read in result] == [0.58, 0.4942]
    assert result[0].start_time == datetime(2026, 7, 10, tzinfo=tz)
    assert result[0].end_time == datetime(2026, 7, 10, 1, tzinfo=tz)


_ELEC_UTILITY_ACCOUNT_ID = "1000000003"
_SERVICE_POINT_UUID = "44444444-4444-11e5-bf2b-000000000004"

# Shape of a dsm-graphql-v1 registers response for a meter with no export register.
_NO_REGISTERS_RESPONSE = {
    "data": {
        "billingAccountByAuthContext": {
            "serviceAgreementsConnection": {
                "edges": [
                    {
                        "node": {
                            "utilityId": _ELEC_UTILITY_ACCOUNT_ID,
                            "serviceType": "ELECTRICITY",
                            "servicePointsConnection": {
                                "edges": [
                                    {
                                        "node": {
                                            "uuid": _SERVICE_POINT_UUID,
                                            "registers": [
                                                {
                                                    "serviceQuantityIdentifier": "NET_USAGE",
                                                    "unitOfMeasure": "KWH",
                                                    "availableReadsTimeInterval": (
                                                        "2024-04-15T00:00:00-07:00/2026-09-01T00:00:00-07:00"
                                                    ),
                                                }
                                            ],
                                        }
                                    }
                                ]
                            },
                        }
                    }
                ]
            }
        }
    }
}


def _registers_response(utility_id: str = _ELEC_UTILITY_ACCOUNT_ID) -> dict[str, Any]:
    """Return a registers response for a meter that does publish import/export."""
    return {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "utilityId": utility_id,
                                "serviceType": "ELECTRICITY",
                                "servicePointsConnection": {
                                    "edges": [
                                        {
                                            "node": {
                                                "uuid": _SERVICE_POINT_UUID,
                                                "registers": [
                                                    {
                                                        "serviceQuantityIdentifier": sqi,
                                                        "unitOfMeasure": "KWH",
                                                        "availableReadsTimeInterval": (
                                                            "2024-04-15T00:00:00-07:00/2027-01-01T00:00:00-08:00"
                                                        ),
                                                    }
                                                    for sqi in ("DELIVERED", "RECEIVED", "NET_USAGE")
                                                ],
                                            }
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                }
            }
        }
    }


def _register_reads_response(
    reads: dict[tuple[str, str], tuple[float | None, float | None]],
) -> dict[str, Any]:
    """Build a readStreams response from {(start_iso, end_iso): (imported, exported)}.

    Each direction is a list of streams, one per register behind it, which is how
    the API returns it even when there is only one.
    """

    def stream(index: int) -> list[dict[str, Any]]:
        return [
            {
                "reads": [
                    {
                        "timeInterval": f"{start}/{end}",
                        "measuredAmount": None if values[index] is None else {"value": values[index]},
                    }
                    for (start, end), values in reads.items()
                ]
            }
        ]

    return {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "servicePointsConnection": {
                                    "edges": [
                                        {
                                            "node": {
                                                "readStreams": {
                                                    "energyDelivered": stream(0),
                                                    "energyReceived": stream(1),
                                                }
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    ]
                }
            }
        }
    }


def _elec_account() -> Account:
    """Return the electric account used by the import/export tests."""
    return Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id=_ELEC_UTILITY_ACCOUNT_ID,
        id=_ELEC_UTILITY_ACCOUNT_ID,
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )


class _GraphQLRouter:
    """Route the two GraphQL queries by their content rather than by call order.

    The registers probe and the interval reads POST to the same URL, and the probe
    is repeated on every call, so ordering alone cannot tell them apart.
    """

    wants_request = True

    def __init__(self, registers: Any, reads: Any = None) -> None:
        """Serve `registers` for the probe and `reads` for interval read windows."""
        self.registers = registers
        self.reads = reads
        self.register_queries = 0
        self.read_queries = 0
        self.window_counts: list[int] = []

    def __call__(self, request: dict[str, Any]) -> Any:
        body = request.get("json") or {}
        query = body.get("query", "")
        if "registers" in query:
            self.register_queries += 1
            return self.registers
        self.read_queries += 1
        # Counts the readStreams fields in the document, not the variables, so a
        # reintroduced alias batch trips the guard in
        # test_register_windows_are_fetched_one_per_request.
        self.window_counts.append(query.count("readStreams("))
        if callable(self.reads):
            return self.reads(body.get("variables") or {})
        return self.reads


@pytest.mark.asyncio
async def test_cost_reads_carry_import_export_split() -> None:
    """Interval reads get the gross import/export from the per-register streams."""
    cost = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "value": -5.3404,
                "providedCost": -1.61,
            },
            {
                "startTime": "2026-08-31T13:00:00.000-07:00",
                "endTime": "2026-08-31T14:00:00.000-07:00",
                "value": -3.9012,
                "providedCost": -1.18,
            },
        ]
    }
    reads = _register_reads_response(
        {
            ("2026-08-31T19:00:00Z", "2026-08-31T20:00:00Z"): (0.0, 5.3404),
            ("2026-08-31T20:00:00Z", "2026-08-31T21:00:00Z"): (0.2462, 4.1474),
        }
    )
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            "dsm-graphql-v1": _GraphQLRouter(_registers_response(), reads),
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert [(r.imported, r.exported) for r in result] == [(0.0, 5.3404), (0.2462, 4.1474)]
    # The net is untouched; the split is additional information, not a replacement.
    assert [r.consumption for r in result] == [-5.3404, -3.9012]
    assert [r.provided_cost for r in result] == [-1.61, -1.18]


@pytest.mark.asyncio
async def test_import_export_left_unset_without_export_register() -> None:
    """A meter without an export register is fetched exactly as before."""
    cost = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "value": 1.5,
                "providedCost": 0.5,
            }
        ]
    }
    session = _FakeSession({"cost/utilityAccount": cost, "dsm-graphql-v1": _NO_REGISTERS_RESPONSE})
    opower = _pge(session)

    result = await opower.async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert [(r.imported, r.exported) for r in result] == [(None, None)]
    graphql_requests = [r for r in session.requests if "dsm-graphql-v1" in r["url"]]
    assert len(graphql_requests) == 1, "should probe once and not ask for reads"

    # The probe result is cached, so a second fetch makes no further GraphQL calls.
    await opower.async_get_cost_reads(_elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31))
    assert len([r for r in session.requests if "dsm-graphql-v1" in r["url"]]) == 1


@pytest.mark.asyncio
async def test_import_export_skipped_for_bill_aggregation() -> None:
    """The read streams have no bill resolution, so a bill aggregate must not ask."""
    cost = {
        "reads": [
            {
                "startTime": "2026-08-01T00:00:00.000-07:00",
                "endTime": "2026-09-01T00:00:00.000-07:00",
                "value": -673.272,
                "providedCost": -198.14,
            }
        ]
    }
    session = _FakeSession({"cost/utilityAccount": cost})

    await _pge(session).async_get_cost_reads(_elec_account(), AggregateType.BILL, datetime(2026, 8, 1), datetime(2026, 8, 31))

    assert not [r for r in session.requests if "dsm-graphql-v1" in r["url"]]


@pytest.mark.asyncio
async def test_daily_reads_carry_import_export_split() -> None:
    """Daily reads are enriched too, and it is the resolution that needs it most.

    A day on a solar site is usually net-export, so splitting the daily net on its
    sign reports almost no grid import at all.
    """
    cost = {
        "reads": [
            {
                "startTime": "2026-08-05T00:00:00.000-07:00",
                "endTime": "2026-08-06T00:00:00.000-07:00",
                "value": -38.0691,
                "providedCost": -11.42,
            }
        ]
    }
    reads = _register_reads_response({("2026-08-05T07:00:00Z", "2026-08-06T07:00:00Z"): (5.6558, 43.7249)})
    router = _GraphQLRouter(_registers_response(), reads)
    session = _FakeSession({"cost/utilityAccount": cost, "dsm-graphql-v1": router})

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.DAY, datetime(2026, 8, 5), datetime(2026, 8, 5)
    )

    assert [(r.imported, r.exported) for r in result] == [(5.6558, 43.7249)]
    assert router.read_queries == 1
    variables = [r["json"]["variables"] for r in session.requests if "dsm-graphql-v1" in r["url"]]
    assert variables[-1]["resolution"] == "DAY"


@pytest.mark.asyncio
async def test_import_export_ignores_graphql_errors() -> None:
    """A GraphQL failure must not lose the cost reads that already succeeded."""
    cost = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "value": -5.3404,
                "providedCost": -1.61,
            }
        ]
    }
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            "dsm-graphql-v1": {"errors": [{"message": "Not authorized"}]},
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert len(result) == 1
    assert (result[0].imported, result[0].exported) == (None, None)
    assert result[0].consumption == -5.3404


@pytest.mark.asyncio
async def test_import_export_survives_an_unexpected_response_shape() -> None:
    """A response shaped differently must not fail the reads it was enriching.

    The streams have only been seen on one utility. If another serves, say, a list
    where a dict is expected, the parser raises - and the cost reads it was
    decorating are already complete and correct.
    """
    cost = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "value": -5.3404,
                "providedCost": -1.61,
            }
        ]
    }
    malformed: dict[str, Any] = {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "servicePointsConnection": {"edges": [{"node": {"readStreams": [{"energyDelivered": []}]}}]}
                            }
                        }
                    ]
                }
            }
        }
    }
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            "dsm-graphql-v1": _GraphQLRouter(_registers_response(), malformed),
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert [(r.consumption, r.imported, r.exported) for r in result] == [(-5.3404, None, None)]


@pytest.mark.asyncio
async def test_import_export_skips_intervals_the_utility_left_null() -> None:
    """An interval the utility has not published keeps only the net."""
    cost = {
        "reads": [
            {
                "startTime": "2026-03-08T00:00:00.000-08:00",
                "endTime": "2026-03-08T01:00:00.000-08:00",
                "value": 0.3807,
                "providedCost": 0.12,
            },
            {
                "startTime": "2026-03-08T03:00:00.000-07:00",
                "endTime": "2026-03-08T04:00:00.000-07:00",
                "value": 0.3052,
                "providedCost": 0.1,
            },
            {
                "startTime": "2026-03-08T04:00:00.000-07:00",
                "endTime": "2026-03-08T05:00:00.000-07:00",
                "value": 0.5,
                "providedCost": 0.16,
            },
        ]
    }
    reads = _register_reads_response(
        {
            ("2026-03-08T08:00:00Z", "2026-03-08T09:00:00Z"): (None, None),
            ("2026-03-08T10:00:00Z", "2026-03-08T11:00:00Z"): (None, None),
            ("2026-03-08T11:00:00Z", "2026-03-08T12:00:00Z"): (0.5, 0.0),
        }
    )
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            "dsm-graphql-v1": _GraphQLRouter(_registers_response(), reads),
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 3, 8), datetime(2026, 3, 8)
    )

    assert [(r.imported, r.exported) for r in result] == [(None, None), (None, None), (0.5, 0.0)]


@pytest.mark.asyncio
async def test_import_export_keeps_both_halves_of_a_dst_fall_back_hour() -> None:
    """The repeated local hour on a fall-back day must not collapse into one read.

    The two 01:00 reads are equal as local datetimes under PEP 495, so anything
    keyed on the local wall clock would merge them.
    """
    cost = {
        "reads": [
            {
                "startTime": "2025-11-02T01:00:00.000-07:00",
                "endTime": "2025-11-02T01:00:00.000-08:00",
                "value": 0.5055,
                "providedCost": 0.16,
            },
            {
                "startTime": "2025-11-02T01:00:00.000-08:00",
                "endTime": "2025-11-02T02:00:00.000-08:00",
                "value": 0.3929,
                "providedCost": 0.12,
            },
        ]
    }
    reads = _register_reads_response(
        {
            ("2025-11-02T08:00:00Z", "2025-11-02T09:00:00Z"): (0.5055, 0.0),
            ("2025-11-02T09:00:00Z", "2025-11-02T10:00:00Z"): (0.3929, 0.0),
        }
    )
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            "dsm-graphql-v1": _GraphQLRouter(_registers_response(), reads),
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2025, 11, 2), datetime(2025, 11, 2)
    )

    assert len(result) == 2
    assert [r.imported for r in result] == [0.5055, 0.3929]


def _hourly_cost_reads(start: datetime, hours: int) -> dict[str, Any]:
    """Return an hourly cost response of `hours` reads starting at `start` (PDT)."""
    return {
        "reads": [
            {
                "startTime": (start + timedelta(hours=n)).strftime("%Y-%m-%dT%H:%M:%S.000-07:00"),
                "endTime": (start + timedelta(hours=n + 1)).strftime("%Y-%m-%dT%H:%M:%S.000-07:00"),
                "value": 1.0,
                "providedCost": 0.3,
            }
            for n in range(hours)
        ]
    }


@pytest.mark.asyncio
async def test_register_windows_are_fetched_one_per_request() -> None:
    """A window is chunked to the cap, and each chunk is its own request.

    The hourly cap is 720 hours, so five days is a single request. Aliasing the
    field to batch several windows into one request looks like it works, but the
    server does not isolate arguments per alias: every alias returns the same
    payload, drawn from a mix of the windows. See the comment on
    _REGISTER_READS_QUERY.
    """

    async def fetch(days: int) -> _GraphQLRouter:
        router = _GraphQLRouter(_registers_response(), _register_reads_response({}))
        session = _FakeSession(
            {
                "cost/utilityAccount": _hourly_cost_reads(datetime(2026, 6, 1), 24 * days),
                "dsm-graphql-v1": router,
            }
        )
        await _pge(session).async_get_cost_reads(
            _elec_account(), AggregateType.HOUR, datetime(2026, 6, 1), datetime(2026, 6, 1) + timedelta(days=days)
        )
        return router

    assert (await fetch(5)).read_queries == 1, "five days of hours fit in one request"

    router = await fetch(70)
    assert router.read_queries == 3, "70 days needs three chunks of at most 720 hours"
    assert router.window_counts == [1, 1, 1], "never more than one window per request"


@pytest.mark.asyncio
async def test_one_unserved_window_does_not_lose_the_others() -> None:
    """A window the utility has no data for must not discard the rest."""

    def reads(variables: dict[str, Any]) -> Any:
        if variables["timeInterval"].startswith("2026-01-31"):
            return {"errors": [{"message": "No data returned from API"}]}
        return _register_reads_response({("2026-08-05T07:00:00Z", "2026-08-05T08:00:00Z"): (0.25, 4.15)})

    router = _GraphQLRouter(_registers_response(), reads)
    session = _FakeSession({"cost/utilityAccount": {"reads": []}, "dsm-graphql-v1": router})

    result = await _pge(session).async_get_interval_register_reads(
        _elec_account(),
        AggregateType.HOUR,
        datetime(2026, 1, 1, tzinfo=ZoneInfo("America/Los_Angeles")),
        datetime(2026, 4, 1, tzinfo=ZoneInfo("America/Los_Angeles")),
    )

    assert router.read_queries == 3
    assert result, "the windows either side of the bad one must still be returned"


@pytest.mark.asyncio
async def test_register_availability_is_reread_on_every_call() -> None:
    """The available range must not be cached; it moves and it gates the request.

    PG&E's availableReadsTimeInterval ends around the previous midnight. Caching it
    for the life of the session would clamp away the newest hours - exactly the ones
    a caller asks for - and after a while would exclude everything.
    """
    router = _GraphQLRouter(_registers_response(), _register_reads_response({}))
    session = _FakeSession(
        {
            "cost/utilityAccount": _hourly_cost_reads(datetime(2026, 8, 1), 24),
            "dsm-graphql-v1": router,
        }
    )
    opower = _pge(session)

    for _ in range(3):
        await opower.async_get_cost_reads(_elec_account(), AggregateType.HOUR, datetime(2026, 8, 1), datetime(2026, 8, 1))

    assert router.register_queries == 3, "availability must be re-read, not cached"


@pytest.mark.asyncio
async def test_sub_hourly_reads_ask_for_the_matching_resolution() -> None:
    """The registers are served at the requested resolution, sub-hourly included."""
    reads = _register_reads_response({("2026-08-31T07:00:00Z", "2026-08-31T07:15:00Z"): (0.1208, 0.0)})
    router = _GraphQLRouter(_registers_response(), reads)
    session = _FakeSession(
        {
            "cost/utilityAccount": {
                "reads": [
                    {
                        "startTime": "2026-08-31T00:00:00.000-07:00",
                        "endTime": "2026-08-31T00:15:00.000-07:00",
                        "value": 0.1208,
                        "providedCost": 0.04,
                    }
                ]
            },
            "dsm-graphql-v1": router,
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.QUARTER_HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert (result[0].imported, result[0].exported) == (0.1208, 0.0)
    variables = [r["json"]["variables"] for r in session.requests if "dsm-graphql-v1" in r["url"]]
    assert variables[-1]["resolution"] == "QUARTER_HOUR"


@pytest.mark.asyncio
async def test_import_export_requires_the_spans_to_match() -> None:
    """A register read only enriches a cost read covering exactly the same span.

    Otherwise a whole hour's import could be attached to a read covering part of it,
    breaking imported - exported == consumption.
    """
    cost = {
        "reads": [
            {
                # 30 minutes, while the register stream is hourly.
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T12:30:00.000-07:00",
                "value": -2.0,
                "providedCost": -0.6,
            }
        ]
    }
    reads = _register_reads_response({("2026-08-31T19:00:00Z", "2026-08-31T20:00:00Z"): (0.25, 4.15)})
    session = _FakeSession({"cost/utilityAccount": cost, "dsm-graphql-v1": _GraphQLRouter(_registers_response(), reads)})

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert (result[0].imported, result[0].exported) == (None, None)


async def _probe_twice(first: Any) -> int:
    """Run two hourly fetches, serving `first` to the first probe. Return probe count."""
    attempts = {"n": 0}

    def registers(request: dict[str, Any]) -> Any:
        attempts["n"] += 1
        return first if attempts["n"] == 1 else _registers_response()

    registers.wants_request = True  # type: ignore[attr-defined]
    session = _FakeSession(
        {
            "cost/utilityAccount": _hourly_cost_reads(datetime(2026, 8, 1), 1),
            "dsm-graphql-v1": registers,
        }
    )
    opower = _pge(session)
    for _ in range(2):
        await opower.async_get_cost_reads(_elec_account(), AggregateType.HOUR, datetime(2026, 8, 1), datetime(2026, 8, 1))
    return attempts["n"]


@pytest.mark.asyncio
async def test_transient_probe_failure_is_not_cached_as_no_registers() -> None:
    """A 5xx must not disable the split for the rest of the session."""
    assert await _probe_twice(_FakeResponse({"error": "boom"}, status=500)) >= 2


@pytest.mark.asyncio
async def test_empty_probe_response_is_not_cached_as_no_registers() -> None:
    """An empty body is a hiccup, not a meter without registers."""
    assert await _probe_twice({"data": {"billingAccountByAuthContext": None}}) >= 2


@pytest.mark.asyncio
async def test_missing_graphql_endpoint_is_cached_as_no_registers() -> None:
    """A 4xx is structural: the endpoint is absent for this utility, so stop asking."""
    assert await _probe_twice(_FakeResponse({"error": "not found"}, status=404)) == 1


@pytest.mark.asyncio
async def test_partial_rest_split_still_asks_for_the_registers() -> None:
    """A utility publishing `imported` but not `exported` has given us nothing usable."""
    usage = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "consumption": {"value": -3.9, "type": "ACTUAL"},
                "imported": 0.25,
                "exported": None,
            }
        ]
    }
    reads = _register_reads_response({("2026-08-31T19:00:00Z", "2026-08-31T20:00:00Z"): (0.25, 4.15)})
    router = _GraphQLRouter(_registers_response(), reads)
    session = _FakeSession({"utilityAccounts": usage, "dsm-graphql-v1": router})

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31), usage_only=True
    )

    assert router.read_queries == 1, "a half-populated split is not a split"
    assert (result[0].imported, result[0].exported) == (0.25, 4.15)


@pytest.mark.asyncio
async def test_import_export_matches_the_requested_service_agreement() -> None:
    """A customer's other service agreement must not supply the registers."""
    cost = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "value": -5.3404,
                "providedCost": -1.61,
            }
        ]
    }
    session = _FakeSession(
        {
            "cost/utilityAccount": cost,
            # Registers exist, but on a different service agreement.
            "dsm-graphql-v1": _registers_response(utility_id="9999999999"),
        }
    )

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31)
    )

    assert (result[0].imported, result[0].exported) == (None, None)


@pytest.mark.asyncio
async def test_usage_endpoint_import_export_used_without_graphql() -> None:
    """When the utility publishes the split over REST, no GraphQL call is made."""
    usage = {
        "reads": [
            {
                "startTime": "2026-08-31T12:00:00.000-07:00",
                "endTime": "2026-08-31T13:00:00.000-07:00",
                "consumption": {"value": -5.3404, "type": "ACTUAL"},
                "imported": 0.0,
                # Exports are reported negative by some utilities; normalized to a magnitude.
                "exported": -5.3404,
            }
        ]
    }
    session = _FakeSession({"utilityAccounts": usage})

    result = await _pge(session).async_get_cost_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 8, 31), datetime(2026, 8, 31), usage_only=True
    )

    assert (result[0].imported, result[0].exported) == (0.0, 5.3404)
    assert not [r for r in session.requests if "dsm-graphql-v1" in r["url"]]


@pytest.mark.asyncio
async def test_hourly_requests_are_batched_and_ordered() -> None:
    """Hourly ranges are fetched in 26 day windows, newest first, and reassembled."""
    windows: list[tuple[str, str]] = []

    def cost(params: dict[str, str]) -> dict[str, Any]:
        windows.append((params["startDate"], params["endDate"]))
        start = params["startDate"][:10]
        return {
            "reads": [
                {
                    "startTime": f"{start}T00:00:00.000-07:00",
                    "endTime": f"{start}T01:00:00.000-07:00",
                    "value": 1.0,
                    "providedCost": 0.5,
                }
            ]
        }

    session = _FakeSession({"cost/utilityAccount": cost, "dsm-graphql-v1": _NO_REGISTERS_RESPONSE})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    result = await _pge(session).async_get_cost_reads(account, AggregateType.HOUR, datetime(2026, 6, 1), datetime(2026, 7, 31))

    # 61 days back from the end of 2026-07-31 in 26 day windows.
    assert [(start[:10], end[:10]) for start, end in windows] == [
        ("2026-07-06", "2026-08-01"),
        ("2026-06-09", "2026-07-05"),
        ("2026-06-01", "2026-06-08"),
    ]
    # Reads come back in chronological order even though windows are fetched in reverse.
    assert [read.start_time.date().isoformat() for read in result] == ["2026-06-01", "2026-06-09", "2026-07-06"]


@pytest.mark.asyncio
async def test_aggregate_type_must_be_supported_by_read_resolution() -> None:
    """Asking for a finer aggregation than the account supports is rejected."""
    session = _FakeSession({})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_GAS_ACCOUNT_UUID,
        utility_account_id="1000000004",
        id="1000000004",
        meter_type=MeterType.GAS,
        read_resolution=ReadResolution.DAY,
    )

    with pytest.raises(ValueError, match="not supported by account's read_resolution"):
        await _pge(session).async_get_usage_reads(account, AggregateType.HOUR, datetime(2026, 7, 1), datetime(2026, 7, 2))
    assert session.requests == []


@pytest.mark.asyncio
async def test_dated_data_requires_a_date_range_unless_bill() -> None:
    """Only bill aggregation may omit the date range."""
    session = _FakeSession({"cost/utilityAccount": {"reads": []}})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )
    opower = _pge(session)

    with pytest.raises(ValueError, match="start_date is required"):
        await opower.async_get_usage_reads(account, AggregateType.DAY, None, None)
    with pytest.raises(ValueError, match="end_date is required"):
        await opower.async_get_usage_reads(account, AggregateType.DAY, datetime(2026, 7, 1), None)


@pytest.mark.asyncio
async def test_bill_reads_ignore_server_errors() -> None:
    """A 500 from the bill endpoint means no bills yet, not a failure.

    It happens when the requested range predates the account's activation.
    """
    session = _FakeSession({"cost/utilityAccount": _FakeResponse({"error": "server error"}, status=500)})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    assert await _pge(session).async_get_cost_reads(account, AggregateType.BILL) == []


@pytest.mark.asyncio
async def test_realtime_usage_reads_use_the_first_meter() -> None:
    """Realtime reads come from the first meter of the account."""
    meters_response = {"MAID": "1000000002", "meters_ids": ["KWH:DELIVERED", "KWH:RECEIVED", "KWH:NET_USAGE"]}
    usage_response = {
        "reads": [
            {"startTime": "2026-09-01T10:00:00.000-07:00", "endTime": "2026-09-01T10:15:00.000-07:00", "value": 0.25},
            {"startTime": "2026-09-01T10:15:00.000-07:00", "endTime": "2026-09-01T10:30:00.000-07:00", "value": 0.31},
        ]
    }
    session = _FakeSession({"/meters/": usage_response, "/meters": meters_response})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    result = await _pge(session).async_get_realtime_usage_reads(account)

    tz = ZoneInfo("America/Los_Angeles")
    assert [read.consumption for read in result] == [0.25, 0.31]
    assert result[0].start_time == datetime(2026, 9, 1, 10, 0, tzinfo=tz)
    assert session.requests[1]["url"].endswith(
        f"cws-real-time-ami-v1/cws/pge/accounts/{_ELEC_ACCOUNT_UUID}/meters/KWH:DELIVERED/usage"
    )


@pytest.mark.asyncio
async def test_realtime_usage_reads_surface_api_errors() -> None:
    """A meter without realtime data raises with the status and response body."""
    meters_response = {"MAID": "1000000002", "meters_ids": ["KWH:DELIVERED"]}
    error_body = {"error": {"details": "No data returned from API. (00000000-0000-0000-0000-000000000000)"}}
    session = _FakeSession({"/meters/": _FakeResponse(error_body, status=404), "/meters": meters_response})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    with pytest.raises(ApiException) as exc_info:
        await _pge(session).async_get_realtime_usage_reads(account)

    assert exc_info.value.status == 404
    assert "No data returned from API" in (exc_info.value.response_text or "")


@pytest.mark.asyncio
async def test_realtime_usage_reads_require_a_meter() -> None:
    """An account with no meters cannot serve realtime reads."""
    session = _FakeSession({"/meters": {"MAID": "1000000002", "meters_ids": []}})
    account = Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )

    with pytest.raises(CannotConnect):
        await _pge(session).async_get_realtime_usage_reads(account)


def _realtime_account() -> Account:
    """Return a synthetic ConEd electric account."""
    return Account(
        customer=Customer(uuid=_CUSTOMER_UUID),
        uuid=_ELEC_ACCOUNT_UUID,
        utility_account_id="1000000003",
        id="1000000003",
        meter_type=MeterType.ELEC,
        read_resolution=ReadResolution.QUARTER_HOUR,
    )


def _realtime_topology(*billing_accounts: dict[str, Any]) -> dict[str, Any]:
    """Build a GraphQL billing account topology response."""
    return {
        "data": {
            "billingAccountsConnection": {
                "pageInfo": {"hasNextPage": False},
                "edges": [{"node": billing_account} for billing_account in billing_accounts],
            }
        }
    }


def _realtime_billing_account(
    billing_uuid: str,
    service_agreement_uuid: str,
    *,
    account_number: str = "1000000003",
    service_agreement_utility_id: str | None = None,
) -> dict[str, Any]:
    """Build one GraphQL billing account with an electric service point."""
    return {
        "urn": f"urn:opower:v1:account:cned:uuid:{billing_uuid}",
        "uuid": billing_uuid,
        "accountNumber": account_number,
        "utilityId": account_number,
        "serviceAgreementsConnection": {
            "pageInfo": {"hasNextPage": False},
            "edges": [
                {
                    "node": {
                        "uuid": service_agreement_uuid,
                        "utilityId": service_agreement_utility_id,
                        "serviceType": "ELECTRICITY",
                        "servicePointsConnection": {
                            "pageInfo": {"hasNextPage": False},
                            "edges": [
                                {
                                    "node": {
                                        "uuid": f"sp-{service_agreement_uuid}",
                                        "serviceType": "ELECTRICITY",
                                    }
                                }
                            ],
                        },
                    }
                }
            ],
        },
    }


def _realtime_registers(*register_ids: str) -> dict[str, Any]:
    """Build a GraphQL WRTAMI register response."""
    return {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "servicePointsConnection": {
                                    "edges": [
                                        {
                                            "node": {
                                                "intervalReads": [{"registerId": register_id} for register_id in register_ids]
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    ]
                }
            }
        }
    }


def _realtime_usage(*reads: dict[str, Any]) -> dict[str, Any]:
    """Build a GraphQL WRTAMI usage response."""
    return {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "servicePointsConnection": {"edges": [{"node": {"intervalReads": [{"reads": list(reads)}]}}]}
                            }
                        }
                    ]
                }
            }
        }
    }


def test_realtime_graphql_mapping_requires_service_agreement_identifier() -> None:
    """A billing-account match alone cannot identify a service agreement."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()
    topology = _realtime_topology(
        _realtime_billing_account(
            account.uuid,
            "unmatched-service-agreement",
            account_number=account.utility_account_id,
        )
    )

    assert opower._realtime_graphql_mappings(account, topology) == []


@pytest.mark.parametrize(
    ("connection_name", "page_info"),
    [
        ("billing_accounts", {"hasNextPage": True}),
        ("billing_accounts", None),
        ("service_agreements", {"hasNextPage": True}),
        ("service_agreements", None),
        ("service_points", {"hasNextPage": True}),
        ("service_points", None),
    ],
)
def test_realtime_graphql_mapping_requires_complete_connections(
    connection_name: str,
    page_info: dict[str, bool] | None,
) -> None:
    """A truncated or malformed topology cannot establish a safe mapping."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()
    topology = _realtime_topology(
        _realtime_billing_account(
            "selected-billing-account",
            "selected-service-agreement",
            service_agreement_utility_id=account.utility_account_id,
        )
    )
    billing_accounts = topology["data"]["billingAccountsConnection"]
    service_agreements = billing_accounts["edges"][0]["node"]["serviceAgreementsConnection"]
    service_points = service_agreements["edges"][0]["node"]["servicePointsConnection"]
    connection = {
        "billing_accounts": billing_accounts,
        "service_agreements": service_agreements,
        "service_points": service_points,
    }[connection_name]
    if page_info is None:
        connection.pop("pageInfo")
    else:
        connection["pageInfo"] = page_info

    assert opower._realtime_graphql_mappings(account, topology) == []


@pytest.mark.parametrize("duplicate_edge", ["service_agreement", "service_point"])
def test_realtime_graphql_mapping_ignores_duplicate_edges(
    duplicate_edge: str,
) -> None:
    """Duplicate edges for the same UUID do not make a mapping ambiguous."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()
    topology = _realtime_topology(
        _realtime_billing_account(
            "selected-billing-account",
            "selected-service-agreement",
            service_agreement_utility_id=account.utility_account_id,
        )
    )
    billing_account = topology["data"]["billingAccountsConnection"]["edges"][0]["node"]
    service_agreement_edges = billing_account["serviceAgreementsConnection"]["edges"]
    if duplicate_edge == "service_agreement":
        service_agreement_edges.append(service_agreement_edges[0])
    else:
        service_point_edges = service_agreement_edges[0]["node"]["servicePointsConnection"]["edges"]
        service_point_edges.append(service_point_edges[0])

    assert opower._realtime_graphql_mappings(account, topology) == [
        (
            "urn:opower:v1:account:cned:uuid:selected-billing-account",
            "selected-service-agreement",
            "sp-selected-service-agreement",
        )
    ]


@pytest.mark.asyncio
async def test_realtime_usage_reads_use_graphql_net_usage_and_cache_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ConEd uses unverified NET_USAGE reads and caches stable register metadata."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()
    calls: list[tuple[str, dict[str, Any] | None]] = []

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del headers
        calls.append((query, variables))
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "other-billing-account",
                    "other-service-agreement",
                    account_number="9999999999",
                ),
                _realtime_billing_account(
                    "selected-billing-account",
                    "selected-service-agreement",
                    account_number="9999999998",
                    service_agreement_utility_id=account.utility_account_id,
                ),
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers("net-register")
        return _realtime_usage(
            {
                "timeInterval": "2026-09-01T10:15:00-04:00/2026-09-01T10:30:00-04:00",
                "measuredAmount": {"value": -0.12},
            },
            {
                "timeInterval": "2026-09-01T10:00:00-04:00/2026-09-01T10:15:00-04:00",
                "measuredAmount": {"value": 0.25},
            },
            {
                "timeInterval": "2026-09-01T10:30:00-04:00/2026-09-01T10:45:00-04:00",
                "measuredAmount": None,
            },
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    first = await opower.async_get_realtime_usage_reads(account)
    second = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in first] == [0.25, -0.12]
    assert second == first
    assert first[0].start_time == datetime(2026, 9, 1, 10, 0, tzinfo=ZoneInfo("America/New_York"))
    assert sum("WRTAMI_GetTopology" in query for query, _ in calls) == 1
    assert sum("WRTAMI_GetRegisters" in query for query, _ in calls) == 1
    assert sum("WRTAMI_GetRegisterUsage" in query for query, _ in calls) == 2
    realtime_queries = [query for query, _ in calls if "WRTAMI_GetRegisters" in query or "WRTAMI_GetRegisterUsage" in query]
    assert all("serviceQuantityIdentifier: [NET_USAGE]" in query for query in realtime_queries)
    assert all("onlyUnverifiedStreams: true" in query for query in realtime_queries)
    usage_variables = next(variables for query, variables in calls if "WRTAMI_GetRegisterUsage" in query)
    assert usage_variables == {
        "selectedAccount": ("urn:opower:v1:account:cned:uuid:selected-billing-account"),
        "registerId": "net-register",
        "saUuid": "selected-service-agreement",
        "spUuid": "sp-selected-service-agreement",
    }


@pytest.mark.asyncio
async def test_realtime_usage_reads_fall_back_when_graphql_mapping_is_ambiguous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multiple matching GraphQL account paths use the compatibility REST API."""
    meters_response = {"meters_ids": ["KWH:NET_USAGE"]}
    usage_response = {
        "reads": [
            {
                "startTime": "2026-09-01T10:00:00-04:00",
                "endTime": "2026-09-01T10:15:00-04:00",
                "value": 0.4,
            }
        ]
    }
    session = _FakeSession({"/meters/": usage_response, "/meters": meters_response})
    opower = _coned(session)
    account = _realtime_account()
    topology_calls = 0

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal topology_calls
        del query, headers, variables
        topology_calls += 1
        return _realtime_topology(
            _realtime_billing_account(
                "billing-1",
                "service-agreement-1",
                service_agreement_utility_id=account.utility_account_id,
            ),
            _realtime_billing_account(
                "billing-2",
                "service-agreement-2",
                service_agreement_utility_id=account.utility_account_id,
            ),
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    first = await opower.async_get_realtime_usage_reads(account)
    second = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in first] == [0.4]
    assert second == first
    assert topology_calls == 1
    assert [request["method"] for request in session.requests] == ["GET", "GET", "GET"]


@pytest.mark.asyncio
async def test_realtime_discovery_is_not_disabled_by_an_empty_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty topology body is a hiccup, not an account without a stream.

    Caching it would pin the utility to the legacy REST endpoint - the one that
    now returns 424 - until the next restart.
    """
    meters_response = {"meters_ids": ["KWH:NET_USAGE"]}
    rest_usage = {"reads": [{"startTime": "2026-09-01T10:00:00-04:00", "endTime": "2026-09-01T10:15:00-04:00", "value": 0.4}]}
    session = _FakeSession({"/meters/": rest_usage, "/meters": meters_response})
    opower = _coned(session)
    account = _realtime_account()
    calls = 0

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal calls
        del headers, variables
        calls += 1
        if calls == 1:
            return {"data": {"billingAccountsConnection": None}}
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "billing-1",
                    "service-agreement-1",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers("KWH:NET_USAGE")
        return _realtime_usage(
            {
                "timeInterval": "2026-09-01T14:00:00Z/2026-09-01T14:15:00Z",
                "measuredAmount": {"value": 0.25},
            }
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    first = await opower.async_get_realtime_usage_reads(account)
    second = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in first] == [0.4], "empty body falls back to REST"
    assert [read.consumption for read in second] == [0.25], "and must retry GraphQL next time"


@pytest.mark.asyncio
async def test_realtime_usage_reads_rediscover_after_the_mapping_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cached mapping that stops resolving is dropped, not retried forever."""
    meters_response = {"meters_ids": ["KWH:NET_USAGE"]}
    rest_usage = {"reads": [{"startTime": "2026-09-01T10:00:00-04:00", "endTime": "2026-09-01T10:15:00-04:00", "value": 0.4}]}
    session = _FakeSession({"/meters/": rest_usage, "/meters": meters_response})
    opower = _coned(session)
    account = _realtime_account()
    topology_calls = 0
    usage_calls = 0

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal topology_calls, usage_calls
        del headers, variables
        if "WRTAMI_GetTopology" in query:
            topology_calls += 1
            return _realtime_topology(
                _realtime_billing_account(
                    "billing-1",
                    "service-agreement-1",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers("KWH:NET_USAGE")
        usage_calls += 1
        if usage_calls == 1:
            # The register the mapping was built on has gone away.
            return {"data": {"billingAccountByAuthContext": {"serviceAgreementsConnection": {"edges": []}}}}
        return _realtime_usage(
            {
                "timeInterval": "2026-09-01T14:00:00Z/2026-09-01T14:15:00Z",
                "measuredAmount": {"value": 0.25},
            }
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    first = await opower.async_get_realtime_usage_reads(account)
    second = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in first] == [0.4], "a changed mapping falls back to REST"
    assert [read.consumption for read in second] == [0.25]
    assert topology_calls == 2, "the stale mapping must be rediscovered, not reused"


@pytest.mark.asyncio
async def test_realtime_usage_reads_skip_graphql_for_non_electric_meters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both GraphQL queries ask for KWH, so a gas meter must not pay for them."""
    meters_response = {"meters_ids": ["THERM:NET_USAGE"]}
    rest_usage = {"reads": [{"startTime": "2026-09-01T10:00:00-04:00", "endTime": "2026-09-01T10:15:00-04:00", "value": 0.4}]}
    session = _FakeSession({"/meters/": rest_usage, "/meters": meters_response})
    opower = _coned(session)
    gas_account = dataclasses.replace(_realtime_account(), meter_type=MeterType.GAS)
    calls = 0

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal calls
        del query, headers, variables
        calls += 1
        return {}

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    result = await opower.async_get_realtime_usage_reads(gas_account)

    assert [read.consumption for read in result] == [0.4]
    assert calls == 0, "no GraphQL round trip for a meter the queries cannot serve"


@pytest.mark.asyncio
async def test_realtime_usage_reads_fall_back_on_an_unparsable_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read that will not parse must fall back, not raise at the caller."""
    meters_response = {"meters_ids": ["KWH:NET_USAGE"]}
    rest_usage = {"reads": [{"startTime": "2026-09-01T10:00:00-04:00", "endTime": "2026-09-01T10:15:00-04:00", "value": 0.4}]}
    session = _FakeSession({"/meters/": rest_usage, "/meters": meters_response})
    opower = _coned(session)
    account = _realtime_account()

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del headers, variables
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "billing-1",
                    "service-agreement-1",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers("KWH:NET_USAGE")
        return _realtime_usage(
            {
                "timeInterval": "not-a-timestamp/also-not-a-timestamp",
                "measuredAmount": {"value": 0.25},
            }
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    result = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in result] == [0.4]


@pytest.mark.asyncio
async def test_realtime_usage_reads_select_net_usage_register(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A NET_USAGE register is selected from a net-metered register set."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()
    usage_variables: dict[str, Any] | None = None

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal usage_variables
        del headers
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "selected-billing-account",
                    "selected-service-agreement",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers(
                "KWH:DELIVERED",
                "KWH:RECEIVED",
                "KWH:NET_USAGE",
            )
        usage_variables = variables
        return _realtime_usage(
            {
                "timeInterval": "2026-09-01T10:00:00-04:00/2026-09-01T10:15:00-04:00",
                "measuredAmount": {"value": -0.4},
            }
        )

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    result = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in result] == [-0.4]
    assert usage_variables is not None
    assert usage_variables["registerId"] == "KWH:NET_USAGE"


@pytest.mark.parametrize(
    "graphql_reads",
    [
        (),
        (
            {
                "timeInterval": "2026-09-01T10:00:00-04:00/2026-09-01T10:15:00-04:00",
                "measuredAmount": None,
            },
        ),
    ],
)
@pytest.mark.asyncio
async def test_realtime_usage_reads_return_empty_for_valid_no_data(
    monkeypatch: pytest.MonkeyPatch,
    graphql_reads: tuple[dict[str, Any], ...],
) -> None:
    """A valid empty or null-only GraphQL stream does not use REST fallback."""
    opower = _coned(_FakeSession({}))
    account = _realtime_account()

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del headers, variables
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "selected-billing-account",
                    "selected-service-agreement",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers("opaque-register")
        return _realtime_usage(*graphql_reads)

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    assert await opower.async_get_realtime_usage_reads(account) == []


@pytest.mark.parametrize(
    "register_ids",
    [
        ("opaque-register-1", "opaque-register-2"),
        ("KWH:DELIVERED",),
        ("KWH:RECEIVED",),
    ],
)
@pytest.mark.asyncio
async def test_realtime_usage_reads_fall_back_when_register_mapping_is_ambiguous(
    monkeypatch: pytest.MonkeyPatch,
    register_ids: tuple[str, ...],
) -> None:
    """Unidentified or directional GraphQL registers use compatibility REST."""
    session = _FakeSession(
        {
            "/meters/": {
                "reads": [
                    {
                        "startTime": "2026-09-01T10:00:00-04:00",
                        "endTime": "2026-09-01T10:15:00-04:00",
                        "value": 0.4,
                    }
                ]
            },
            "/meters": {"meters_ids": ["KWH:NET_USAGE"]},
        }
    )
    opower = _coned(session)
    account = _realtime_account()
    graphql_calls = 0

    async def fake_post_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        nonlocal graphql_calls
        del headers, variables
        graphql_calls += 1
        if "WRTAMI_GetTopology" in query:
            return _realtime_topology(
                _realtime_billing_account(
                    "selected-billing-account",
                    "selected-service-agreement",
                    service_agreement_utility_id=account.utility_account_id,
                )
            )
        if "WRTAMI_GetRegisters" in query:
            return _realtime_registers(*register_ids)
        pytest.fail("GraphQL usage must not be queried for ambiguous registers")

    monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

    first = await opower.async_get_realtime_usage_reads(account)
    second = await opower.async_get_realtime_usage_reads(account)

    assert [read.consumption for read in first] == [0.4]
    assert second == first
    assert graphql_calls == 2
    assert [request["method"] for request in session.requests] == ["GET", "GET", "GET"]


@pytest.mark.asyncio
async def test_realtime_usage_reads_fall_back_when_graphql_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A GraphQL API failure uses the existing realtime REST path."""
    session = _FakeSession(
        {
            "/meters/": {
                "reads": [
                    {
                        "startTime": "2026-09-01T10:00:00-04:00",
                        "endTime": "2026-09-01T10:15:00-04:00",
                        "value": 0.4,
                    }
                ]
            },
            "/meters": {"meters_ids": ["KWH:NET_USAGE"]},
        }
    )
    opower = _coned(session)

    async def fail_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del query, headers, variables
        raise ApiException("GraphQL failed", url="https://example.test/graphql")

    monkeypatch.setattr(opower, "_async_post_graphql", fail_graphql)

    result = await opower.async_get_realtime_usage_reads(_realtime_account())

    assert [read.consumption for read in result] == [0.4]


@pytest.mark.asyncio
async def test_realtime_usage_reads_surface_rest_error_after_graphql_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The compatibility REST error propagates when both realtime paths fail."""
    session = _FakeSession(
        {
            "/meters": _FakeResponse(
                {"error": {"details": "No meter asset ID returned"}},
                status=424,
            )
        }
    )
    opower = _coned(session)

    async def fail_graphql(
        query: str,
        headers: dict[str, str],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del query, headers, variables
        raise ApiException("GraphQL failed", url="https://example.test/graphql")

    monkeypatch.setattr(opower, "_async_post_graphql", fail_graphql)

    with pytest.raises(ApiException) as exc_info:
        await opower.async_get_realtime_usage_reads(_realtime_account())

    assert exc_info.value.status == 424
    assert "No meter asset ID returned" in (exc_info.value.response_text or "")


def test_select_utility_accepts_name_and_class_name() -> None:
    """Utilities can be selected by display name or class name, case insensitively."""
    assert select_utility("pge") is PGE
    assert select_utility("PGE") is PGE
    assert select_utility("Pacific Gas and Electric Company (PG&E)") is PGE
    with pytest.raises(ValueError, match="not found"):
        select_utility("Not A Utility")


def test_supported_utility_names_are_sorted_and_unique() -> None:
    """Every supported utility contributes exactly one, sorted, display name."""
    names = get_supported_utility_names()

    assert names == sorted(names)
    assert len(names) == len(set(names))
    assert len(names) == len(get_supported_utilities())
    assert "Pacific Gas and Electric Company (PG&E)" in names


@pytest.mark.asyncio
async def test_batches_do_not_duplicate_reads_at_a_dst_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Overlapping reads at a batch boundary must be returned once.

    The server treats endDate as a fixed 24 hour span, so a batch that ends on
    the 23 hour day of a spring forward DST change returns one read past the
    requested window. That read is the first read of the next batch, so without
    de-duplication the hour is counted twice.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "pge", username="test", password="test")  # noqa: S106

        async def fake_async_fetch(
            account: Account,
            aggregate_type: AggregateType,
            start_date: Any = None,
            end_date: Any = None,
            usage_only: bool = False,
        ) -> tuple[list[dict[str, Any]], bool]:
            # Newest batch starts at the seam; the older batch overshoots into it.
            if start_date.date() == date(2026, 3, 9):
                return [{"startTime": "2026-03-09T00:00:00-07:00"}], False
            return [
                {"startTime": "2026-03-08T00:00:00-08:00"},
                {"startTime": "2026-03-09T00:00:00-07:00"},
            ], False

        monkeypatch.setattr(opower, "_async_fetch", fake_async_fetch)

        reads = await opower._async_get_dated_data(
            _elec_account(),
            AggregateType.HOUR,
            datetime(2026, 2, 22),
            datetime(2026, 4, 3),
        )

        start_times = [read["startTime"] for read in reads]
        assert start_times == sorted(start_times)
        assert len(start_times) == len(set(start_times))
        assert start_times.count("2026-03-09T00:00:00-07:00") == 1


@pytest.mark.asyncio
async def test_last_batch_of_one_day_is_still_fetched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A trailing one day batch must be requested, not dropped.

    The requested window is inclusive of the batch's end day, so when the range
    start lands exactly one day before a batch boundary the remaining batch is a
    single day wide. Treating that as an empty range dropped the first day.
    """
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(session, "pge", username="test", password="test")  # noqa: S106

        windows: list[tuple[date, date]] = []

        async def fake_async_fetch(
            account: Account,
            aggregate_type: AggregateType,
            start_date: Any = None,
            end_date: Any = None,
            usage_only: bool = False,
        ) -> tuple[list[dict[str, Any]], bool]:
            windows.append((start_date.date(), end_date.date()))
            return [{"startTime": start_date.isoformat()}], False

        monkeypatch.setattr(opower, "_async_fetch", fake_async_fetch)

        # HOUR batches are 26 days, so asking for 26 days leaves a one day tail.
        await opower._async_get_dated_data(
            _elec_account(),
            AggregateType.HOUR,
            datetime(2026, 7, 5),
            datetime(2026, 7, 31),
        )

        assert windows == [
            (date(2026, 7, 6), date(2026, 8, 1)),
            (date(2026, 7, 5), date(2026, 7, 5)),
        ]


def _aep(session: _FakeSession) -> Opower:
    """Return an AEP Ohio client wired to a fake session and already logged in."""
    opower = Opower(
        session,  # type: ignore[arg-type]
        "AEP Ohio",
        "test",
        "test",
    )
    opower._access_token = _ACCESS_TOKEN
    return opower


def _net_usage_response(
    reads: list[tuple[str, float | None] | tuple[str, float | None, float]],
    mapped_account: str = _ELEC_ACCOUNT_UUID,
) -> dict[str, Any]:
    """Build a dsm-graphql-v1 readStreams response carrying only netUsage reads.

    Each read is (interval, usage) or (interval, usage, cost); a read without a
    cost stands for one the utility did not rate.
    """

    def to_read(entry: tuple[Any, ...]) -> dict[str, Any]:
        interval, value, *cost = entry
        read: dict[str, Any] = {
            "timeInterval": interval,
            "measuredAmount": None if value is None else {"value": value},
        }
        if cost:
            read["monetaryAmount"] = {"value": cost[0]}
        return read

    return {
        "data": {
            "billingAccountByAuthContext": {
                "serviceAgreementsConnection": {
                    "edges": [
                        {
                            "node": {
                                "utilityId": "unrelated",
                                "mappedUtilityAccounts": [{"uuid": mapped_account}],
                                "servicePointsConnection": {
                                    "edges": [
                                        {
                                            "node": {
                                                "readStreams": {"netUsage": [{"reads": [to_read(entry) for entry in reads]}]}
                                            }
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                }
            }
        }
    }


def _bills_response(segments_per_bill: list[list[dict[str, Any]]]) -> dict[str, Any]:
    """Build a dsm-graphql-v1 bills response from a list of segments per bill."""
    return {
        "data": {
            "billingAccountByAuthContext": {
                "bills": [{"segments": segments} for segments in segments_per_bill],
            }
        }
    }


class _ReadsRouter:
    """Serve the dsm-graphql-v1 queries and record the variables of each request."""

    wants_request = True

    def __init__(self, reads: Any = None, bills: Any = None) -> None:
        """Serve `reads` for readStreams queries and `bills` for bill queries."""
        self.reads = reads
        self.bills = bills
        self.read_variables: list[dict[str, Any]] = []
        self.bill_variables: list[dict[str, Any]] = []

    def __call__(self, request: dict[str, Any]) -> Any:
        body = request.get("json") or {}
        query = body.get("query", "")
        variables = body.get("variables") or {}
        if "registers" in query:
            # The import/export probe: this account has no separate registers.
            return {"data": {"billingAccountByAuthContext": {"serviceAgreementsConnection": {"edges": []}}}}
        if "bills(" in query:
            self.bill_variables.append(variables)
            return self.bills if self.bills is not None else _bills_response([])
        self.read_variables.append(variables)
        return self.reads(variables) if callable(self.reads) else self.reads


@pytest.mark.asyncio
async def test_reads_are_served_from_graphql_when_the_utility_uses_graphql_reads() -> None:
    """A utility that serves reads from dsm-graphql-v1 never touches DataBrowser-v1."""
    router = _ReadsRouter(
        _net_usage_response(
            [
                ("2026-10-09T00:00:00-04:00/2026-10-10T00:00:00-04:00", 34.47, 6.45),
                ("2026-10-10T00:00:00-04:00/2026-10-11T00:00:00-04:00", 27.262, 5.11),
                # Not measured yet: left out rather than reported as zero.
                ("2026-10-11T00:00:00-04:00/2026-10-12T00:00:00-04:00", None),
            ]
        )
    )
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    result = await opower.async_get_cost_reads(
        _elec_account(), AggregateType.DAY, datetime(2026, 10, 9), datetime(2026, 10, 11)
    )

    # The cost is the utility's rating of each read, so no bill request is made;
    # a read that is not measured yet is left out.
    assert [(r.start_time.isoformat(), r.end_time.isoformat(), r.consumption, r.provided_cost) for r in result] == [
        ("2026-10-09T00:00:00-04:00", "2026-10-10T00:00:00-04:00", 34.47, 6.45),
        ("2026-10-10T00:00:00-04:00", "2026-10-11T00:00:00-04:00", 27.262, 5.11),
    ]
    # The caller already pads the range by a day and, like the REST endpoints,
    # the window then covers the whole of its end date.
    assert router.read_variables[0] == {
        "customerUrn": f"urn:opower:customer:uuid:{_CUSTOMER_UUID}",
        "timeInterval": "2026-10-09T00:00:00-04:00/2026-10-13T00:00:00-04:00",
        "resolution": "DAY",
    }
    assert not router.bill_variables

    usage = await opower.async_get_usage_reads(
        _elec_account(), AggregateType.DAY, datetime(2026, 10, 9), datetime(2026, 10, 11)
    )
    assert [r.consumption for r in usage] == [34.47, 27.262]
    # Cost or usage, interval reads never request the bills.
    assert not router.bill_variables
    # DataBrowser-v1 is never asked; the fake session would fail the test if it were.
    assert not any("DataBrowser-v1" in request["url"] for request in session.requests)


@pytest.mark.asyncio
async def test_graphql_bill_reads_match_the_account_and_carry_cost() -> None:
    """Bill reads from GraphQL carry usage and cost for the requested account only."""

    def segment(interval: str, account: str, usage: float, charges: Any, amount: float | None) -> dict[str, Any]:
        if charges is None:
            usage_charges: Any = None
        elif isinstance(charges, list):
            usage_charges = [{"value": charge} for charge in charges]
        else:
            usage_charges = {"value": charges}
        return {
            "usageInterval": interval,
            "serviceAgreement": {"utilityId": "unrelated", "mappedUtilityAccounts": [{"uuid": account}]},
            "serviceQuantities": [
                {"serviceQuantityIdentifier": "NET_USAGE", "serviceQuantity": {"value": usage}},
                {"serviceQuantityIdentifier": "DEMAND", "serviceQuantity": {"value": 9.9}},
            ],
            "usageCharges": usage_charges,
            "currentAmount": None if amount is None else {"value": amount},
        }

    bills = _bills_response(
        [
            [
                segment("2026-07-29T04:00:00Z/2026-08-27T04:00:00Z", _ELEC_ACCOUNT_UUID, 1457.0, 196.36, None),
                segment("2026-07-29T04:00:00Z/2026-08-27T04:00:00Z", _GAS_ACCOUNT_UUID, 12.0, 20.0, 30.0),
            ],
            [
                segment("2026-08-27T04:00:00Z/2026-09-26T04:00:00Z", _ELEC_ACCOUNT_UUID, 1501.0, 202.28, 305.44),
            ],
            [
                # A list of charge line items is summed when there is no billed amount.
                segment("2026-09-26T04:00:00Z/2026-10-27T04:00:00Z", _ELEC_ACCOUNT_UUID, 900.0, [1.5, 2.5], None),
            ],
            [
                # Neither a billed amount nor usage charges: no cost, not a cost of 0.
                segment("2026-10-27T04:00:00Z/2026-11-25T05:00:00Z", _ELEC_ACCOUNT_UUID, 50.0, None, None),
            ],
        ]
    )
    router = _ReadsRouter(bills=bills)
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    result = await opower.async_get_cost_reads(_elec_account(), AggregateType.BILL)

    assert [(r.start_time.isoformat(), r.end_time.isoformat(), r.consumption, r.provided_cost) for r in result] == [
        ("2026-07-29T00:00:00-04:00", "2026-08-27T00:00:00-04:00", 1457.0, 196.36),
        # The billed amount wins when a segment carries both.
        ("2026-08-27T00:00:00-04:00", "2026-09-26T00:00:00-04:00", 1501.0, 305.44),
        ("2026-09-26T00:00:00-04:00", "2026-10-27T00:00:00-04:00", 900.0, 4.0),
        ("2026-10-27T00:00:00-04:00", "2026-11-25T00:00:00-05:00", 50.0, None),
    ]
    assert len(router.bill_variables) == 1


@pytest.mark.asyncio
async def test_graphql_reads_split_windows_larger_than_the_server_allows() -> None:
    """A range over the per-request cap is walked in several requests."""
    router = _ReadsRouter(lambda variables: _net_usage_response([(variables["timeInterval"], 1.0)]))
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    reads = await opower._async_fetch_graphql_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 6, 1), datetime(2026, 7, 15)
    )

    # 45 days of hourly reads against a 720 hour cap.
    assert [variables["timeInterval"] for variables in router.read_variables] == [
        "2026-06-01T00:00:00-04:00/2026-07-01T00:00:00-04:00",
        "2026-07-01T00:00:00-04:00/2026-07-16T00:00:00-04:00",
    ]
    assert len(reads) == 2
    # Reads the utility did not rate come back without a cost rather than at zero.
    assert [read["providedCost"] for read in reads] == [None, None]


@pytest.mark.asyncio
async def test_graphql_day_reads_split_before_the_unrated_range() -> None:
    """A day range over the rated cap is walked in several requests.

    From 364 days up the server stops rating day reads, so the cap is 363.
    """
    router = _ReadsRouter(lambda variables: _net_usage_response([(variables["timeInterval"], 1.0, 0.5)]))
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    reads = await opower._async_fetch_graphql_reads(
        _elec_account(), AggregateType.DAY, datetime(2025, 6, 2), datetime(2026, 6, 1)
    )

    # 365 days of daily reads against a 363 day cap.
    assert [variables["timeInterval"] for variables in router.read_variables] == [
        "2025-06-02T00:00:00-04:00/2026-05-31T00:00:00-04:00",
        "2026-05-31T00:00:00-04:00/2026-06-02T00:00:00-04:00",
    ]
    assert [(read["startTime"], read["providedCost"]) for read in reads] == [
        ("2025-06-02T00:00:00-04:00", 0.5),
        ("2026-05-31T00:00:00-04:00", 0.5),
    ]


@pytest.mark.asyncio
async def test_graphql_day_reads_do_not_split_dated_data_batches() -> None:
    """Each daily batch from _async_get_dated_data fits in one 363-day GraphQL request."""
    router = _ReadsRouter(lambda variables: _net_usage_response([(variables["timeInterval"], 1.0, 0.5)]))
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    await opower.async_get_cost_reads(_elec_account(), AggregateType.DAY, datetime(2025, 9, 25), datetime(2026, 10, 30))

    assert [variables["timeInterval"] for variables in router.read_variables] == [
        "2025-11-03T00:00:00-05:00/2026-11-01T00:00:00-04:00",
        "2025-09-25T00:00:00-04:00/2025-11-03T00:00:00-05:00",
    ]


@pytest.mark.asyncio
async def test_graphql_hourly_reads_step_by_elapsed_hours_across_dst_fall_back() -> None:
    """A 720-hour sub-daily window across a 25-hour fall-back day must not span 721 hours."""
    router = _ReadsRouter(lambda variables: _net_usage_response([(variables["timeInterval"], 1.0)]))
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    await opower._async_fetch_graphql_reads(
        _elec_account(), AggregateType.HOUR, datetime(2025, 10, 15), datetime(2025, 11, 28)
    )

    assert [variables["timeInterval"] for variables in router.read_variables] == [
        "2025-10-15T00:00:00-04:00/2025-11-13T23:00:00-05:00",
        "2025-11-13T23:00:00-05:00/2025-11-29T00:00:00-05:00",
    ]


@pytest.mark.asyncio
async def test_register_day_reads_split_on_local_midnight_across_dst() -> None:
    """Daily register windows split on local midnight so a DST shift does not drop a day."""
    intervals: list[str] = []

    def reads(variables: dict[str, Any]) -> Any:
        intervals.append(variables["timeInterval"])
        return _register_reads_response({})

    router = _GraphQLRouter(_registers_response(), reads)
    session = _FakeSession({"dsm-graphql-v1": router})
    tz = ZoneInfo("America/Los_Angeles")

    await _pge(session).async_get_interval_register_reads(
        _elec_account(),
        AggregateType.DAY,
        datetime(2025, 3, 10, 0, 0, tzinfo=tz),
        datetime(2026, 3, 10, 0, 0, tzinfo=tz),
    )

    assert intervals == [
        "2025-03-10T00:00:00-07:00/2026-03-08T00:00:00-08:00",
        "2026-03-08T00:00:00-08:00/2026-03-10T00:00:00-07:00",
    ]


@pytest.mark.asyncio
async def test_graphql_reads_serving_a_boundary_read_twice_count_it_once() -> None:
    """A read served by both windows it straddles is kept, not added twice."""

    def reads_for_window(variables: dict[str, Any]) -> dict[str, Any]:
        window_start = str(variables["timeInterval"]).split("/")[0]
        if window_start.startswith("2026-06"):
            return _net_usage_response(
                [
                    ("2026-06-30T22:00:00-04:00/2026-06-30T23:00:00-04:00", 1.0, 0.1),
                    ("2026-06-30T23:00:00-04:00/2026-07-01T00:00:00-04:00", 2.0, 0.2),
                ]
            )
        # The second window re-serves the read ending exactly at its start, as
        # the REST endpoints are known to serve one read past the window.
        return _net_usage_response(
            [
                ("2026-06-30T23:00:00-04:00/2026-07-01T00:00:00-04:00", 2.0, 0.2),
                ("2026-07-01T00:00:00-04:00/2026-07-01T01:00:00-04:00", 3.0, 0.3),
            ]
        )

    router = _ReadsRouter(reads_for_window)
    session = _FakeSession({"dsm-graphql-v1": router})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    reads = await opower._async_fetch_graphql_reads(
        _elec_account(), AggregateType.HOUR, datetime(2026, 6, 1), datetime(2026, 7, 15)
    )

    # Both the usage and the cost of the boundary read are kept once.
    assert {read["startTime"]: (read["value"], read["providedCost"]) for read in reads} == {
        "2026-06-30T22:00:00-04:00": (1.0, 0.1),
        "2026-06-30T23:00:00-04:00": (2.0, 0.2),
        "2026-07-01T00:00:00-04:00": (3.0, 0.3),
    }


@pytest.mark.asyncio
async def test_graphql_read_errors_reach_the_caller() -> None:
    """Failures from dsm-graphql-v1 surface to the caller; DataBrowser-v1 is not tried."""
    session = _FakeSession({"dsm-graphql-v1": _FakeResponse({}, status=404)})
    opower = _aep(session)
    opower.utility._subdomain = "aepo"  # type: ignore[attr-defined]

    with pytest.raises(ApiException) as err:
        await opower.async_get_cost_reads(_elec_account(), AggregateType.BILL)

    assert err.value.status == 404
    assert not any("DataBrowser-v1" in request["url"] for request in session.requests)


@pytest.mark.asyncio
async def test_login_timeout_raises_cannot_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """A TimeoutError during utility login is converted to CannotConnect."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        async def raise_timeout(*args: Any, **kwargs: Any) -> str:
            raise TimeoutError("timed out")

        monkeypatch.setattr(opower.utility, "async_login", raise_timeout)

        with pytest.raises(CannotConnect, match="timed out"):
            await opower.async_login()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raised",
    [
        TimeoutError("timed out"),
        json.JSONDecodeError("Expecting value", "", 0),
    ],
)
async def test_request_timeout_and_json_decode_error_raise_api_exception(
    monkeypatch: pytest.MonkeyPatch,
    raised: Exception,
) -> None:
    """TimeoutError and JSONDecodeError in REST and GraphQL helpers raise ApiException."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        def raise_exc(*args: Any, **kwargs: Any) -> Any:
            raise raised

        monkeypatch.setattr(session, "get", raise_exc)
        monkeypatch.setattr(session, "post", raise_exc)

        with pytest.raises(ApiException):
            await opower._async_get_request("https://pge.opower.com/ei/test", {}, {})

        with pytest.raises(ApiException):
            await opower._async_post_graphql("query { test }", {})


@pytest.mark.asyncio
async def test_async_get_accounts_handles_missing_read_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accounts with null or missing readResolution default read_resolution to None."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        async def fake_get_customers() -> list[dict[str, Any]]:
            return [
                {
                    "uuid": "cust-1",
                    "utilityAccounts": [
                        {
                            "uuid": "acc-1",
                            "preferredUtilityAccountId": "111",
                            "meterType": "ELEC",
                            "readResolution": None,
                        },
                        {
                            "uuid": "acc-2",
                            "preferredUtilityAccountId": "222",
                            "meterType": "GAS",
                        },
                    ],
                }
            ]

        monkeypatch.setattr(opower, "_async_get_customers", fake_get_customers)

        accounts = await opower.async_get_accounts()
        assert len(accounts) == 2
        assert accounts[0].read_resolution is None
        assert accounts[1].read_resolution is None


@pytest.mark.asyncio
async def test_async_get_forecast_handles_null_graphql_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    """Forecast parsing tolerates explicit null GraphQL fields such as currentDateTime."""
    async with aiohttp.ClientSession(cookie_jar=create_cookie_jar()) as session:
        opower = Opower(
            session,
            "Pacific Gas and Electric Company (PG&E)",
            username="test",
            password="test",  # noqa: S106
        )

        async def fake_get_customers() -> list[dict[str, Any]]:
            return [
                {
                    "uuid": "cust-1",
                    "utilityAccounts": [
                        {
                            "uuid": "acc-1",
                            "preferredUtilityAccountId": "111",
                            "meterType": "ELEC",
                            "readResolution": "HOUR",
                        }
                    ],
                }
            ]

        async def fake_post_graphql(query: str, headers: dict[str, str], variables: dict[str, Any] | None = None) -> Any:
            return {
                "data": {
                    "billingAccountsConnection": {
                        "edges": [
                            {"node": None},
                            {
                                "node": {
                                    "billForecast": {
                                        "timeInterval": "2026-10-01T00:00:00-07:00/2026-10-31T00:00:00-07:00",
                                        "currentDateTime": None,
                                        "segments": [
                                            {
                                                "serviceAgreement": {"uuid": "acc-1"},
                                                "estimatedUsage": {"value": 300.0, "unit": "KWH"},
                                                "estimatedUsageCharges": {"value": 90.0},
                                                "soFarUsage": {"value": 150.0},
                                                "soFarUsageCharges": {"value": 45.0},
                                                "priorYearUsage": None,
                                                "priorYearUsageCharges": None,
                                            }
                                        ],
                                    }
                                }
                            },
                        ]
                    }
                }
            }

        monkeypatch.setattr(opower, "_async_get_customers", fake_get_customers)
        monkeypatch.setattr(opower, "_async_post_graphql", fake_post_graphql)

        forecasts = await opower.async_get_forecast()
        assert len(forecasts) == 1
        assert forecasts[0].current_date == date(2026, 10, 1)
        assert forecasts[0].forecasted_usage == 300.0


def _make_jwt(payload: dict[str, Any]) -> str:
    """Build an unsigned test JWT with the given payload."""
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{header}.{body}.sig"


class _QueueSession:
    """Mock aiohttp session returning a sequence of MockResponse objects."""

    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.requests: list[dict[str, Any]] = []

    def _next(self, method: str, url: str, **kwargs: Any) -> Any:
        self.requests.append({"method": method, "url": url, **kwargs})
        return self._responses.pop(0)

    def get(self, url: str, **kwargs: Any) -> Any:
        return self._next("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        return self._next("POST", url, **kwargs)


def _make_opower(session: Any, utility_name: str = "Consolidated Edison (ConEd)") -> Opower:
    return Opower(
        cast("aiohttp.ClientSession", session),
        utility_name,
        username="test",
        password="test",  # noqa: S106
    )


def _patch_login(
    monkeypatch: pytest.MonkeyPatch,
    opower: Opower,
    results: Sequence[str | Exception | None],
) -> list[int]:
    calls: list[int] = []

    async def fake_login(*_args: object) -> str | None:
        calls.append(len(calls) + 1)
        await asyncio.sleep(0)
        item = results[min(len(calls) - 1, len(results) - 1)]
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(opower.utility, "async_login", fake_login)
    return calls


def test_jwt_expiration_parsing() -> None:
    """Test _jwt_expiration extracts numeric exp claims and rejects invalid tokens."""
    assert _jwt_expiration(_make_jwt({"exp": 1700000000})) == 1700000000.0
    assert _jwt_expiration(_make_jwt({"exp": 1700000000.5})) == 1700000000.5
    assert _jwt_expiration(_make_jwt({"sub": "user"})) is None
    assert _jwt_expiration(_make_jwt({"exp": "not-a-number"})) is None
    assert _jwt_expiration(_make_jwt({"exp": True})) is None
    assert _jwt_expiration(_make_jwt({"exp": float("nan")})) is None
    assert _jwt_expiration(_make_jwt({"exp": float("inf")})) is None
    assert _jwt_expiration(_make_jwt({"exp": float("-inf")})) is None
    assert _jwt_expiration("opaque-token") is None
    assert _jwt_expiration("a.!!!.c") is None


@pytest.mark.asyncio
async def test_async_login_serializes_and_shares_with_force_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test async_login(force=True) serializes calls and force=False shares in-flight/fresh logins."""
    now, mono = 1_000_000.0, 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    opower = _make_opower(_QueueSession([]))
    active = max_active = calls = 0

    async def slow_login(*_args: object) -> str:
        nonlocal active, max_active, calls
        active += 1
        max_active = max(max_active, active)
        calls += 1
        await asyncio.sleep(0)
        active -= 1
        return _make_jwt({"exp": now + 1800})

    monkeypatch.setattr(opower.utility, "async_login", slow_login)

    # force=False shares concurrent initial logins and reuses the fresh session.
    await asyncio.gather(opower.async_login(force=False), opower.async_login(force=False))
    await opower.async_login(force=False)
    assert calls == 1

    # force=True (default) serializes concurrent calls without overlapping.
    await asyncio.gather(opower.async_login(), opower.async_login())
    assert calls == 3
    assert max_active == 1


@pytest.mark.asyncio
async def test_jwt_session_reused_until_exp_then_refreshed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test JWT tokens stay valid past the fallback TTL and refresh within the exp buffer."""
    now, mono = 1_000_000.0, 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    token1 = _make_jwt({"exp": now + 1800, "seq": 1})
    token2 = _make_jwt({"exp": now + 3600, "seq": 2})
    session = _QueueSession(
        [
            MockResponse(payload={"ok": 1}),
            MockResponse(payload={"data": {"ok": 2}}),
            MockResponse(payload={"ok": 3}),
            MockResponse(payload={"ok": 4}),
        ]
    )
    opower = _make_opower(session)
    calls = _patch_login(monkeypatch, opower, [token1, token2])

    await opower.async_login()
    assert len(calls) == 1

    # 20 minutes later: past 15-minute fallback TTL, still 10 minutes before JWT exp.
    now += 1200.0
    mono += 1200.0
    assert await opower._async_get_request("https://cned.opower.com/ei/test", {}, opower._get_headers()) == {"ok": 1}
    assert await opower._async_post_graphql("query { test }", opower._get_headers()) == {"data": {"ok": 2}}
    assert len(calls) == 1
    assert session.requests[0]["headers"]["authorization"] == f"Bearer {token1}"
    assert session.requests[1]["headers"]["authorization"] == f"Bearer {token1}"

    # 50 seconds before exp (inside the 60s buffer): concurrent requests share one re-login and refresh headers.
    now += 550.0
    mono += 550.0
    r3, r4 = await asyncio.gather(
        opower._async_get_request("https://cned.opower.com/ei/a", {}, opower._get_headers()),
        opower._async_get_request("https://cned.opower.com/ei/b", {}, opower._get_headers()),
    )
    assert {r3["ok"], r4["ok"]} == {3, 4}
    assert len(calls) == 2
    assert [req["headers"]["authorization"] for req in session.requests[2:]] == [f"Bearer {token2}", f"Bearer {token2}"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("utility_name", "tokens", "reuse_after", "refresh_after"),
    [
        ("Consolidated Edison (ConEd)", ["opaque-1", "opaque-2"], 899.0, 901.0),
        ("Sacramento Municipal Utility District (SMUD)", [None, None], 899.0, 901.0),
        # Short-lived 150s JWT preserves its 60s buffer (refreshes at 90s, not 900s).
        (
            "Consolidated Edison (ConEd)",
            [_make_jwt({"exp": 1_000_150.0}), _make_jwt({"exp": 1_000_300.0})],
            89.0,
            91.0,
        ),
        # Clock-skewed / already-near-expiry JWT uses the 60s minimum floor.
        (
            "Consolidated Edison (ConEd)",
            [_make_jwt({"exp": 1_000_010.0}), _make_jwt({"exp": 1_000_010.0})],
            59.0,
            61.0,
        ),
    ],
)
async def test_fallback_ttl_for_non_jwt_cookie_and_short_or_skewed_jwt(
    monkeypatch: pytest.MonkeyPatch,
    utility_name: str,
    tokens: list[str | None],
    reuse_after: float,
    refresh_after: float,
) -> None:
    """Test opaque, cookie, short-lived JWT, and skewed-JWT sessions reuse until deadline and refresh after."""
    mono = 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: 1_000_000.0)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    session = _QueueSession([MockResponse(payload={"ok": 1}), MockResponse(payload={"ok": 2})])
    opower = _make_opower(session, utility_name)
    calls = _patch_login(monkeypatch, opower, list(tokens))

    await opower.async_login()
    assert len(calls) == 1

    # Before deadline: reuses session.
    mono = 100.0 + reuse_after
    await opower._async_get_request("https://example.opower.com/ei/test", {}, opower._get_headers())
    assert len(calls) == 1

    # Past deadline: proactively re-logins.
    mono = 100.0 + refresh_after
    await opower._async_get_request("https://example.opower.com/ei/test", {}, opower._get_headers())
    assert len(calls) == 2
    if tokens[1] is not None:
        assert session.requests[1]["headers"]["authorization"] == f"Bearer {tokens[1]}"
    else:
        assert "authorization" not in session.requests[1]["headers"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["get", "graphql", "cookie"])
async def test_http_401_reauthenticates_and_retries_once(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """Test a 401 on GET, GraphQL, or cookie-based requests re-authenticates once and retries."""
    now = 1_000_000.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)

    token1 = _make_jwt({"exp": now + 1800, "seq": 1})
    token2 = _make_jwt({"exp": now + 1800, "seq": 2})
    session = _QueueSession([MockResponse(status=401, text="Unauthorized"), MockResponse(payload={"data": {"ok": True}})])
    utility_name = "Sacramento Municipal Utility District (SMUD)" if kind == "cookie" else "Consolidated Edison (ConEd)"
    opower = _make_opower(session, utility_name)
    calls = _patch_login(monkeypatch, opower, [None, None] if kind == "cookie" else [token1, token2])

    await opower.async_login()
    if kind == "graphql":
        result = await opower._async_post_graphql("query { test }", opower._get_headers())
    else:
        result = await opower._async_get_request("https://example.opower.com/ei/test", {}, opower._get_headers())

    assert result == {"data": {"ok": True}}
    assert len(calls) == 2
    if kind == "cookie":
        assert "authorization" not in session.requests[0]["headers"]
        assert "authorization" not in session.requests[1]["headers"]
    else:
        assert session.requests[0]["headers"]["authorization"] == f"Bearer {token1}"
        assert session.requests[1]["headers"]["authorization"] == f"Bearer {token2}"


@pytest.mark.asyncio
async def test_concurrent_401_responses_share_single_relogin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test two concurrent requests hitting 401 trigger only one shared re-login."""
    now = 1_000_000.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)

    token1 = _make_jwt({"exp": now + 1800, "seq": 1})
    token2 = _make_jwt({"exp": now + 1800, "seq": 2})

    class _ConcurrentSession:
        def __init__(self) -> None:
            self._entered_401 = 0
            self._both_saw_401 = asyncio.Event()

        def get(self, url: str, **kwargs: Any) -> Any:
            if kwargs["headers"]["authorization"] == f"Bearer {token1}":
                self._entered_401 += 1
                if self._entered_401 == 2:
                    self._both_saw_401.set()

                class _Delayed401(MockResponse):
                    async def __aenter__(self_resp) -> MockResponse:
                        await self._both_saw_401.wait()
                        return self_resp

                return _Delayed401(status=401, text="Unauthorized")
            return MockResponse(payload={"url": url})

    opower = _make_opower(_ConcurrentSession())
    calls = _patch_login(monkeypatch, opower, [token1, token2])
    await opower.async_login()

    r1, r2 = await asyncio.gather(
        opower._async_get_request("https://cned.opower.com/ei/a", {}, opower._get_headers()),
        opower._async_get_request("https://cned.opower.com/ei/b", {}, opower._get_headers()),
    )
    assert (r1, r2) == ({"url": "https://cned.opower.com/ei/a"}, {"url": "https://cned.opower.com/ei/b"})
    assert len(calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(("statuses", "expected_logins"), [([401, 401], 2), ([403], 1), ([500], 1)])
async def test_401_no_infinite_retry_and_403_500_no_relogin(
    monkeypatch: pytest.MonkeyPatch,
    statuses: list[int],
    expected_logins: int,
) -> None:
    """Test second 401 raises ApiException and 403/500 do not trigger re-login."""
    now = 1_000_000.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)

    opower = _make_opower(_QueueSession([MockResponse(status=s, text="err") for s in statuses]))
    calls = _patch_login(monkeypatch, opower, [_make_jwt({"exp": now + 1800})])
    await opower.async_login()

    with pytest.raises(ApiException) as exc_info:
        await opower._async_get_request("https://cned.opower.com/ei/test", {}, opower._get_headers())

    assert exc_info.value.status == statuses[-1]
    assert len(calls) == expected_logins


@pytest.mark.asyncio
@pytest.mark.parametrize("error_cls", [InvalidAuth, CannotConnect])
async def test_relogin_error_propagates_and_clears_deadline(
    monkeypatch: pytest.MonkeyPatch,
    error_cls: type[Exception],
) -> None:
    """Test reactive re-login errors propagate directly and clear the stale session deadline."""
    now, mono = 1_000_000.0, 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    token1 = _make_jwt({"exp": now + 1800, "seq": 1})
    token2 = _make_jwt({"exp": now + 3600, "seq": 2})
    session = _QueueSession([MockResponse(status=401, text="Unauthorized"), MockResponse(payload={"ok": True})])
    opower = _make_opower(session)
    calls = _patch_login(monkeypatch, opower, [token1, error_cls("auth failed"), token2])
    await opower.async_login()

    with pytest.raises(error_cls):
        await opower._async_get_request("https://cned.opower.com/ei/test", {}, opower._get_headers())
    assert opower._session_deadline is None

    # Next request re-authenticates immediately without sending a doomed request with token1.
    assert await opower._async_get_request("https://cned.opower.com/ei/test", {}, opower._get_headers()) == {"ok": True}
    assert len(calls) == 3
    assert len(session.requests) == 2
    assert session.requests[1]["headers"]["authorization"] == f"Bearer {token2}"


@pytest.mark.asyncio
async def test_direct_access_token_without_login_does_not_reauth_on_401(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test callers setting _access_token without async_login do not trigger utility.async_login on 401."""
    session = _QueueSession([MockResponse(status=401, text="Unauthorized")])
    opower = _make_opower(session)
    opower._access_token = "direct-token"  # noqa: S105
    calls = _patch_login(monkeypatch, opower, ["unexpected"])

    with pytest.raises(ApiException) as exc_info:
        await opower._async_get_request("https://cned.opower.com/ei/test", {}, opower._get_headers())

    assert exc_info.value.status == 401
    assert len(calls) == 0
    assert session.requests[0]["headers"]["authorization"] == "Bearer direct-token"


@pytest.mark.asyncio
async def test_per_account_tokens_proactive_and_401_refresh_without_deadlock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test per-account tokens support proactive expiry, 401 header refresh, and nested 401 without deadlock."""
    now, mono = 1_000_000.0, 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    cust1 = "11111111-1111-1111-1111-111111111111"
    cust2 = "22222222-2222-2222-2222-222222222222"
    rounds = [
        (_make_jwt({"exp": now + 600, "c": 1, "r": 1}), _make_jwt({"exp": now + 1800, "c": 2, "r": 1})),
        (_make_jwt({"exp": now + 3600, "c": 1, "r": 2}), _make_jwt({"exp": now + 3600, "c": 2, "r": 2})),
        (_make_jwt({"exp": now + 5400, "c": 1, "r": 3}), _make_jwt({"exp": now + 5400, "c": 2, "r": 3})),
    ]
    cust_responses = [
        MockResponse(payload={"customers": [{"uuid": cust1, "utilityAccounts": []}]}),
        MockResponse(payload={"customers": [{"uuid": cust2, "utilityAccounts": []}]}),
    ]
    session = _QueueSession(
        [
            # Round 1 login
            *cust_responses,
            # Request at +550s (past earliest deadline 540s) -> round 2 login, then succeeds with r2 cust2 token
            *cust_responses,
            MockResponse(payload={"ok": "proactive"}),
            # Next request for cust2 gets 401 -> round 3 login (with a nested 401 that must not deadlock), then retries
            MockResponse(status=401, text="expired"),
            *cust_responses,
            MockResponse(status=401, text="bad third token"),
            MockResponse(payload={"ok": "retried"}),
        ]
    )
    opower = _make_opower(session, "Pacific Gas and Electric Company (PG&E)")
    login_round = 0

    async def fake_login(*_args: object) -> str:
        nonlocal login_round
        login_round += 1
        return rounds[login_round - 1][0]

    async def fake_iter_tokens(*_args: object) -> Any:
        tokens: tuple[str, ...] = rounds[login_round - 1]
        if login_round == 3:
            tokens = (*tokens, "", "bad-third-token")
        for tok in tokens:
            yield tok

    monkeypatch.setattr(opower.utility, "async_login", fake_login)
    monkeypatch.setattr(opower.utility, "async_iter_account_tokens", fake_iter_tokens)

    await opower.async_login()
    assert login_round == 1

    # Past earliest per-account deadline (550 >= 540): proactively refreshes and sends round 2 cust2 token.
    now += 550.0
    mono += 550.0
    assert await opower._async_get_request("https://pge.opower.com/ei/test", {}, opower._get_headers(cust2)) == {
        "ok": "proactive"
    }
    assert login_round == 2
    assert session.requests[4]["headers"]["authorization"] == f"Bearer {rounds[1][1]}"

    # Reactive 401 triggers round 3 login (including nested 401 inside login) and retries with round 3 cust2 token.
    assert await opower._async_get_request("https://pge.opower.com/ei/test", {}, opower._get_headers(cust2)) == {
        "ok": "retried"
    }
    assert login_round == 3
    assert session.requests[5]["headers"]["authorization"] == f"Bearer {rounds[1][1]}"
    assert session.requests[9]["headers"]["authorization"] == f"Bearer {rounds[2][1]}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error_factory", [lambda: InvalidAuth("bad creds"), lambda: MfaChallenge("mfa", Mock(spec=MfaHandlerBase))]
)
async def test_optional_enrichment_helpers_propagate_auth_and_mfa_errors(
    monkeypatch: pytest.MonkeyPatch,
    error_factory: Callable[[], Exception],
) -> None:
    """Test _async_get_usage_after and _async_add_import_export propagate InvalidAuth and MfaChallenge."""
    tz = ZoneInfo("America/New_York")
    account = _realtime_account()
    read = CostRead(
        start_time=datetime(2026, 9, 1, 0, 0, tzinfo=tz),
        end_time=datetime(2026, 9, 1, 1, 0, tzinfo=tz),
        consumption=1.0,
        provided_cost=0.2,
    )
    opower = _make_opower(_QueueSession([]))

    async def fail_dated(*_args: object, **_kwargs: object) -> list[Any]:
        raise error_factory()

    async def fail_registers(*_args: object, **_kwargs: object) -> dict[Any, Any]:
        raise error_factory()

    monkeypatch.setattr(opower, "_async_get_dated_data", fail_dated)
    monkeypatch.setattr(opower, "async_get_interval_register_reads", fail_registers)

    err_type = type(error_factory())
    with pytest.raises(err_type):
        await opower._async_get_usage_after(account, AggregateType.HOUR, read, datetime(2026, 9, 2, 0, 0, tzinfo=tz), tz)

    with pytest.raises(err_type):
        await opower._async_add_import_export(account, AggregateType.HOUR, [read])


@pytest.mark.asyncio
async def test_realtime_usage_does_not_fallback_on_relogin_cannot_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test CannotConnect from re-authentication propagates without falling back to legacy REST."""
    now, mono = 1_000_000.0, 100.0
    monkeypatch.setattr("opower.opower.time.time", lambda: now)
    monkeypatch.setattr("opower.opower.time.monotonic", lambda: mono)

    session = _QueueSession([])
    opower = _make_opower(session)
    calls = _patch_login(monkeypatch, opower, [_make_jwt({"exp": now + 1800}), CannotConnect("login down")])

    await opower.async_login()
    assert len(calls) == 1

    # Expire the session so the GraphQL realtime request triggers a proactive re-login that fails.
    now += 1800.0
    mono += 1800.0
    with pytest.raises(CannotConnect, match="login down"):
        await opower.async_get_realtime_usage_reads(_realtime_account())

    assert len(calls) == 2
    assert session.requests == []


_AEP_TWO_LOGIN_FORMS_HTML = """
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


def test_aep_login_posts_only_the_main_login_form() -> None:
    """With a header login and a main login on the page, only the main one is posted."""
    parser = AEPLoginParser("user@example.com", "secret")
    parser.feed(_AEP_TWO_LOGIN_FORMS_HTML)

    data = parser.form_data()

    assert data["ctl00$cphContentMain$ctl00$ctl01$TbUserID$cphContentMain_ctl00_ctl01_TbUserID"] == "user@example.com"
    assert data["ctl00$cphContentMain$ctl00$ctl01$TbPassword$cphContentMain_ctl00_ctl01_TbPassword"] == "secret"
    assert data["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"] == "Log in"
    assert not [name for name in data if "ctl05" in name]
    assert [name for name in data if name.endswith("$BtnLogin")] == ["ctl00$cphContentMain$ctl00$ctl01$BtnLogin"]
    assert data["__VIEWSTATE"] == "vs"
    assert data["__EVENTVALIDATION"] == "ev"
    assert "ctl00$ctl04$SiteSearchInput" in data


def test_aep_login_single_login_form_is_unchanged() -> None:
    """A page with one login form is posted exactly as parsed."""
    parser = AEPLoginParser("user@example.com", "secret")
    parser.feed(
        '<input type="hidden" name="__VIEWSTATE" value="vs" />'
        '<input name="ctl00$ctl05$ctl05$ctl00$TbUserID$ctl05_ctl05_ctl00_TbUserID" type="text" />'
        '<input name="ctl00$ctl05$ctl05$ctl00$TbPassword$ctl05_ctl05_ctl00_TbPassword" type="password" />'
        '<input type="submit" name="ctl00$ctl05$ctl05$ctl00$BtnLogin" value="GO" />'
    )

    assert parser.form_data() == parser.inputs
    assert parser.inputs["ctl00$ctl05$ctl05$ctl00$TbUserID$ctl05_ctl05_ctl00_TbUserID"] == "user@example.com"
