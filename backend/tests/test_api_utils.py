"""app/api/utils.py：时间参数解析、时间范围过滤与分页参数。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.utils import parse_page, parse_time, time_range_filter

UTC = timezone.utc


# ---------------------------------------------------------------- parse_time
@pytest.mark.parametrize("value", [None, "", "   ", "not-a-time", "5x", "12"])
def test_parse_time_invalid_returns_none(value):
    assert parse_time(value) is None


@pytest.mark.parametrize(
    "value, seconds",
    [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400)],
)
def test_parse_time_relative(value, seconds):
    before = datetime.now(UTC)
    parsed = parse_time(value)
    after = datetime.now(UTC)

    assert parsed is not None
    assert parsed.tzinfo is not None
    assert before - timedelta(seconds=seconds) <= parsed <= after - timedelta(seconds=seconds)


def test_parse_time_iso_with_z():
    parsed = parse_time("2024-10-10T05:55:36Z")

    assert parsed == datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC)


def test_parse_time_iso_with_offset():
    parsed = parse_time("2024-10-10T13:55:36+08:00")

    assert parsed == datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC)
    # 同一时刻，保留原始 +08:00 偏移也等价
    assert parsed.timestamp() == datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC).timestamp()


def test_parse_time_naive_is_treated_as_utc():
    parsed = parse_time("2024-10-10T05:55:36")

    assert parsed == datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC)
    assert parsed.tzinfo is not None


# ---------------------------------------------------------------- time_range_filter
def test_time_range_filter_both_none_returns_none():
    assert time_range_filter("@timestamp", None, None) is None


def test_time_range_filter_builds_range_query():
    start = datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC)
    end = datetime(2024, 10, 10, 6, 55, 36, tzinfo=UTC)

    query = time_range_filter("@timestamp", start, end)

    assert query == {
        "range": {
            "@timestamp": {
                "gte": "2024-10-10T05:55:36+00:00",
                "lte": "2024-10-10T06:55:36+00:00",
            }
        }
    }


def test_time_range_filter_partial_bounds():
    start = datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC)
    end = datetime(2024, 10, 10, 6, 55, 36, tzinfo=UTC)

    assert time_range_filter("@timestamp", start, None) == {
        "range": {"@timestamp": {"gte": "2024-10-10T05:55:36+00:00"}}
    }
    assert time_range_filter("@timestamp", None, end) == {
        "range": {"@timestamp": {"lte": "2024-10-10T06:55:36+00:00"}}
    }


def test_time_range_filter_converts_to_utc():
    start = datetime(2024, 10, 10, 13, 55, 36, tzinfo=timezone(timedelta(hours=8)))

    query = time_range_filter("first_seen", start, None)

    assert query == {"range": {"first_seen": {"gte": "2024-10-10T05:55:36+00:00"}}}


# ---------------------------------------------------------------- parse_page
@pytest.mark.parametrize(
    "size, maximum, expected",
    [
        (50, 200, 50),
        (1, 200, 1),
        (0, 200, 1),
        (-10, 200, 1),
        (200, 200, 200),
        (201, 200, 200),
        (1000, 50, 50),
    ],
)
def test_parse_page(size, maximum, expected):
    assert parse_page(size, maximum=maximum) == expected
