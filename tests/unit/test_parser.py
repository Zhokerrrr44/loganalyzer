from datetime import UTC, datetime

import pytest

from loganalyzer.domain.errors import LineParseError
from loganalyzer.domain.parser import (
    ParseStats,
    parse_line,
    parse_stream,
    parse_time_local,
)
from tests.helpers import line

VALID = (
    '203.0.113.7 - frank [10/Oct/2026:13:55:36 +0300] "GET /api/items?page=2 HTTP/1.1" '
    '200 2326 "https://example.com/" "Mozilla/5.0" 0.123'
)


def test_parses_combined_line_with_request_time() -> None:
    r = parse_line(VALID)
    assert r.ip == "203.0.113.7"
    assert r.ts == datetime(
        2026, 10, 10, 10, 55, 36, tzinfo=UTC
    )  # +0300 -> UTC
    assert (r.method, r.path, r.protocol) == ("GET", "/api/items", "HTTP/1.1")
    assert (r.status, r.size_bytes) == (200, 2326)
    assert r.referer == "https://example.com/"
    assert r.duration_ms == pytest.approx(123.0)


def test_request_time_is_optional_and_dash_size_is_zero() -> None:
    r = parse_line(line(size="-", rt=None))
    assert r.duration_ms is None
    assert r.size_bytes == 0


def test_ipv6_and_negative_timezone() -> None:
    raw = '2001:db8::1 - - [01/Jan/2026:00:30:00 -0500] "POST /x HTTP/2.0" 201 5 "-" "ua"'
    r = parse_line(raw)
    assert r.ip == "2001:db8::1"
    assert r.ts == datetime(2026, 1, 1, 5, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not a log line",
        '1.2.3.4 - - [10/Oct/2026:13:55:36 +0300] "GET /cut',
        '1.2.3.4 - - [10/Foo/2026:13:55:36 +0300] "GET / HTTP/1.1" 200 1 "-" "-"',
        '1.2.3.4 - - [10/Oct/2026:25:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "-"',
        '1.2.3.4 - - [10/Oct/2026:13:55:36 +0300] "GET / HTTP/1.1" 999 1 "-" "-"',
        '1.2.3.4 - - [10/Oct/2026 13:55:36] "GET / HTTP/1.1" 200 1 "-" "-"',
    ],
)
def test_broken_lines_raise(raw: str) -> None:
    with pytest.raises(LineParseError):
        parse_line(raw)


def test_parse_time_rejects_wrong_length() -> None:
    with pytest.raises(LineParseError):
        parse_time_local("10/Oct/2026")


def test_stream_counts_rejected_and_keeps_going() -> None:
    lines = [line(), "garbage", "", line(status=404), "x" * 10]
    stats = ParseStats()
    records = list(parse_stream(lines, stats))
    assert [r.status for r in records] == [200, 404]
    assert (stats.total, stats.rejected, stats.accepted) == (5, 3, 2)
    assert stats.rejected_lines == [2, 3, 5]


def test_stream_is_lazy() -> None:
    consumed: list[int] = []

    def source() -> object:
        for i in range(1_000_000):
            consumed.append(i)
            yield line()

    stats = ParseStats()
    gen = parse_stream(source(), stats)  # type: ignore[arg-type]
    next(gen)
    next(gen)
    assert len(consumed) == 2


def test_stream_line_numbers_respect_offset() -> None:
    stats = ParseStats()
    list(parse_stream(["bad"], stats, start_line=100))
    assert stats.rejected_lines == [101]


def test_rejected_samples_are_bounded() -> None:
    stats = ParseStats()
    list(parse_stream(["bad"] * 50, stats))
    assert stats.rejected == 50
    assert len(stats.rejected_lines) == 5
