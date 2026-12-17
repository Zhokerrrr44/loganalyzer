"""Розбір рядків access.log у комбінованому форматі (Apache/Nginx «combined»).

Формат: ``$remote_addr - $remote_user [$time_local] "$request" $status
$body_bytes_sent "$http_referer" "$http_user_agent"`` з необов'язковим
полем ``$request_time`` (секунди) у кінці рядка.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone

from loganalyzer.domain.errors import LineParseError
from loganalyzer.domain.models import LogRecord

MAX_PATH_LEN = 2048
MAX_UA_LEN = 512
REJECTED_SAMPLES = 5

_LINE_RE = re.compile(
    r"^(?P<ip>[0-9A-Fa-f:.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]{3,10}) (?P<target>\S+) (?P<proto>HTTP/[0-9.]+)" '
    r"(?P<status>\d{3}) (?P<size>\d+|-) "
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
    r"(?: (?P<rt>\d+(?:\.\d+)?))?\s*$"
)

_MONTHS = {
    m: i
    for i, m in enumerate(
        (
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ),
        start=1,
    )
}
_TZ_CACHE: dict[str, timezone] = {}


def parse_time_local(value: str) -> datetime:
    """Перетворює ``10/Oct/2026:13:55:36 +0300`` на datetime в UTC.

    Ручний розбір за фіксованими позиціями замість ``datetime.strptime``:
    профілювання показало, що strptime займав більшу частину часу розбору
    (див. розділ 4.3 пояснювальної записки).
    """
    if (
        len(value) != 26
        or value[2] != "/"
        or value[6] != "/"
        or value[20] != " "
    ):
        raise LineParseError(f"bad timestamp: {value!r}")
    try:
        month = _MONTHS[value[3:6]]
        tz = _TZ_CACHE.get(value[21:])
        if tz is None:
            sign = -1 if value[21] == "-" else 1
            offset = timedelta(
                hours=int(value[22:24]), minutes=int(value[24:26])
            )
            tz = timezone(sign * offset)
            _TZ_CACHE[value[21:]] = tz
        local = datetime(
            int(value[7:11]),
            month,
            int(value[0:2]),
            int(value[12:14]),
            int(value[15:17]),
            int(value[18:20]),
            tzinfo=tz,
        )
    except (KeyError, ValueError) as exc:
        raise LineParseError(f"bad timestamp: {value!r}") from exc
    return local.astimezone(UTC)


def parse_line(line: str) -> LogRecord:
    """Розбирає один рядок; у разі невідповідності формату — LineParseError."""
    m = _LINE_RE.match(line)
    if m is None:
        raise LineParseError("line does not match combined format")
    path = m["target"].split("?", 1)[0][:MAX_PATH_LEN]
    size = m["size"]
    rt = m["rt"]
    try:
        return LogRecord(
            ip=m["ip"],
            ts=parse_time_local(m["ts"]),
            method=m["method"],
            path=path,
            protocol=m["proto"],
            status=int(m["status"]),
            size_bytes=0 if size == "-" else int(size),
            referer=m["referer"],
            user_agent=m["ua"][:MAX_UA_LEN],
            duration_ms=None if rt is None else round(float(rt) * 1000, 3),
        )
    except ValueError as exc:  # інваріанти LogRecord
        raise LineParseError(str(exc)) from exc


@dataclass(slots=True)
class ParseStats:
    """Лічильники конвеєра: скільки рядків прочитано й скільки відхилено."""

    total: int = 0
    rejected: int = 0
    rejected_lines: list[int] = field(default_factory=list)

    @property
    def accepted(self) -> int:
        return self.total - self.rejected

    def reject(self, line_no: int) -> None:
        self.rejected += 1
        if len(self.rejected_lines) < REJECTED_SAMPLES:
            self.rejected_lines.append(line_no)


def parse_stream(
    lines: Iterable[str], stats: ParseStats, start_line: int = 0
) -> Iterator[LogRecord]:
    """Ледачий етап конвеєра: рядок -> LogRecord; биті рядки рахуються й
    пропускаються.
    """
    for line_no, line in enumerate(lines, start=start_line + 1):
        stats.total += 1
        if not line.strip():
            stats.reject(line_no)
            continue
        try:
            yield parse_line(line)
        except LineParseError:
            stats.reject(line_no)
