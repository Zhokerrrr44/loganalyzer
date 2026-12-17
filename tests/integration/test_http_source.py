"""HTTP-джерело: таймаути, повтори з наростаючою паузою, неповторювані помилки."""

import asyncio
from pathlib import Path

import httpx
import pytest
import respx

from loganalyzer.services.ports import FetchFailure, StoredFile
from loganalyzer.sources.http import HttpLogFetcher, default_client_factory

URL = "https://logs.example.com/access.log.1"
BODY = b'1.2.3.4 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"\n'


def _fetcher(
    delays: list[float], retries: int = 3, concurrency: int = 3
) -> HttpLogFetcher:
    async def fake_sleep(d: float) -> None:
        delays.append(d)

    return HttpLogFetcher(
        default_client_factory(2.0),
        retries=retries,
        base_delay=0.5,
        concurrency=concurrency,
        sleep=fake_sleep,  # type: ignore[arg-type]
    )


@respx.mock
def test_success_streams_file_with_checksum(tmp_path: Path) -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, content=BODY))
    [res] = asyncio.run(_fetcher([]).fetch_many([URL], tmp_path))
    assert isinstance(res, StoredFile)
    assert res.path.read_bytes() == BODY
    assert res.size_bytes == len(BODY) and len(res.checksum) == 64


@respx.mock
def test_transient_errors_are_retried_with_backoff(tmp_path: Path) -> None:
    respx.get(URL).mock(
        side_effect=[
            httpx.ConnectError("refused"),
            httpx.Response(503),
            httpx.Response(200, content=BODY),
        ]
    )
    delays: list[float] = []
    [res] = asyncio.run(_fetcher(delays).fetch_many([URL], tmp_path))
    assert isinstance(res, StoredFile)
    assert delays == [0.5, 1.0]  # наростаюча пауза


@respx.mock
def test_retry_after_header_is_respected(tmp_path: Path) -> None:
    respx.get(URL).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.Response(200, content=BODY),
        ]
    )
    delays: list[float] = []
    asyncio.run(_fetcher(delays).fetch_many([URL], tmp_path))
    assert delays == [7.0]


@respx.mock
def test_gives_up_after_retries(tmp_path: Path) -> None:
    respx.get(URL).mock(side_effect=httpx.ReadTimeout("slow"))
    delays: list[float] = []
    [res] = asyncio.run(
        _fetcher(delays, retries=3).fetch_many([URL], tmp_path)
    )
    assert isinstance(res, FetchFailure)
    assert "ReadTimeout" in res.error and "4 спроб" in res.error
    assert delays == [0.5, 1.0, 2.0]
    assert list(tmp_path.iterdir()) == []  # частковий файл видалено


@respx.mock
def test_client_error_is_not_retried(tmp_path: Path) -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(404))
    [res] = asyncio.run(_fetcher([]).fetch_many([URL], tmp_path))
    assert isinstance(res, FetchFailure) and "404" in res.error
    assert route.call_count == 1


@respx.mock
def test_parallel_fetch_respects_concurrency(tmp_path: Path) -> None:
    active = 0
    peak = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return httpx.Response(200, content=BODY + request.url.path.encode())

    urls = [f"https://logs.example.com/{i}.log" for i in range(8)]
    respx.get(url__regex=r"https://logs\.example\.com/\d+\.log").mock(
        side_effect=handler
    )
    results = asyncio.run(
        _fetcher([], concurrency=2).fetch_many(urls, tmp_path)
    )
    assert all(isinstance(r, StoredFile) for r in results)
    assert peak == 2


@pytest.mark.parametrize("value", ["abc", None])
def test_retry_after_ignores_invalid(value: str | None) -> None:
    headers = {} if value is None else {"Retry-After": value}
    assert (
        HttpLogFetcher._retry_after(httpx.Response(429, headers=headers))
        is None
    )
