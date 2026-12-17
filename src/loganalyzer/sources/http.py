"""Асинхронне завантаження журналів за URL (httpx) з таймаутом і повторами."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path

import httpx

from loganalyzer.domain.errors import SourceUnavailableError
from loganalyzer.services.ports import FetchFailure, StoredFile

log = logging.getLogger(__name__)

RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})

type ClientFactory = Callable[[], httpx.AsyncClient]


class HttpLogFetcher:
    """Завантажує кілька файлів паралельно, але не більше ``concurrency``
    одночасно.

    Тимчасові помилки (мережа, 429, 5xx) повторюються з наростаючою паузою
    base_delay * 2**спроба; заголовок Retry-After має пріоритет.
    """

    def __init__(
        self,
        client_factory: ClientFactory,
        *,
        retries: int = 3,
        base_delay: float = 0.5,
        concurrency: int = 3,
        sleep: Callable[[float], asyncio.Future[None]] | None = None,
    ) -> None:
        self._client_factory = client_factory
        self._retries = retries
        self._base_delay = base_delay
        self._semaphore = asyncio.Semaphore(concurrency)
        self._sleep = sleep or asyncio.sleep

    async def fetch_many(
        self, urls: Sequence[str], dest_dir: Path
    ) -> list[StoredFile | FetchFailure]:
        dest_dir.mkdir(parents=True, exist_ok=True)
        async with self._client_factory() as client:
            tasks = [self._fetch_safe(client, url, dest_dir) for url in urls]
            return list(await asyncio.gather(*tasks))

    async def _fetch_safe(
        self, client: httpx.AsyncClient, url: str, dest_dir: Path
    ) -> StoredFile | FetchFailure:
        async with self._semaphore:
            try:
                return await self.fetch(client, url, dest_dir)
            except SourceUnavailableError as exc:
                log.warning(
                    "fetch failed", extra={"url": url, "error": exc.detail}
                )
                return FetchFailure(url, exc.detail)

    async def fetch(
        self, client: httpx.AsyncClient, url: str, dest_dir: Path
    ) -> StoredFile:
        last_error = "unknown"
        for attempt in range(self._retries + 1):
            try:
                return await self._download(client, url, dest_dir)
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status not in RETRYABLE_STATUS:
                    raise SourceUnavailableError(
                        f"{url}: HTTP {status}"
                    ) from exc
                last_error = f"HTTP {status}"
                delay = (
                    self._retry_after(exc.response)
                    or self._base_delay * 2**attempt
                )
            except (
                httpx.TransportError
            ) as exc:  # таймаут, обрив з'єднання, DNS
                last_error = type(exc).__name__
                delay = self._base_delay * 2**attempt
            if attempt < self._retries:
                log.info(
                    "retrying fetch",
                    extra={
                        "url": url,
                        "attempt": attempt + 1,
                        "delay_s": delay,
                        "error": last_error,
                    },
                )
                await self._sleep(delay)
        raise SourceUnavailableError(
            f"{url}: {last_error} після {self._retries + 1} спроб"
        )

    @staticmethod
    def _retry_after(response: httpx.Response) -> float | None:
        value = response.headers.get("Retry-After")
        if value is None or not value.isdigit():
            return None
        return min(float(value), 60.0)

    @staticmethod
    async def _download(
        client: httpx.AsyncClient, url: str, dest_dir: Path
    ) -> StoredFile:
        name = url.rstrip("/").rsplit("/", 1)[-1] or "remote.log"
        dest = (
            dest_dir
            / f"{uuid.uuid4().hex}{'.gz' if name.endswith('.gz') else '.log'}"
        )
        h = hashlib.sha256()
        size = 0
        try:
            async with client.stream("GET", url) as response:
                response.raise_for_status()
                with dest.open("wb") as out:
                    async for chunk in response.aiter_bytes():
                        h.update(chunk)
                        size += len(chunk)
                        out.write(chunk)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        return StoredFile(dest, h.hexdigest(), size, name)


def default_client_factory(timeout_s: float) -> ClientFactory:
    def factory() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_s),
            follow_redirects=True,
            headers={"User-Agent": "loganalyzer/1.0"},
        )

    return factory
