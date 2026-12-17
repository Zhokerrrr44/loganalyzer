"""Генератор синтетичного access.log для seed-даних і навантажувальних
перевірок.

Дані детерміновані (фіксоване зерно), тому повторний seed дає той самий файл
з тією самою контрольною сумою — і не створює дублів у базі.
"""

from __future__ import annotations

import gzip
import math
import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TextIO

TZ = timezone(timedelta(hours=2))
DAY_START = datetime(2026, 11, 10, 0, 0, 0, tzinfo=TZ)


@dataclass(frozen=True, slots=True)
class Endpoint:
    method: str
    path: str
    weight: float
    median_ms: float


ENDPOINTS = (
    Endpoint("GET", "/", 14, 25),
    Endpoint("GET", "/catalog", 12, 60),
    Endpoint("GET", "/catalog/item", 18, 45),
    Endpoint("GET", "/static/app.js", 10, 4),
    Endpoint("GET", "/static/style.css", 9, 3),
    Endpoint("GET", "/images/banner.webp", 7, 6),
    Endpoint("GET", "/api/v1/search", 8, 180),
    Endpoint("GET", "/api/v1/cart", 5, 40),
    Endpoint("POST", "/api/v1/cart", 3, 70),
    Endpoint("POST", "/api/v1/orders", 1.5, 240),
    Endpoint("GET", "/api/v1/orders", 2, 90),
    Endpoint("GET", "/api/v1/profile", 2.5, 35),
    Endpoint("POST", "/login", 2, 120),
    Endpoint("GET", "/login", 2, 15),
    Endpoint("GET", "/robots.txt", 0.6, 2),
    Endpoint("GET", "/sitemap.xml", 0.4, 30),
    Endpoint("GET", "/favicon.ico", 2, 2),
    Endpoint("GET", "/api/v1/recommendations", 3, 320),
    Endpoint("GET", "/blog", 2, 55),
    Endpoint("GET", "/blog/post", 3, 50),
)
USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) "
    "AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
    "AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/8.11.0",
)
BROKEN = (
    "",
    "GET / HTTP/1.1",
    "203.0.113.9 - - [10/Nov/2026:25:61:00 +0200] "
    '"GET / HTTP/1.1" 200 12 "-" "x"',
    '198.51.100.3 - - [10/Nov/2026:10:00:00 +0200] "GET /cut',
    "\x00\x00\x00binary-garbage\x00",
    "192.0.2.44 - - [10/Foo/2026:10:00:00 +0200] "
    '"GET / HTTP/1.1" 200 1 "-" "-"',
    "192.0.2.45 - - [10/Nov/2026:10:00:00 +0200] "
    '"GET / HTTP/1.1" 999 1 "-" "-"',
)

type Event = tuple[
    float, str, str, str, int, int, float, str
]  # ts, ip, method, path, ...


def _ip_pool(rng: random.Random, n: int) -> list[str]:
    nets = ("192.0.2.", "198.51.100.", "203.0.113.", "10.20.", "172.16.")
    pool = []
    for i in range(n):
        net = nets[i % len(nets)]
        tail = (
            f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            if net.count(".") == 2
            else ""
        )
        pool.append(
            f"{net}{rng.randint(1, 254)}" if not tail else f"{net}{tail}"
        )
    return pool


def _diurnal(hour: float) -> float:
    """Добовий профіль навантаження: мінімум уночі, пік увечері."""
    wave = 0.5 - 0.5 * math.cos((hour - 3) / 24 * 2 * math.pi)
    return 0.25 + 0.75 * float(wave**1.5)


def _status(rng: random.Random, ep: Endpoint) -> int:
    r = rng.random()
    if ep.method == "POST" and ep.path == "/login" and r < 0.15:
        return 401
    if r < 0.004:
        return rng.choice((500, 502, 503))
    if r < 0.045:
        return 404
    if r < 0.06 and ep.path.startswith("/static"):
        return 304
    if r < 0.065:
        return 301
    return 201 if ep.method == "POST" and ep.path == "/api/v1/orders" else 200


def _base_events(
    rng: random.Random, n: int, ips: list[str]
) -> Iterator[Event]:
    weights = [e.weight for e in ENDPOINTS]
    ip_weights = [1 / (i + 1) ** 0.9 for i in range(len(ips))]
    produced = 0
    while produced < n:
        sec = rng.uniform(0, 86_400)
        if rng.random() > _diurnal(sec / 3600):
            continue
        ep = rng.choices(ENDPOINTS, weights)[0]
        dur = rng.lognormvariate(math.log(ep.median_ms), 0.6)
        ua = rng.choice(USER_AGENTS)
        ip = rng.choices(ips, ip_weights)[0]
        yield (
            sec,
            ip,
            ep.method,
            ep.path,
            _status(rng, ep),
            rng.randint(200, 48_000),
            dur,
            ua,
        )
        produced += 1


def _anomalies(rng: random.Random) -> Iterator[Event]:
    # 1) Збій бекенду замовлень: сплеск 502/503 о 03:12-03:17.
    for _ in range(420):
        sec = 3 * 3600 + 12 * 60 + rng.uniform(0, 300)
        yield (
            sec,
            f"203.0.113.{rng.randint(1, 254)}",
            "POST",
            "/api/v1/orders",
            rng.choice((502, 503)),
            180,
            rng.uniform(5000, 30000),
            USER_AGENTS[0],
        )
    # 2) Перебір паролів з однієї адреси о 11:40-11:44.
    for _ in range(1500):
        sec = 11 * 3600 + 40 * 60 + rng.uniform(0, 240)
        yield (
            sec,
            "198.51.100.77",
            "POST",
            "/login",
            401,
            64,
            rng.uniform(80, 160),
            "python-requests/2.32",
        )
    # 3) Агресивний скрейпер каталогу о 16:05-16:08.
    for _ in range(1100):
        sec = 16 * 3600 + 5 * 60 + rng.uniform(0, 180)
        yield (
            sec,
            "192.0.2.200",
            "GET",
            "/catalog/item",
            200,
            9000,
            rng.uniform(30, 90),
            "ScraperBot/0.9",
        )
    # 4) Деградація пошуку о 14:00-14:20: дуже повільні відповіді.
    for _ in range(900):
        sec = 14 * 3600 + rng.uniform(0, 1200)
        yield (
            sec,
            f"10.20.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
            "GET",
            "/api/v1/search",
            200,
            3000,
            rng.uniform(2000, 6000),
            USER_AGENTS[1],
        )
    # 5) Сканування неіснуючих шляхів о 21:30-21:33.
    for i in range(700):
        sec = 21 * 3600 + 30 * 60 + rng.uniform(0, 180)
        yield (
            sec,
            "203.0.113.250",
            "GET",
            f"/wp-admin/{i % 37}.php",
            404,
            150,
            rng.uniform(1, 5),
            "sqlmap/1.8",
        )


def _format(ev: Event) -> str:
    sec, ip, method, path, status, size, dur, ua = ev
    ts = (DAY_START + timedelta(seconds=sec)).strftime("%d/%b/%Y:%H:%M:%S %z")
    ref = "https://shop.example/" if path.startswith("/catalog") else "-"
    request = f'"{method} {path} HTTP/1.1"'
    tail = f'{status} {size} "{ref}" "{ua}" {dur / 1000:.3f}'
    return f"{ip} - - [{ts}] {request} {tail}"


def generate_lines(
    lines: int = 200_000, seed: int = 42, broken_ratio: float = 0.003
) -> Iterator[str]:
    """Повертає рядки журналу, відсортовані за часом, з вкрапленнями битих
    рядків.
    """
    rng = random.Random(seed)
    ips = _ip_pool(rng, 3000)
    anomalies = list(_anomalies(rng))
    n_broken = int(lines * broken_ratio)
    if (
        len(anomalies) > lines - n_broken
    ):  # малий файл: беремо частину аномалій
        anomalies = rng.sample(anomalies, lines - n_broken)
    n_base = max(lines - len(anomalies) - n_broken, 0)
    events = sorted(
        [*_base_events(rng, n_base, ips), *anomalies], key=lambda e: e[0]
    )
    broken_at = set(rng.sample(range(len(events)), min(n_broken, len(events))))
    for i, ev in enumerate(events):
        if i in broken_at:
            yield rng.choice(BROKEN)
        yield _format(ev)


def write_log(path: Path, lines: int = 200_000, seed: int = 42) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fh: TextIO
    if path.suffix == ".gz":
        fh = gzip.open(path, "wt", encoding="utf-8", newline="\n")  # noqa: SIM115
    else:
        fh = path.open("w", encoding="utf-8", newline="\n")
    with fh:
        for line in generate_lines(lines, seed):
            fh.write(line + "\n")
    return path
