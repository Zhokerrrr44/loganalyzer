"""Допоміжні функції тестів: побудова рядків access.log."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

T0 = datetime(2026, 11, 10, 10, 0, 0, tzinfo=UTC)


def line(
    ts: datetime = T0,
    *,
    ip: str = "192.0.2.1",
    method: str = "GET",
    path: str = "/",
    status: int = 200,
    size: int | str = 100,
    rt: float | None = 0.050,
    ua: str = "pytest",
) -> str:
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S %z")
    tail = "" if rt is None else f" {rt:.3f}"
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"{tail}'


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def incident_log() -> list[str]:
    """Хвилина з 30 відповідями 5xx (10:00) + фон + 2 битих рядки."""
    out = [line(at(i * 2), status=503, path="/api/orders") for i in range(30)]
    out += [
        line(at(120 + i), path="/catalog", ip=f"192.0.2.{i % 50}")
        for i in range(200)
    ]
    out.insert(10, "garbage line")
    out.insert(50, "")
    return out
