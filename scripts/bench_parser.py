"""Профілювання розбору рядків: базова версія (datetime.strptime) проти поточної
(ручний розбір за позиціями з кешем часових зон).

Запуск:  python scripts/bench_parser.py
Результат: docs/perf/parser.json, docs/perf/parser_profile_before.txt / _after.txt
"""

from __future__ import annotations

import cProfile
import io
import json
import pstats
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from loganalyzer.domain import parser
from loganalyzer.seed import generate_lines

OUT = Path("docs/perf")
N = 200_000


def parse_time_strptime(value: str) -> datetime:
    """Перша версія з історії репозиторію: зручно, але повільно."""
    return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)


def run(lines: list[str]) -> int:
    stats = parser.ParseStats()
    return sum(1 for _ in parser.parse_stream(lines, stats))


def timed(fn: Callable[[], int], repeat: int = 3) -> float:
    best = float("inf")
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


def profile(lines: list[str], name: str) -> None:
    pr = cProfile.Profile()
    pr.enable()
    run(lines)
    pr.disable()
    buf = io.StringIO()
    pstats.Stats(pr, stream=buf).sort_stats("tottime").print_stats(8)
    (OUT / f"parser_profile_{name}.txt").write_text(buf.getvalue())


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    lines = list(generate_lines(N, seed=1))
    optimized = parser.parse_time_local

    parser.parse_time_local = parse_time_strptime  # type: ignore[assignment]
    before = timed(lambda: run(lines))
    profile(lines, "before")
    parser.parse_time_local = optimized  # type: ignore[assignment]
    after = timed(lambda: run(lines))
    profile(lines, "after")

    result = {
        "lines": N,
        "before_s": round(before, 3),
        "after_s": round(after, 3),
        "before_lines_per_s": round(N / before),
        "after_lines_per_s": round(N / after),
        "speedup": round(before / after, 2),
    }
    (OUT / "parser.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
