"""Порівняння ледачої та жадібної обробки журналу й перевірка сталості пам'яті.

Запуск:  python scripts/bench_memory.py [--db URL]
Результат: docs/perf/memory.json
"""

from __future__ import annotations

import argparse
import json
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import SecretStr

from loganalyzer.bootstrap import build_container
from loganalyzer.config import Settings
from loganalyzer.domain.models import Role
from loganalyzer.domain.parser import ParseStats, parse_line, parse_stream
from loganalyzer.seed import write_log
from loganalyzer.storage import migrate

OUT = Path("docs/perf/memory.json")


def measure(fn: Callable[[], int]) -> dict[str, float]:
    tracemalloc.start()
    started = time.perf_counter()
    n = fn()
    elapsed = time.perf_counter() - started
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "records": n,
        "seconds": round(elapsed, 2),
        "peak_mib": round(peak / 2**20, 2),
    }


def lazy(path: Path) -> int:
    """Рядок за рядком: у пам'яті одночасно лише один запис."""
    stats = ParseStats()
    count = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for _ in parse_stream(fh, stats):
            count += 1
    return count


def eager(path: Path) -> int:
    """Жадібно: весь файл -> список рядків -> список записів."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    records = []
    for raw in lines:
        try:
            records.append(parse_line(raw))
        except ValueError:
            continue
    return len(records)


def pipeline(db_url: str, path: Path, tmp: Path) -> int:
    """Повний конвеєр завантаження в БД пакетами по 5000 рядків."""
    settings = Settings(
        database_url=db_url,
        upload_dir=tmp / "uploads",
        jwt_secret=SecretStr("bench-secret-bench-secret-bench-secret"),
    )
    c = build_container(settings)
    user = c.auth.ensure_user(
        f"bench-{path.stem}@example.com", "bench-pass-1", Role.USER
    )
    lf, _ = c.ingestion.register(user, c.storage.import_path(path), path.name)
    res = c.ingestion.process(lf.id)
    c.engine.dispose()
    return res.logfile.lines_processed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--db", default=None, help="URL бази для вимірювання конвеєра"
    )
    args = ap.parse_args()
    results: dict[str, object] = {"lazy_vs_eager": {}, "pipeline": {}}
    with TemporaryDirectory() as d:
        tmp = Path(d)
        db_url = args.db or f"sqlite:///{tmp / 'bench.db'}"
        migrate.upgrade(db_url)
        for n in (50_000, 100_000, 200_000, 400_000):
            path = write_log(tmp / f"access-{n}.log", lines=n, seed=n)
            size_mib = round(path.stat().st_size / 2**20, 1)
            row = {
                "file_mib": size_mib,
                "lazy": measure(lambda p=path: lazy(p)),
            }
            if n <= 200_000:
                row["eager"] = measure(lambda p=path: eager(p))
            results["lazy_vs_eager"][n] = row  # type: ignore[index]
            results["pipeline"][n] = measure(
                lambda p=path: pipeline(db_url, p, tmp)
            )  # type: ignore[index]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
