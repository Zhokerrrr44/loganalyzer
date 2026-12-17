"""План виконання ключових запитів до та після міграції 0002 (індекси requests).

Потрібна PostgreSQL з уже завантаженими seed-даними (loganalyzer seed).
Запуск:  DATABASE_URL=postgresql+psycopg://... python scripts/explain_indexes.py
Результат: docs/perf/explain.json, docs/perf/explain_<запит>_<before|after>.txt
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from sqlalchemy import create_engine, text

from loganalyzer.storage import migrate

OUT = Path("docs/perf")

QUERIES = {
    # Перегляд запитів файлу з фільтром за кодом стану (GET /api/v1/requests?status=503)
    "filter_status": """
        SELECT id, ts, ip, method, path, status FROM requests
        WHERE logfile_id = :lf AND status = 503
        ORDER BY ts, id LIMIT 50""",
    # Перегляд за періодом (GET /api/v1/requests?from=&to=)
    "filter_period": """
        SELECT id, ts, ip, path, status FROM requests
        WHERE logfile_id = :lf AND ts >= '2026-11-10 09:40:00+00' AND ts < '2026-11-10 09:45:00+00'
        ORDER BY ts, id LIMIT 50""",
    # Запити однієї IP-адреси (GET /api/v1/requests?ip=)
    "filter_ip": """
        SELECT id, ts, path, status FROM requests
        WHERE ip = '198.51.100.77' ORDER BY ts, id LIMIT 50""",
    # Звіт за кодами станів одним запитом (GET /api/v1/stats/status-codes)
    "status_codes": """
        SELECT status, count(*) FROM requests WHERE logfile_id = :lf
        GROUP BY status ORDER BY status""",
}


def explain(conn, sql: str, lf: int) -> tuple[str, float]:  # type: ignore[no-untyped-def]
    rows = (
        conn.execute(text("EXPLAIN (ANALYZE, BUFFERS) " + sql), {"lf": lf})
        .scalars()
        .all()
    )
    plan = "\n".join(rows)
    ms = float(re.search(r"Execution Time: ([\d.]+) ms", plan).group(1))  # type: ignore[union-attr]
    return plan, ms


def collect(url: str, stage: str, lf: int) -> dict[str, float]:
    engine = create_engine(url, isolation_level="AUTOCOMMIT")
    out: dict[str, float] = {}
    with engine.connect() as conn:
        # Однакові умови до/після: свіжа статистика й карта видимості (як після autovacuum).
        conn.execute(text("VACUUM ANALYZE requests"))
        for name, sql in QUERIES.items():
            explain(conn, sql, lf)  # прогрів кешу
            best = None
            for _ in range(5):
                plan, ms = explain(conn, sql, lf)
                if best is None or ms < best[1]:
                    best = (plan, ms)
            assert best is not None
            (OUT / f"explain_{name}_{stage}.txt").write_text(best[0])
            out[name] = best[1]
    engine.dispose()
    return out


def main() -> None:
    url = os.environ["DATABASE_URL"]
    OUT.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url)
    with engine.connect() as conn:
        lf = conn.execute(
            text("SELECT id FROM log_files ORDER BY id LIMIT 1")
        ).scalar_one()
        rows = conn.execute(text("SELECT count(*) FROM requests")).scalar_one()
    engine.dispose()
    migrate.downgrade(url, "0001")
    before = collect(url, "before", lf)
    migrate.upgrade(url)
    after = collect(url, "after", lf)
    result = {
        "rows": rows,
        "before_ms": before,
        "after_ms": after,
        "speedup": {k: round(before[k] / after[k], 1) for k in before},
    }
    (OUT / "explain.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
