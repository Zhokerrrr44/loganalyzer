"""Час відповіді API та ключової операції на заповненій базі (seed-дані).

Запуск:  DATABASE_URL=... python scripts/bench_api.py
Результат: docs/perf/api.json
"""

from __future__ import annotations

import json
import os
import statistics
import time
from collections.abc import Callable
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr

from loganalyzer.api.app import create_app
from loganalyzer.bootstrap import build_container
from loganalyzer.config import Settings

OUT = Path("docs/perf/api.json")
N = 100


def percentiles(samples: list[float]) -> dict[str, float]:
    s = sorted(samples)
    return {
        "p50_ms": round(statistics.median(s), 2),
        "p95_ms": round(s[int(len(s) * 0.95) - 1], 2),
        "max_ms": round(s[-1], 2),
    }


def bench(fn: Callable[[], object], n: int = N) -> dict[str, float]:
    fn()
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return percentiles(samples)


def main() -> None:
    settings = Settings(
        database_url=os.environ["DATABASE_URL"],
        jwt_secret=SecretStr("bench-secret-bench-secret-bench-secret"),
        upload_dir=Path("data/uploads"),
        log_level="WARNING",
    )
    container = build_container(settings)
    client = TestClient(create_app(container))
    tok = client.post(
        "/api/v1/auth/token",
        data={"username": "demo@example.com", "password": "demo12345"},
    ).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    lf = client.get("/api/v1/logfiles", headers=h).json()["items"][0]["id"]

    def ok(r: object) -> None:
        assert getattr(r, "status_code", 500) < 400, getattr(r, "text", "")

    res: dict[str, object] = {}
    res["GET /requests?status=503"] = bench(
        lambda: ok(
            client.get(
                f"/api/v1/requests?logfile_id={lf}&status=503", headers=h
            )
        )
    )
    res["GET /requests?path=/login&page=20"] = bench(
        lambda: ok(
            client.get(
                f"/api/v1/requests?logfile_id={lf}&path=/login&page=20",
                headers=h,
            )
        )
    )
    res["GET /stats/status-codes"] = bench(
        lambda: ok(
            client.get(
                f"/api/v1/stats/status-codes?logfile_id={lf}", headers=h
            )
        )
    )
    res["GET /stats/top-paths?by=avg_ms"] = bench(
        lambda: ok(
            client.get(
                f"/api/v1/stats/top-paths?logfile_id={lf}&by=avg_ms", headers=h
            )
        ),
        30,
    )
    res["GET /logfiles/{id}/report"] = bench(
        lambda: ok(client.get(f"/api/v1/logfiles/{lf}/report", headers=h)), 30
    )
    res["POST /rules (повтор, ідемпотентно)"] = bench(
        lambda: ok(
            client.post(
                "/api/v1/rules",
                headers=h,
                json={
                    "name": "5xx-spike",
                    "condition": {"kind": "server_errors", "threshold": 20},
                    "window": 60,
                    "tags": ["availability"],
                },
            )
        )
    )
    incidents = client.get(
        "/api/v1/incidents?status=open&page_size=200", headers=h
    ).json()["items"]
    ids = iter(i["id"] for i in incidents)
    close_samples = []
    for iid in ids:
        t = time.perf_counter()
        ok(
            client.post(
                f"/api/v1/incidents/{iid}/close",
                headers=h,
                json={"reason": "bench"},
            )
        )
        close_samples.append((time.perf_counter() - t) * 1000)
    if close_samples:
        res["POST /incidents/{id}/close (перше закриття)"] = percentiles(
            close_samples
        )
    res["POST /incidents/{id}/close (повтор)"] = bench(
        lambda: ok(
            client.post(
                f"/api/v1/incidents/{incidents[0]['id']}/close",
                headers=h,
                json={"reason": "bench"},
            )
        )
    )
    t = time.perf_counter()
    created = client.post(f"/api/v1/logfiles/{lf}/analyze", headers=h).json()
    res["POST /logfiles/{id}/analyze (200k)"] = {
        "seconds": round(time.perf_counter() - t, 2),
        **created,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, indent=2, ensure_ascii=False))
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
