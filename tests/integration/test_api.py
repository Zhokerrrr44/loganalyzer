"""Інтеграційні тести REST API: коди станів, формат помилок, права, пагінація."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.helpers import at, incident_log, line

PROBLEM = "application/problem+json"
H = dict[str, str]


def upload(
    client: TestClient, h: H, lines: list[str], name: str = "access.log"
) -> dict:  # type: ignore[type-arg]
    body = ("\n".join(lines) + "\n").encode()
    r = client.post(
        "/api/v1/logfiles?wait=true", headers=h, files={"file": (name, body)}
    )
    assert r.status_code in (200, 201), r.text
    return r.json()  # type: ignore[no-any-return]


def make_rule(
    client: TestClient, h: H, name: str = "5xx", threshold: int = 20
) -> dict:  # type: ignore[type-arg]
    r = client.post(
        "/api/v1/rules",
        headers=h,
        json={
            "name": name,
            "condition": {"kind": "server_errors", "threshold": threshold},
            "window": 60,
        },
    )
    assert r.status_code in (200, 201), r.text
    return r.json()  # type: ignore[no-any-return]


# --- автентифікація ------------------------------------------------------------------


def test_register_login_me(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "New@Example.com", "password": "secret-123"},
    )
    assert r.status_code == 201 and r.json()["email"] == "new@example.com"
    assert (
        client.post(
            "/api/v1/auth/register",
            json={"email": "new@example.com", "password": "secret-123"},
        ).status_code
        == 409
    )
    tok = client.post(
        "/api/v1/auth/token",
        data={"username": "new@example.com", "password": "secret-123"},
    )
    me = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tok.json()['access_token']}"},
    )
    assert me.json()["role"] == "user"


def test_missing_and_bad_token_give_401_problem(client: TestClient) -> None:
    r = client.get("/api/v1/rules")
    assert r.status_code == 401
    assert r.headers["content-type"] == PROBLEM
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json()["type"] == "/problems/unauthorized"
    assert (
        client.get(
            "/api/v1/rules", headers={"Authorization": "Bearer x"}
        ).status_code
        == 401
    )


def test_wrong_password_is_401(client: TestClient, alice: object) -> None:
    r = client.post(
        "/api/v1/auth/token",
        data={"username": "alice@example.com", "password": "nope"},
    )
    assert r.status_code == 401


def test_short_password_is_422_problem(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/register", json={"email": "a@b.co", "password": "1"}
    )
    assert r.status_code == 422
    body = r.json()
    assert body["type"] == "/problems/validation-error"
    assert body["errors"][0]["loc"][-1] == "password"


# --- файли ---------------------------------------------------------------------------


def test_upload_duplicate_returns_200_same_id(
    client: TestClient, alice_h: H
) -> None:
    first = upload(client, alice_h, incident_log())
    assert first["status"] == "processed"
    assert (first["lines_processed"], first["lines_rejected"]) == (232, 2)
    body = ("\n".join(incident_log()) + "\n").encode()
    r = client.post(
        "/api/v1/logfiles",
        headers=alice_h,
        files={"file": ("other.log", body)},
    )
    assert r.status_code == 200 and r.json()["id"] == first["id"]


def test_upload_in_background(client: TestClient, alice_h: H) -> None:
    r = client.post(
        "/api/v1/logfiles",
        headers=alice_h,
        files={"file": ("a.log", line().encode())},
    )
    assert r.status_code == 201
    assert r.headers["location"] == f"/api/v1/logfiles/{r.json()['id']}"
    # TestClient виконує фонові завдання до повернення відповіді
    got = client.get(r.headers["location"], headers=alice_h).json()
    assert got["status"] == "processed"


def test_upload_too_large_and_empty(client: TestClient, alice_h: H) -> None:
    big = b"x" * (1024 * 1024 + 1)
    r = client.post(
        "/api/v1/logfiles", headers=alice_h, files={"file": ("big.log", big)}
    )
    assert (
        r.status_code == 413
        and r.json()["type"] == "/problems/payload-too-large"
    )
    r = client.post(
        "/api/v1/logfiles", headers=alice_h, files={"file": ("e.log", b"")}
    )
    assert r.status_code == 422


def test_logfiles_are_private(
    client: TestClient, alice_h: H, bob_h: H, admin_h: H
) -> None:
    lf = upload(client, alice_h, incident_log())
    r = client.get(f"/api/v1/logfiles/{lf['id']}", headers=bob_h)
    assert r.status_code == 404  # не підтверджуємо існування чужого ресурсу
    assert client.get("/api/v1/logfiles", headers=bob_h).json()["total"] == 0
    assert client.get("/api/v1/logfiles", headers=admin_h).json()["total"] == 1
    assert (
        client.get(f"/api/v1/logfiles/{lf['id']}", headers=admin_h).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/logfiles/{lf['id']}", headers=bob_h
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"/api/v1/logfiles/{lf['id']}", headers=alice_h
        ).status_code
        == 204
    )
    assert (
        client.get(f"/api/v1/logfiles/{lf['id']}", headers=alice_h).status_code
        == 404
    )


def test_report_and_analyze(client: TestClient, alice_h: H) -> None:
    lf = upload(client, alice_h, incident_log())
    make_rule(client, alice_h)
    r = client.post(f"/api/v1/logfiles/{lf['id']}/analyze", headers=alice_h)
    assert r.json() == {"logfile_id": lf["id"], "incidents_created": 1}
    assert (
        client.post(
            f"/api/v1/logfiles/{lf['id']}/analyze", headers=alice_h
        ).json()["incidents_created"]
        == 0
    )
    rep = client.get(
        f"/api/v1/logfiles/{lf['id']}/report", headers=alice_h
    ).json()
    assert {s["status"]: s["count"] for s in rep["status_codes"]} == {
        200: 200,
        503: 30,
    }
    assert rep["slowest_paths"][0]["path"] in {"/catalog", "/api/orders"}
    assert rep["peak_minutes"][0]["requests"] >= 30
    assert rep["incidents_open"] == 1


# --- запити: фільтри й пагінація -----------------------------------------------------


def test_requests_filters(client: TestClient, alice_h: H) -> None:
    lines = [
        line(
            at(i),
            status=200 if i % 4 else 404,
            path=f"/p/{i % 3}",
            ip=f"10.0.0.{i % 5}",
        )
        for i in range(120)
    ]
    lf = upload(client, alice_h, lines)
    q = f"/api/v1/requests?logfile_id={lf['id']}"
    assert client.get(q, headers=alice_h).json()["total"] == 120
    assert client.get(q + "&status=404", headers=alice_h).json()["total"] == 30
    assert (
        client.get(q + "&status_class=4", headers=alice_h).json()["total"]
        == 30
    )
    assert client.get(q + "&path=/p/1", headers=alice_h).json()["total"] == 40
    assert (
        client.get(q + "&ip=10.0.0.3", headers=alice_h).json()["total"] == 24
    )
    period = q + "&from=2026-11-10T10:00:30Z&to=2026-11-10T10:01:00Z"
    assert client.get(period, headers=alice_h).json()["total"] == 30
    assert (
        client.get(
            q + "&from=2026-11-11T00:00:00&to=2026-11-10T00:00:00",
            headers=alice_h,
        ).status_code
        == 422
    )
    assert client.get(q + "&status=700", headers=alice_h).status_code == 422


def test_pagination_has_no_gaps_or_duplicates(
    client: TestClient, alice_h: H
) -> None:
    lines = [
        line(at(i // 3)) for i in range(250)
    ]  # однакові мітки часу — порядок за (ts, id)
    lf = upload(client, alice_h, lines)
    seen: list[int] = []
    page = 1
    while True:
        r = client.get(
            f"/api/v1/requests?logfile_id={lf['id']}&page={page}&page_size=40",
            headers=alice_h,
        ).json()
        seen += [it["id"] for it in r["items"]]
        if page >= r["pages"]:
            break
        page += 1
    assert len(seen) == 250 and len(set(seen)) == 250
    assert r["pages"] == 7


def test_requests_scoped_to_owner(
    client: TestClient, alice_h: H, bob_h: H
) -> None:
    lf = upload(client, alice_h, incident_log())
    assert client.get("/api/v1/requests", headers=bob_h).json()["total"] == 0
    assert (
        client.get(
            f"/api/v1/requests?logfile_id={lf['id']}", headers=bob_h
        ).status_code
        == 404
    )


# --- правила й теги ----------------------------------------------------------------


def test_rule_create_is_idempotent(client: TestClient, alice_h: H) -> None:
    body = {
        "name": "burst",
        "condition": {"kind": "ip_burst", "threshold": 100},
        "window": 60,
    }
    r1 = client.post("/api/v1/rules", headers=alice_h, json=body)
    r2 = client.post("/api/v1/rules", headers=alice_h, json=body)
    assert (r1.status_code, r2.status_code) == (201, 200)
    assert r1.json()["id"] == r2.json()["id"]
    body["condition"]["threshold"] = 5  # type: ignore[index]
    r3 = client.post("/api/v1/rules", headers=alice_h, json=body)
    assert r3.status_code == 409 and r3.json()["type"] == "/problems/conflict"


def test_rule_validation_and_unknown_tags(
    client: TestClient, alice_h: H
) -> None:
    bad = {
        "name": "s",
        "condition": {"kind": "slow_requests", "threshold": 1},
        "window": 60,
    }
    assert (
        client.post("/api/v1/rules", headers=alice_h, json=bad).status_code
        == 422
    )
    unknown = {
        "name": "s",
        "condition": {"kind": "ip_burst", "threshold": 1},
        "window": 60,
        "tags": ["nope"],
    }
    r = client.post("/api/v1/rules", headers=alice_h, json=unknown)
    assert r.status_code == 422 and "nope" in r.json()["detail"]


def test_rule_crud_with_tags(
    client: TestClient, alice_h: H, bob_h: H, admin_h: H
) -> None:
    assert (
        client.post(
            "/api/v1/tags", headers=alice_h, json={"name": "security"}
        ).status_code
        == 403
    )
    tag = client.post(
        "/api/v1/tags",
        headers=admin_h,
        json={"name": "security", "description": "s"},
    )
    assert tag.status_code == 201
    assert (
        client.post(
            "/api/v1/tags", headers=admin_h, json={"name": "security"}
        ).status_code
        == 409
    )
    client.post("/api/v1/tags", headers=admin_h, json={"name": "bots"})
    assert [
        t["name"] for t in client.get("/api/v1/tags", headers=alice_h).json()
    ] == [
        "bots",
        "security",
    ]

    body = {
        "name": "b",
        "condition": {"kind": "ip_burst", "threshold": 9},
        "window": 60,
        "tags": ["security", "bots"],
    }
    rule = client.post("/api/v1/rules", headers=alice_h, json=body).json()
    assert rule["tags"] == ["bots", "security"]
    rid = rule["id"]
    assert client.get(f"/api/v1/rules/{rid}", headers=bob_h).status_code == 404
    upd = client.patch(
        f"/api/v1/rules/{rid}",
        headers=alice_h,
        json={"is_active": False, "tags": ["bots"]},
    )
    assert upd.json()["is_active"] is False and upd.json()["tags"] == ["bots"]
    assert client.get("/api/v1/rules", headers=alice_h).json()["total"] == 1
    assert client.get("/api/v1/rules", headers=admin_h).json()["total"] == 1
    assert (
        client.delete(
            f"/api/v1/tags/{tag.json()['id']}", headers=admin_h
        ).status_code
        == 204
    )
    assert (
        client.delete("/api/v1/tags/999", headers=admin_h).status_code == 422
    )
    assert (
        client.delete(f"/api/v1/rules/{rid}", headers=alice_h).status_code
        == 204
    )
    assert (
        client.get(f"/api/v1/rules/{rid}", headers=alice_h).status_code == 404
    )


# --- інциденти: ключова операція ----------------------------------------------------


@pytest.fixture
def incident(client: TestClient, alice_h: H) -> dict:  # type: ignore[type-arg]
    make_rule(client, alice_h)
    upload(client, alice_h, incident_log())
    items = client.get(
        "/api/v1/incidents?status=open", headers=alice_h
    ).json()["items"]
    assert len(items) == 1
    return items[0]  # type: ignore[no-any-return]


def test_close_incident_flow(
    client: TestClient, alice_h: H, incident: dict
) -> None:  # type: ignore[type-arg]
    url = f"/api/v1/incidents/{incident['id']}/close"
    r = client.post(
        url, headers=alice_h, json={"reason": "перезапущено бекенд"}
    )
    assert r.status_code == 200
    body = r.json()
    assert (
        body["status"] == "closed"
        and body["close_reason"] == "перезапущено бекенд"
    )
    assert body["closed_at"] is not None
    again = client.post(
        url, headers=alice_h, json={"reason": "перезапущено бекенд"}
    )
    assert (
        again.status_code == 200
        and again.json()["closed_at"] == body["closed_at"]
    )
    other = client.post(url, headers=alice_h, json={"reason": "інша причина"})
    assert other.status_code == 409
    assert (
        client.get("/api/v1/incidents?status=open", headers=alice_h).json()[
            "total"
        ]
        == 0
    )
    assert (
        client.get("/api/v1/incidents?status=closed", headers=alice_h).json()[
            "total"
        ]
        == 1
    )


def test_close_incident_errors(
    client: TestClient, alice_h: H, bob_h: H, incident: dict
) -> None:  # type: ignore[type-arg]
    url = f"/api/v1/incidents/{incident['id']}/close"
    assert (
        client.post(url, headers=bob_h, json={"reason": "x"}).status_code
        == 404
    )
    assert (
        client.post(url, headers=alice_h, json={"reason": ""}).status_code
        == 422
    )
    assert client.post(url, headers=alice_h, json={}).status_code == 422
    assert (
        client.post(
            "/api/v1/incidents/99999/close",
            headers=alice_h,
            json={"reason": "x"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/incidents/{incident['id']}", headers=bob_h
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/incidents/{incident['id']}", headers=alice_h
        ).status_code
        == 200
    )


# --- статистика ---------------------------------------------------------------------


def test_stats_endpoints(client: TestClient, alice_h: H) -> None:
    lf = upload(client, alice_h, incident_log())
    q = f"?logfile_id={lf['id']}"
    codes = client.get(
        "/api/v1/stats/status-codes" + q, headers=alice_h
    ).json()
    assert codes == [
        {"status": 200, "count": 200},
        {"status": 503, "count": 30},
    ]
    top = client.get(
        "/api/v1/stats/top-paths" + q + "&by=count&limit=1", headers=alice_h
    ).json()
    assert top[0] == {
        "path": "/catalog",
        "requests": 200,
        "avg_ms": 50.0,
        "max_ms": 50.0,
    }
    slow = client.get(
        "/api/v1/stats/top-paths" + q + "&by=avg_ms", headers=alice_h
    ).json()
    assert len(slow) == 2
    load = client.get("/api/v1/stats/load" + q, headers=alice_h).json()
    assert sum(m["requests"] for m in load["series"]) == 230
    assert load["peak"]["requests"] == max(
        m["requests"] for m in load["series"]
    )
    assert load["avg_per_minute"] > 0
    period = "&from=2026-11-10T10:02:00Z&to=2026-11-10T10:03:00Z"
    assert client.get(
        "/api/v1/stats/status-codes" + q + period, headers=alice_h
    ).json() == [{"status": 200, "count": 60}]


def test_stats_empty_and_other_owner(
    client: TestClient, alice_h: H, bob_h: H
) -> None:
    lf = upload(client, alice_h, incident_log())
    assert (
        client.get(
            f"/api/v1/stats/status-codes?logfile_id={lf['id']}", headers=bob_h
        ).status_code
        == 404
    )
    assert client.get("/api/v1/stats/status-codes", headers=bob_h).json() == []
    assert (
        client.get("/api/v1/stats/load", headers=bob_h).json()["peak"] is None
    )


# --- службові -------------------------------------------------------------------------


def test_healthz_and_request_id(client: TestClient) -> None:
    r = client.get("/healthz", headers={"X-Request-ID": "abc-12345678"})
    assert r.status_code == 200 and r.json()["database"] == "ok"
    assert r.headers["x-request-id"] == "abc-12345678"
    generated = client.get("/healthz", headers={"X-Request-ID": "bad id!"})
    assert len(generated.headers["x-request-id"]) == 32


def test_healthz_503_when_db_down(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = client.app.state.container  # type: ignore[attr-defined]
    monkeypatch.setattr(type(container), "db_ok", lambda self: False)
    r = client.get("/healthz")
    assert r.status_code == 503 and r.json()["database"] == "unavailable"


def test_500_has_no_traceback(
    client: TestClient, alice_h: H, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = client.app.state.container  # type: ignore[attr-defined]

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("secret internals")

    monkeypatch.setattr(container.rules, "list_page", boom)
    r = client.get("/api/v1/rules", headers=alice_h)
    assert r.status_code == 500
    assert r.headers["content-type"] == PROBLEM
    assert "secret internals" not in r.text and "Traceback" not in r.text
    assert r.json()["request_id"] == r.headers["x-request-id"]


def test_unknown_route_is_problem(client: TestClient) -> None:
    r = client.get("/nope")
    assert r.status_code == 404 and r.headers["content-type"] == PROBLEM


def test_openapi_documents_problem_examples(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    close = spec["paths"]["/api/v1/incidents/{incident_id}/close"]["post"][
        "responses"
    ]
    assert {"200", "401", "404", "409", "422"} <= set(close)
    for code, kind in (("401", "unauthorized"), ("409", "conflict")):
        content = close[code]["content"]
        # приклад і схема лише під problem+json: Swagger UI показує
        # для кожного коду власний приклад
        assert set(content) == {PROBLEM}
        assert content[PROBLEM]["example"]["type"] == f"/problems/{kind}"
        assert content[PROBLEM]["schema"]["$ref"].endswith("/Problem")


def test_storage_cleanup_on_delete(
    client: TestClient, alice_h: H, tmp_path: Path
) -> None:
    lf = upload(client, alice_h, incident_log())
    files_before = list((tmp_path / "uploads").iterdir())
    assert len(files_before) == 1
    client.delete(f"/api/v1/logfiles/{lf['id']}", headers=alice_h)
    assert list((tmp_path / "uploads").iterdir()) == []
