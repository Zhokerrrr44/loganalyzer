"""Наскрізний сценарій користувача: реєстрація -> правило -> завантаження журналу
(згенеровані seed-дані з аномаліями) -> журнал інцидентів -> закриття -> звіт ->
повторне завантаження без дублів."""

from fastapi.testclient import TestClient

from loganalyzer.seed import generate_lines


def test_full_user_journey(client: TestClient) -> None:
    creds = {"email": "ops@example.com", "password": "ops-pass-123"}
    assert client.post("/api/v1/auth/register", json=creds).status_code == 201
    tok = client.post(
        "/api/v1/auth/token",
        data={"username": creds["email"], "password": creds["password"]},
    ).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    for name, kind, threshold in (
        ("5xx", "server_errors", 20),
        ("burst", "ip_burst", 300),
    ):
        r = client.post(
            "/api/v1/rules",
            headers=h,
            json={
                "name": name,
                "condition": {"kind": kind, "threshold": threshold},
                "window": 60,
            },
        )
        assert r.status_code == 201

    data = ("\n".join(generate_lines(lines=5_500, seed=7)) + "\n").encode()
    up = client.post(
        "/api/v1/logfiles?wait=true",
        headers=h,
        files={"file": ("a.log", data)},
    )
    assert up.status_code == 201
    lf = up.json()
    assert lf["status"] == "processed"
    assert (
        lf["lines_rejected"] > 0
    )  # биті рядки враховано, обробка не зупинилась
    assert lf["lines_processed"] == len(data.splitlines())

    open_inc = client.get(
        "/api/v1/incidents?status=open&page_size=100", headers=h
    ).json()
    keys = {(i["rule_id"], i["key"]) for i in open_inc["items"]}
    assert open_inc["total"] >= 5
    assert any(
        k == "198.51.100.77" for _, k in keys
    )  # перебір паролів виявлено

    first = open_inc["items"][0]
    closed = client.post(
        f"/api/v1/incidents/{first['id']}/close",
        headers=h,
        json={"reason": "заблоковано IP"},
    )
    assert closed.json()["status"] == "closed"

    report = client.get(
        f"/api/v1/logfiles/{lf['id']}/report", headers=h
    ).json()
    assert report["incidents_closed"] == 1
    assert report["incidents_open"] == open_inc["total"] - 1

    again = client.post(
        "/api/v1/logfiles?wait=true",
        headers=h,
        files={"file": ("b.log", data)},
    )
    assert again.status_code == 200 and again.json()["id"] == lf["id"]
    total_after = client.get("/api/v1/incidents", headers=h).json()["total"]
    assert total_after == open_inc["total"]  # жодних дублів інцидентів
