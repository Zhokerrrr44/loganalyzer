"""Спільні фікстури. За замовчуванням — SQLite у тимчасовому каталозі;
якщо задано DATABASE_URL_TEST (CI, PostgreSQL), тести виконуються на ній."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from loganalyzer.api.app import create_app
from loganalyzer.bootstrap import Container, build_container
from loganalyzer.config import Settings
from loganalyzer.domain.models import Role, User
from loganalyzer.storage import migrate

PG_URL = os.environ.get("DATABASE_URL_TEST")


@pytest.fixture
def db_url(tmp_path: Path) -> Iterator[str]:
    if PG_URL:
        migrate.downgrade(PG_URL, "base")
        migrate.upgrade(PG_URL)
        yield PG_URL
    else:
        url = f"sqlite:///{tmp_path / 'test.db'}"
        migrate.upgrade(url)
        yield url


@pytest.fixture
def settings(db_url: str, tmp_path: Path) -> Settings:
    return Settings(
        database_url=db_url,
        upload_dir=tmp_path / "uploads",
        batch_size=100,
        jwt_secret=SecretStr("test-secret-test-secret-test-secret-1234"),
        max_upload_mb=1,
        http_retries=1,
    )


@pytest.fixture
def container(settings: Settings) -> Iterator[Container]:
    c = build_container(settings)
    yield c
    c.engine.dispose()


@pytest.fixture
def client(container: Container) -> Iterator[TestClient]:
    with TestClient(
        create_app(container), raise_server_exceptions=False
    ) as tc:
        yield tc


@pytest.fixture
def alice(container: Container) -> User:
    return container.auth.register("alice@example.com", "alice-pass-1")


@pytest.fixture
def bob(container: Container) -> User:
    return container.auth.register("bob@example.com", "bob-pass-12")


@pytest.fixture
def admin(container: Container) -> User:
    return container.auth.register(
        "root@example.com", "root-pass-1", Role.ADMIN
    )


def _headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/token", data={"username": email, "password": password}
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def alice_h(client: TestClient, alice: User) -> dict[str, str]:
    return _headers(client, alice.email, "alice-pass-1")


@pytest.fixture
def bob_h(client: TestClient, bob: User) -> dict[str, str]:
    return _headers(client, bob.email, "bob-pass-12")


@pytest.fixture
def admin_h(client: TestClient, admin: User) -> dict[str, str]:
    return _headers(client, admin.email, "root-pass-1")
