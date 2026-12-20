"""Нормалізація адреси бази, яку видають хостинги."""

import pytest

from loganalyzer.config import Settings


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (
            "postgres://u:p@db:5432/app",
            "postgresql+psycopg://u:p@db:5432/app",
        ),
        (
            "postgresql://u:p@db/app?sslmode=require",
            "postgresql+psycopg://u:p@db/app?sslmode=require",
        ),
        (
            "postgresql+psycopg://u:p@db/app",
            "postgresql+psycopg://u:p@db/app",
        ),
        ("sqlite:///./x.db", "sqlite:///./x.db"),
    ],
)
def test_database_url_uses_psycopg3(given: str, expected: str) -> None:
    assert Settings(database_url=given).database_url == expected


def test_database_url_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgres://render/db")
    assert Settings().database_url == "postgresql+psycopg://render/db"
