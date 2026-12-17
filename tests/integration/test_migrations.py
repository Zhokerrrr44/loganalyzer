"""Міграції відтворюють схему з нуля й відповідають ORM-моделям."""

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from loganalyzer.storage import migrate
from loganalyzer.storage.orm import Base


def test_schema_matches_models(db_url: str) -> None:
    engine = create_engine(db_url)
    with engine.connect() as conn:
        assert (
            compare_metadata(MigrationContext.configure(conn), Base.metadata)
            == []
        )
    engine.dispose()


def test_downgrade_and_upgrade_roundtrip(db_url: str) -> None:
    migrate.downgrade(db_url, "0001")
    engine = create_engine(db_url)
    names = {ix["name"] for ix in inspect(engine).get_indexes("requests")}
    assert "ix_requests_logfile_ts" not in names
    engine.dispose()
    migrate.upgrade(db_url)
    engine = create_engine(db_url)
    names = {ix["name"] for ix in inspect(engine).get_indexes("requests")}
    assert {
        "ix_requests_logfile_ts",
        "ix_requests_logfile_status",
        "ix_requests_ip",
    } <= names
    engine.dispose()
