"""Інтерфейс командного рядка (Typer CliRunner) на тимчасовій базі."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from loganalyzer.cli import app
from loganalyzer.config import get_settings
from tests.helpers import incident_log, write

runner = CliRunner()


@pytest.fixture
def env(
    monkeypatch: pytest.MonkeyPatch, settings: object, tmp_path: Path
) -> Path:
    s = settings
    monkeypatch.setenv("DATABASE_URL", s.database_url)  # type: ignore[attr-defined]
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    monkeypatch.setenv("HTTP_RETRIES", "0")
    monkeypatch.setenv("HTTP_TIMEOUT_S", "1")
    get_settings.cache_clear()
    yield tmp_path  # type: ignore[misc]
    get_settings.cache_clear()


def test_seed_report_analyze(env: Path) -> None:
    r = runner.invoke(app, ["db", "upgrade"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["seed", "--lines", "5000"])
    assert r.exit_code == 0, r.output
    assert "новий" in r.output and "відхилено 15" in r.output
    again = runner.invoke(app, ["seed", "--lines", "5000"])
    assert "вже був завантажений" in again.output
    rep = runner.invoke(app, ["report", "1"])
    assert "Код  Кількість" in rep.output and "Пікові хвилини" in rep.output
    as_json = json.loads(runner.invoke(app, ["report", "1", "--json"]).output)
    assert as_json["logfile"]["lines_processed"] == 5000
    assert "нових інцидентів: 0" in runner.invoke(app, ["analyze", "1"]).output


def test_ingest_dir_watch_and_generate(env: Path) -> None:
    runner.invoke(app, ["seed", "--lines", "1000"])
    logs = env / "logs"
    logs.mkdir()
    write(logs / "access.log.1", incident_log())
    out = runner.invoke(app, ["ingest", str(logs)])
    assert out.exit_code == 0 and "рядків 232, відхилено 2" in out.output
    w = runner.invoke(app, ["watch", str(logs), "--once"])
    assert "вже був завантажений" in w.output
    gen = runner.invoke(
        app, ["generate-log", str(env / "g.log"), "--lines", "300"]
    )
    assert gen.exit_code == 0
    assert len((env / "g.log").read_text().splitlines()) == 300


def test_create_user_and_fetch_failure(env: Path) -> None:
    r = runner.invoke(
        app,
        [
            "create-user",
            "ops@example.com",
            "--admin",
            "--password",
            "pw-123456",
        ],
    )
    assert "роль admin" in r.output
    bad = runner.invoke(
        app,
        [
            "fetch",
            "http://127.0.0.1:9/access.log",
            "--user",
            "ops@example.com",
        ],
    )
    assert bad.exit_code == 1
