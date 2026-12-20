"""Інтерфейс командного рядка (Typer CliRunner) на тимчасовій базі."""

import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from loganalyzer.cli import app, main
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
    skip = runner.invoke(app, ["seed", "--if-empty", "--lines", "5000"])
    assert skip.exit_code == 0 and "пропущено" in skip.output
    rep = runner.invoke(app, ["report", "1"])
    assert "Код  Кількість" in rep.output and "Пікові хвилини" in rep.output
    as_json = json.loads(runner.invoke(app, ["report", "1", "--json"]).output)
    assert as_json["logfile"]["lines_processed"] == 5000
    assert "нових інцидентів: 0" in runner.invoke(app, ["analyze", "1"]).output


def test_ingest_dir_watch_and_generate(env: Path) -> None:
    # --if-empty на порожній базі виконує повне наповнення
    r = runner.invoke(app, ["seed", "--if-empty", "--lines", "1000"])
    assert r.exit_code == 0 and "новий" in r.output, r.output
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


def test_main_reports_app_error_without_traceback(
    env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner.invoke(app, ["seed", "--lines", "1000"])
    monkeypatch.setattr("sys.argv", ["loganalyzer", "analyze", "999"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "помилка: файл 999 не знайдено" in err
    assert "Traceback" not in err


def test_db_downgrade_and_single_file_ingest(env: Path) -> None:
    runner.invoke(app, ["seed", "--lines", "1000"])
    single = write(env / "one.log", incident_log())
    out = runner.invoke(app, ["ingest", str(single)])
    assert "рядків 232, відхилено 2" in out.output
    down = runner.invoke(app, ["db", "downgrade", "0002"])
    assert down.exit_code == 0 and "відкочено до 0002" in down.output
    assert runner.invoke(app, ["db", "upgrade"]).exit_code == 0


@respx.mock
def test_fetch_success_ingests_file(env: Path) -> None:
    runner.invoke(app, ["seed", "--lines", "1000"])
    body = ("\n".join(incident_log()) + "\n").encode()
    respx.get("https://logs.example.com/access.log.1").mock(
        return_value=httpx.Response(200, content=body)
    )
    out = runner.invoke(
        app, ["fetch", "https://logs.example.com/access.log.1"]
    )
    assert out.exit_code == 0, out.output
    assert "access.log.1: новий; рядків 232" in out.output


def test_watch_polls_until_stopped(
    env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner.invoke(app, ["seed", "--lines", "1000"])
    logs = env / "nginx"
    logs.mkdir()
    write(logs / "access.log.1", incident_log())
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr("loganalyzer.cli.time.sleep", fake_sleep)
    out = runner.invoke(app, ["watch", str(logs), "--interval", "5"])
    assert sleeps == [5, 5]
    # файл імпортовано один раз, хоча каталог переглянуто тричі
    assert out.output.count("access.log.1: новий") == 1


def test_serve_starts_uvicorn(
    env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(
        "loganalyzer.cli.uvicorn.run",
        lambda app, **kw: calls.append((app, kw)),
    )
    assert runner.invoke(app, ["serve", "--port", "9000"]).exit_code == 0
    assert calls == [
        (
            "loganalyzer.api.app:create_app",
            {"factory": True, "host": "0.0.0.0", "port": 9000},  # noqa: S104
        )
    ]
