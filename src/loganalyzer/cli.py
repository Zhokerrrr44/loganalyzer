"""Інтерфейс командного рядка: міграції, seed, збір даних, звіти, запуск
сервера.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Annotated

import typer
import uvicorn

from loganalyzer.api.schemas import FileReportOut
from loganalyzer.bootstrap import Container, build_container
from loganalyzer.config import get_settings
from loganalyzer.domain.errors import AppError, AuthenticationError
from loganalyzer.domain.models import Role, RuleKind, User
from loganalyzer.logging_setup import configure_logging
from loganalyzer.seed import write_log
from loganalyzer.services.ingestion import ProcessResult
from loganalyzer.services.ports import FetchFailure, StoredFile
from loganalyzer.services.schemas import ConditionIn, RuleCreate
from loganalyzer.storage import migrate

app = typer.Typer(help="Аналізатор логів вебсервера", no_args_is_help=True)
db_app = typer.Typer(help="Керування схемою бази даних")
app.add_typer(db_app, name="db")

LOG_PATTERNS = ("*.log", "*.log.*", "*.gz")
DEMO_USER = "demo@example.com"
DEMO_PASSWORD = "demo12345"  # noqa: S105 — обліковий запис лише для демонстраційних даних

SEED_TAGS = {
    "availability": "Доступність сервісу",
    "security": "Безпека: перебір, сканування",
    "performance": "Продуктивність і затримки",
    "bots": "Автоматизований трафік",
}
SEED_RULES = (
    ("5xx-spike", RuleKind.SERVER_ERRORS, 20, 60, None, ["availability"]),
    ("ip-burst", RuleKind.IP_BURST, 300, 60, None, ["security", "bots"]),
    ("4xx-flood", RuleKind.CLIENT_ERRORS, 150, 60, None, ["security"]),
    ("slow-requests", RuleKind.SLOW_REQUESTS, 30, 300, 1500, ["performance"]),
)


def _container() -> Container:
    settings = get_settings()
    configure_logging(settings.log_level)
    container = build_container(settings)
    _opened.append(container)
    return container


_opened: list[Container] = []


@app.callback()
def _lifecycle(ctx: typer.Context) -> None:
    """З'єднання з БД, відкриті командою, закриваються після її завершення."""

    def close_all() -> None:
        while _opened:
            _opened.pop().engine.dispose()

    ctx.call_on_close(close_all)


def _echo_result(r: ProcessResult, created: bool) -> None:
    lf = r.logfile
    state = "новий" if created else "вже був завантажений"
    typer.echo(
        f"[{lf.id}] {lf.filename}: {state}; рядків {lf.lines_processed}, "
        f"відхилено {lf.lines_rejected} ({lf.rejected_ratio:.2%}), "
        f"нових інцидентів {r.incidents_created}, час {r.elapsed_s:.2f} с"
    )


def _ingest(c: Container, owner: User, stored: StoredFile) -> None:
    lf, created = c.ingestion.register(owner, stored, stored.source)
    _echo_result(c.ingestion.process(lf.id), created)


@db_app.command("upgrade")
def db_upgrade(revision: str = "head") -> None:
    """Застосувати міграції (створює схему з нуля)."""
    migrate.upgrade(get_settings().database_url, revision)
    typer.echo(f"схему оновлено до {revision}")


@db_app.command("downgrade")
def db_downgrade(revision: str) -> None:
    """Відкотити міграції до вказаної ревізії (base — повне очищення)."""
    migrate.downgrade(get_settings().database_url, revision)
    typer.echo(f"схему відкочено до {revision}")


@app.command()
def seed(
    lines: Annotated[int, typer.Option(min=1000)] = 200_000,
    rng_seed: Annotated[int, typer.Option("--seed")] = 42,
    if_empty: Annotated[
        bool, typer.Option(help="Пропустити, якщо база вже наповнена.")
    ] = False,
) -> None:
    """Наповнити базу: користувачі, теги, правила, згенерований журнал."""
    c = _container()
    s = c.settings
    if if_empty and _seeded(c):
        typer.echo("seed пропущено: демо-дані вже є")
        return
    c.auth.ensure_user(
        s.seed_admin_email,
        s.seed_admin_password.get_secret_value(),
        Role.ADMIN,
    )
    demo = c.auth.ensure_user(DEMO_USER, DEMO_PASSWORD, Role.USER)
    for name, desc in SEED_TAGS.items():
        c.tags.ensure(name, desc)
    for name, kind, threshold, window, slow_ms, tags in SEED_RULES:
        body = RuleCreate(
            name=name,
            condition=ConditionIn(
                kind=kind, threshold=threshold, slow_ms=slow_ms
            ),
            window=window,
            tags=tags,
        )
        c.rules.create(demo, body)
    path = s.upload_dir.parent / "seed" / f"access-seed-{lines}-{rng_seed}.log"
    if not path.exists():
        write_log(path, lines, rng_seed)
    _ingest(c, demo, c.storage.import_path(path))


def _seeded(c: Container) -> bool:
    try:
        c.auth.get_by_email(DEMO_USER)
    except AuthenticationError:
        return False
    return True


@app.command("create-user")
def create_user(
    email: str,
    password: Annotated[str, typer.Option(prompt=True, hide_input=True)],
    admin: bool = False,
) -> None:
    """Створити обліковий запис."""
    c = _container()
    u = c.auth.ensure_user(email, password, Role.ADMIN if admin else Role.USER)
    typer.echo(f"користувач {u.email} (id={u.id}, роль {u.role})")


@app.command()
def ingest(
    paths: list[Path],
    user: Annotated[str, typer.Option(help="email власника")] = DEMO_USER,
) -> None:
    """Імпортувати файли журналу або всі журнали з каталогу."""
    c = _container()
    owner = c.auth.get_by_email(user)
    for path in _expand(paths):
        _ingest(c, owner, c.storage.import_path(path))


@app.command()
def fetch(
    urls: list[str],
    user: Annotated[str, typer.Option(help="email власника")] = DEMO_USER,
) -> None:
    """Завантажити журнали за URL (паралельно, з таймаутом і повторами) та
    обробити.
    """
    c = _container()
    owner = c.auth.get_by_email(user)
    results = asyncio.run(c.fetcher.fetch_many(urls, c.settings.upload_dir))
    failed = 0
    for res in results:
        if isinstance(res, FetchFailure):
            failed += 1
            typer.echo(f"помилка {res.source}: {res.error}", err=True)
        else:
            _ingest(c, owner, res)
    if failed:
        raise typer.Exit(code=1)


@app.command()
def watch(
    directory: Path,
    user: Annotated[str, typer.Option(help="email власника")] = DEMO_USER,
    interval: Annotated[
        int, typer.Option(min=5, help="період опитування, с")
    ] = 60,
    pattern: str = "access.log.*",
    once: bool = False,
) -> None:
    """Збір за розкладом: імпорт нових ротованих журналів з каталогу."""
    c = _container()
    owner = c.auth.get_by_email(user)
    seen: set[tuple[str, int, int]] = set()
    while True:
        for path in sorted(directory.glob(pattern)):
            st = path.stat()
            marker = (str(path), st.st_size, st.st_mtime_ns)
            if path.is_file() and marker not in seen:
                _ingest(c, owner, c.storage.import_path(path))
                seen.add(marker)
        if once:
            return
        time.sleep(interval)


@app.command()
def analyze(logfile_id: int, user: str = DEMO_USER) -> None:
    """Повторно застосувати активні правила до файлу (ідемпотентно)."""
    c = _container()
    created = c.ingestion.reanalyze(c.auth.get_by_email(user), logfile_id)
    typer.echo(f"нових інцидентів: {created}")


@app.command()
def report(
    logfile_id: int,
    user: str = DEMO_USER,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Звіт за файлом: коди станів, найповільніші шляхи, пікові хвилини."""
    c = _container()
    r = c.reports.file_report(c.auth.get_by_email(user), logfile_id)
    if as_json:
        typer.echo(
            json.dumps(
                FileReportOut.of(r).model_dump(mode="json"),
                ensure_ascii=False,
                indent=2,
            )
        )
        return
    lf = r.logfile
    typer.echo(f"Файл #{lf.id} {lf.filename}  sha256={lf.checksum[:12]}…")
    typer.echo(
        f"Рядків: {lf.lines_processed}, прийнято {lf.lines_accepted}, "
        f"відхилено {lf.lines_rejected} ({lf.rejected_ratio:.2%})"
    )
    typer.echo(
        f"Інциденти: відкритих {r.incidents_open}, "
        f"закритих {r.incidents_closed}\n"
    )
    total = sum(s.count for s in r.status_codes) or 1
    typer.echo("Код  Кількість   Частка")
    for s in r.status_codes:
        typer.echo(f"{s.status:<4} {s.count:>9}  {s.count / total:>7.2%}")
    typer.echo("\nНайповільніші шляхи (середнє, мс):")
    for p in r.slowest_paths:
        typer.echo(f"  {p.avg_ms or 0:>9.1f}  {p.requests:>7}  {p.path}")
    typer.echo("\nПікові хвилини (UTC):")
    for m in r.peak_minutes:
        typer.echo(f"  {m.minute:%Y-%m-%d %H:%M}  {m.requests} запитів")


@app.command("generate-log")
def generate_log(
    out: Path,
    lines: Annotated[int, typer.Option(min=1)] = 200_000,
    rng_seed: Annotated[int, typer.Option("--seed")] = 42,
) -> None:
    """Згенерувати синтетичний access.log (combined + request_time)."""
    write_log(out, lines, rng_seed)
    typer.echo(f"записано {out}")


@app.command()
def serve(host: str = "0.0.0.0", port: int = 8000) -> None:  # noqa: S104
    """Запустити HTTP-сервер API."""
    uvicorn.run(
        "loganalyzer.api.app:create_app", factory=True, host=host, port=port
    )


def _expand(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            found = {
                f for pat in LOG_PATTERNS for f in p.glob(pat) if f.is_file()
            }
            out.extend(sorted(found))
        else:
            out.append(p)
    return out


def main() -> None:
    try:
        app()
    except AppError as exc:
        typer.echo(f"помилка: {exc.detail}", err=True)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
