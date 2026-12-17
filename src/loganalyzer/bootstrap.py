"""Точка збирання (composition root): усі залежності створюються тут і
передаються
у конструктори. Жоден інший модуль не створює рушій БД чи клієнти
самостійно."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Engine, text

from loganalyzer.config import Settings
from loganalyzer.services.auth import AuthService
from loganalyzer.services.incidents import IncidentService
from loganalyzer.services.ingestion import IngestionService, LogFileService
from loganalyzer.services.reports import ReportService
from loganalyzer.services.rules import RuleService, TagService
from loganalyzer.services.security import JwtCodec, ScryptHasher
from loganalyzer.sources.files import LocalLogStorage
from loganalyzer.sources.http import HttpLogFetcher, default_client_factory
from loganalyzer.storage.db import make_engine, make_session_factory
from loganalyzer.storage.uow import SqlAlchemyUnitOfWork


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class Container:
    settings: Settings
    engine: Engine
    storage: LocalLogStorage
    fetcher: HttpLogFetcher
    auth: AuthService
    ingestion: IngestionService
    logfiles: LogFileService
    rules: RuleService
    tags: TagService
    incidents: IncidentService
    reports: ReportService

    def db_ok(self) -> bool:
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            return False
        return True


def build_container(settings: Settings) -> Container:
    engine = make_engine(settings.database_url)
    sessions = make_session_factory(engine)

    def uow() -> SqlAlchemyUnitOfWork:
        return SqlAlchemyUnitOfWork(sessions)

    clock = SystemClock()
    storage = LocalLogStorage(settings.upload_dir)
    fetcher = HttpLogFetcher(
        default_client_factory(settings.http_timeout_s),
        retries=settings.http_retries,
        concurrency=settings.http_concurrency,
    )
    tokens = JwtCodec(
        settings.jwt_secret.get_secret_value(), settings.jwt_ttl_minutes
    )
    return Container(
        settings=settings,
        engine=engine,
        storage=storage,
        fetcher=fetcher,
        auth=AuthService(uow, ScryptHasher(), tokens),
        ingestion=IngestionService(uow, storage, clock, settings.batch_size),
        logfiles=LogFileService(uow, storage),
        rules=RuleService(uow),
        tags=TagService(uow),
        incidents=IncidentService(uow, clock),
        reports=ReportService(uow),
    )
