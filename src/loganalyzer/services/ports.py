"""Протоколи, оголошені з боку споживача (шару сервісів).

Сервіси залежать лише від цих описів; конкретні реалізації (SQLAlchemy,
файлова система, httpx) підставляються в точці збирання застосунку.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Literal, Protocol, Self

from loganalyzer.domain.models import (
    Detection,
    Incident,
    IncidentStatus,
    LogFile,
    LogFileStatus,
    LogRecord,
    MinuteLoad,
    Page,
    PathStat,
    ReportSnapshot,
    RequestEntry,
    Role,
    Rule,
    RuleCondition,
    StatusCount,
    Tag,
    User,
)


@dataclass(frozen=True, slots=True)
class RequestFilter:
    owner_id: int | None = None  # None — без обмеження (адміністратор)
    logfile_id: int | None = None
    status: int | None = None
    status_class: int | None = None  # 2, 3, 4, 5 -> 2xx..5xx
    path: str | None = None  # префікс шляху
    ip: str | None = None
    ts_from: datetime | None = None
    ts_to: datetime | None = None


@dataclass(frozen=True, slots=True)
class StatsScope:
    owner_id: int | None = None
    logfile_id: int | None = None
    ts_from: datetime | None = None
    ts_to: datetime | None = None


@dataclass(frozen=True, slots=True)
class IncidentFilter:
    owner_id: int | None = None
    status: IncidentStatus | None = None
    rule_id: int | None = None
    logfile_id: int | None = None


class UserRepository(Protocol):
    def get(self, user_id: int) -> User | None: ...
    def get_by_email(self, email: str) -> User | None: ...
    def add(self, email: str, password_hash: str, role: Role) -> User: ...


class TagRepository(Protocol):
    def list_all(self) -> list[Tag]: ...
    def get(self, tag_id: int) -> Tag | None: ...
    def get_by_names(self, names: Sequence[str]) -> list[Tag]: ...
    def add(self, name: str, description: str) -> Tag: ...
    def delete(self, tag_id: int) -> None: ...


class LogFileRepository(Protocol):
    def get(self, logfile_id: int) -> LogFile | None: ...
    def get_by_checksum(
        self, owner_id: int, checksum: str
    ) -> LogFile | None: ...
    def add(
        self,
        owner_id: int,
        filename: str,
        checksum: str,
        size_bytes: int,
        stored_path: str,
    ) -> LogFile: ...
    def list_page(
        self, owner_id: int | None, page: int, page_size: int
    ) -> Page[LogFile]: ...
    def set_status(
        self,
        logfile_id: int,
        status: LogFileStatus,
        *,
        error: str | None = None,
        processed_at: datetime | None = None,
    ) -> None: ...
    def advance(
        self, logfile_id: int, lines_processed: int, lines_rejected: int
    ) -> None: ...
    def save_snapshot(
        self, logfile_id: int, snapshot: ReportSnapshot
    ) -> None: ...
    def get_snapshot(self, logfile_id: int) -> ReportSnapshot | None: ...
    def delete(self, logfile_id: int) -> None: ...


class RequestRepository(Protocol):
    def add_many(
        self, logfile_id: int, records: Sequence[LogRecord]
    ) -> None: ...
    def stream(self, logfile_id: int) -> Iterator[RequestEntry]: ...
    def search(
        self, flt: RequestFilter, page: int, page_size: int
    ) -> Page[RequestEntry]: ...


class RuleRepository(Protocol):
    def add(
        self,
        owner_id: int,
        name: str,
        condition: RuleCondition,
        tag_ids: Sequence[int],
    ) -> Rule: ...
    def get(self, rule_id: int) -> Rule | None: ...
    def get_by_name(self, owner_id: int, name: str) -> Rule | None: ...
    def list_page(
        self, owner_id: int | None, page: int, page_size: int
    ) -> Page[Rule]: ...
    def active_for_owner(self, owner_id: int) -> list[Rule]: ...
    def update(
        self,
        rule_id: int,
        *,
        is_active: bool | None,
        tag_ids: Sequence[int] | None,
    ) -> Rule: ...
    def delete(self, rule_id: int) -> None: ...


class IncidentRepository(Protocol):
    def add_if_absent(
        self, logfile_id: int, detection: Detection, opened_at: datetime
    ) -> bool: ...
    def get(self, incident_id: int) -> Incident | None: ...
    def get_owner_id(self, incident_id: int) -> int | None: ...
    def list_page(
        self, flt: IncidentFilter, page: int, page_size: int
    ) -> Page[Incident]: ...
    def close_if_open(self, incident: Incident) -> bool: ...
    def count_by_status(
        self, logfile_id: int
    ) -> dict[IncidentStatus, int]: ...


class StatsRepository(Protocol):
    def status_codes(self, scope: StatsScope) -> list[StatusCount]: ...
    def top_paths(
        self,
        scope: StatsScope,
        order_by: Literal["count", "avg_ms"],
        limit: int,
        min_requests: int,
    ) -> list[PathStat]: ...
    def load_per_minute(self, scope: StatsScope) -> list[MinuteLoad]: ...
    def peak_minutes(
        self, scope: StatsScope, limit: int
    ) -> list[MinuteLoad]: ...


class UnitOfWork(Protocol):
    """Межа транзакції: репозиторії в одній сесії до commit/rollback."""

    @property
    def users(self) -> UserRepository: ...
    @property
    def tags(self) -> TagRepository: ...
    @property
    def logfiles(self) -> LogFileRepository: ...
    @property
    def requests(self) -> RequestRepository: ...
    @property
    def rules(self) -> RuleRepository: ...
    @property
    def incidents(self) -> IncidentRepository: ...
    @property
    def stats(self) -> StatsRepository: ...

    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...


type UnitOfWorkFactory = Callable[[], UnitOfWork]


@dataclass(frozen=True, slots=True)
class StoredFile:
    path: Path
    checksum: str
    size_bytes: int
    source: str  # ім'я файлу або URL


class LogStorage(Protocol):
    """Сховище завантажених файлів журналу."""

    async def store(
        self, chunks: AsyncIterator[bytes], filename: str, max_bytes: int
    ) -> StoredFile: ...
    def import_path(self, path: Path) -> StoredFile: ...
    def read_lines(
        self, path: Path, skip: int = 0
    ) -> AbstractContextManager[Iterator[str]]: ...
    def delete(self, path: Path) -> None: ...


@dataclass(frozen=True, slots=True)
class FetchFailure:
    source: str
    error: str


class LogFetcher(Protocol):
    async def fetch_many(
        self, urls: Sequence[str], dest_dir: Path
    ) -> list[StoredFile | FetchFailure]: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


class PasswordHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, password: str, encoded: str) -> bool: ...


class TokenCodec(Protocol):
    def issue(self, user_id: int) -> str: ...
    def decode(self, token: str) -> int: ...
