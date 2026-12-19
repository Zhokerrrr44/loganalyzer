"""Сутності предметної області та їхні інваріанти."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from loganalyzer.domain.errors import ConflictError, InvalidInputError

MIN_WINDOW_S = 10
MAX_WINDOW_S = 86_400
MAX_REASON_LEN = 500


class Role(StrEnum):
    USER = "user"
    ADMIN = "admin"


class LogFileStatus(StrEnum):
    PENDING = "pending"
    PROCESSING = "processing"
    PROCESSED = "processed"
    FAILED = "failed"


class IncidentStatus(StrEnum):
    OPEN = "open"
    CLOSED = "closed"


class RuleKind(StrEnum):
    SERVER_ERRORS = "server_errors"  # відповіді 5xx
    CLIENT_ERRORS = "client_errors"  # відповіді 4xx
    IP_BURST = "ip_burst"  # сплеск запитів з однієї IP-адреси
    SLOW_REQUESTS = "slow_requests"  # запити, повільніші за slow_ms


class Observed(Protocol):
    """Мінімальний набір полів запиту для перевірки умови правила."""

    @property
    def ts(self) -> datetime: ...
    @property
    def ip(self) -> str: ...
    @property
    def status(self) -> int: ...
    @property
    def duration_ms(self) -> float | None: ...


@dataclass(frozen=True, slots=True)
class LogRecord:
    """Один розібраний рядок access.log."""

    ip: str
    ts: datetime
    method: str
    path: str
    protocol: str
    status: int
    size_bytes: int
    referer: str
    user_agent: str
    duration_ms: float | None

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None:
            raise ValueError("ts must be timezone-aware")
        if not 100 <= self.status <= 599:
            raise ValueError(f"status out of range: {self.status}")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must be non-negative")
        if self.duration_ms is not None and self.duration_ms < 0:
            raise ValueError("duration_ms must be non-negative")


@dataclass(frozen=True, slots=True)
class RuleCondition:
    """Умова правила: «понад threshold подій виду kind за вікно window_s
    секунд».
    """

    kind: RuleKind
    threshold: int
    window_s: int
    slow_ms: int | None = None

    def __post_init__(self) -> None:
        if self.threshold < 1:
            raise InvalidInputError("threshold має бути не меншим за 1")
        if not MIN_WINDOW_S <= self.window_s <= MAX_WINDOW_S:
            raise InvalidInputError(
                f"window має бути в межах "
                f"{MIN_WINDOW_S}..{MAX_WINDOW_S} секунд"
            )
        if self.kind is RuleKind.SLOW_REQUESTS and (
            self.slow_ms is None or self.slow_ms < 1
        ):
            raise InvalidInputError(
                "для slow_requests потрібно задати slow_ms > 0"
            )
        if (
            self.kind is not RuleKind.SLOW_REQUESTS
            and self.slow_ms is not None
        ):
            raise InvalidInputError(
                "slow_ms допустимий лише для slow_requests"
            )

    def matches(self, item: Observed) -> bool:
        match self.kind:
            case RuleKind.SERVER_ERRORS:
                return item.status >= 500
            case RuleKind.CLIENT_ERRORS:
                return 400 <= item.status < 500
            case RuleKind.IP_BURST:
                return True
            case RuleKind.SLOW_REQUESTS:
                assert self.slow_ms is not None  # гарантовано __post_init__
                return (
                    item.duration_ms is not None
                    and item.duration_ms > self.slow_ms
                )

    def key_of(self, item: Observed) -> str:
        """Ключ групування у вікні: IP для сплесків, інакше один кошик."""
        return item.ip if self.kind is RuleKind.IP_BURST else ""


@dataclass(frozen=True, slots=True)
class User:
    id: int
    email: str
    password_hash: str
    role: Role
    created_at: datetime

    @property
    def is_admin(self) -> bool:
        return self.role is Role.ADMIN

    def can_access(self, owner_id: int) -> bool:
        return self.is_admin or self.id == owner_id


@dataclass(frozen=True, slots=True)
class Tag:
    id: int
    name: str
    description: str


@dataclass(frozen=True, slots=True)
class LogFile:
    id: int
    owner_id: int
    filename: str
    checksum: str
    size_bytes: int
    status: LogFileStatus
    lines_processed: int
    lines_rejected: int
    uploaded_at: datetime
    processed_at: datetime | None
    error: str | None = None
    stored_path: str = ""

    @property
    def lines_accepted(self) -> int:
        return self.lines_processed - self.lines_rejected

    @property
    def rejected_ratio(self) -> float:
        if self.lines_processed == 0:
            return 0.0
        return self.lines_rejected / self.lines_processed


@dataclass(frozen=True, slots=True)
class Rule:
    id: int
    owner_id: int
    name: str
    condition: RuleCondition
    is_active: bool
    tags: tuple[str, ...]
    created_at: datetime

    def same_definition(
        self, condition: RuleCondition, tags: tuple[str, ...]
    ) -> bool:
        return self.condition == condition and sorted(self.tags) == sorted(
            tags
        )


@dataclass(frozen=True, slots=True)
class Detection:
    """Факт спрацювання правила у вікні часу — кандидат в інцидент."""

    rule_id: int
    window_start: datetime
    window_end: datetime
    key: str
    hits: int


@dataclass(slots=True)
class Incident:
    id: int
    rule_id: int
    logfile_id: int
    window_start: datetime
    window_end: datetime
    key: str
    hits: int
    status: IncidentStatus
    opened_at: datetime
    closed_at: datetime | None = None
    close_reason: str | None = None
    closed_by: int | None = None

    def close(self, reason: str, at: datetime, by_user: int) -> bool:
        """Закриває інцидент. Повертає True, якщо стан змінився.

        Повторне закриття з тією самою причиною ідемпотентне (False),
        з іншою — конфлікт стану.
        """
        reason = reason.strip()
        if not reason:
            raise InvalidInputError("причина закриття не може бути порожньою")
        if len(reason) > MAX_REASON_LEN:
            raise InvalidInputError(
                f"причина довша за {MAX_REASON_LEN} символів"
            )
        if self.status is IncidentStatus.CLOSED:
            if self.close_reason == reason:
                return False
            raise ConflictError(
                f"інцидент {self.id} вже закрито з іншою причиною"
            )
        if at < self.opened_at:
            raise InvalidInputError("час закриття раніший за час відкриття")
        self.status = IncidentStatus.CLOSED
        self.close_reason = reason
        self.closed_at = at
        self.closed_by = by_user
        return True


@dataclass(frozen=True, slots=True)
class RequestEntry:
    """Збережений запит у вигляді, придатному для перегляду й повторного
    аналізу.
    """

    id: int
    logfile_id: int
    ts: datetime
    ip: str
    method: str
    path: str
    status: int
    size_bytes: int
    duration_ms: float | None


@dataclass(frozen=True, slots=True)
class Page[T]:
    items: list[T]
    total: int
    page: int
    page_size: int

    @property
    def pages(self) -> int:
        return (self.total + self.page_size - 1) // self.page_size


@dataclass(frozen=True, slots=True)
class StatusCount:
    status: int
    count: int


@dataclass(frozen=True, slots=True)
class PathStat:
    path: str
    requests: int
    avg_ms: float | None
    max_ms: float | None


@dataclass(frozen=True, slots=True)
class MinuteLoad:
    minute: datetime
    requests: int


@dataclass(frozen=True, slots=True)
class ReportSnapshot:
    """Агрегати за запитами файлу. Після обробки файл не змінюється,
    тому знімок обчислюється один раз і зберігається (матеріалізується)."""

    status_codes: list[StatusCount]
    slowest_paths: list[PathStat]
    peak_minutes: list[MinuteLoad]


@dataclass(frozen=True, slots=True)
class FileReport:
    logfile: LogFile
    status_codes: list[StatusCount]
    slowest_paths: list[PathStat]
    peak_minutes: list[MinuteLoad]
    incidents_open: int = 0
    incidents_closed: int = 0
    extra: dict[str, int] = field(default_factory=dict)
