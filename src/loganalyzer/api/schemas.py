"""Схеми відповідей API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from loganalyzer.domain.models import (
    FileReport,
    Incident,
    IncidentStatus,
    LogFile,
    LogFileStatus,
    MinuteLoad,
    Page,
    PathStat,
    RequestEntry,
    Role,
    Rule,
    RuleKind,
    StatusCount,
    Tag,
    User,
)


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Problem(BaseModel):
    """Опис помилки за RFC 9457 (application/problem+json)."""

    type: str = Field(examples=["/problems/not-found"])
    title: str = Field(examples=["Ресурс не знайдено"])
    status: int = Field(examples=[404])
    detail: str = Field(examples=["інцидент 42 не знайдено"])
    instance: str | None = Field(
        default=None, examples=["/api/v1/incidents/42"]
    )
    request_id: str | None = None
    errors: list[dict[str, Any]] | None = None


class UserOut(Out):
    id: int
    email: str
    role: Role
    created_at: datetime

    @classmethod
    def of(cls, u: User) -> UserOut:
        return cls.model_validate(u)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 — тип токена за RFC 6750, не секрет


class TagOut(Out):
    id: int
    name: str
    description: str

    @classmethod
    def of(cls, t: Tag) -> TagOut:
        return cls.model_validate(t)


class LogFileOut(Out):
    id: int
    owner_id: int
    filename: str
    checksum: str
    size_bytes: int
    status: LogFileStatus
    lines_processed: int
    lines_rejected: int
    lines_accepted: int
    rejected_ratio: float
    uploaded_at: datetime
    processed_at: datetime | None
    error: str | None

    @classmethod
    def of(cls, lf: LogFile) -> LogFileOut:
        return cls.model_validate(lf)


class RequestOut(Out):
    id: int
    logfile_id: int
    ts: datetime
    ip: str
    method: str
    path: str
    status: int
    size_bytes: int
    duration_ms: float | None

    @classmethod
    def of(cls, r: RequestEntry) -> RequestOut:
        return cls.model_validate(r)


class ConditionOut(BaseModel):
    kind: RuleKind
    threshold: int
    slow_ms: int | None


class RuleOut(BaseModel):
    id: int
    owner_id: int
    name: str
    condition: ConditionOut
    window: int
    is_active: bool
    tags: list[str]
    created_at: datetime

    @classmethod
    def of(cls, r: Rule) -> RuleOut:
        c = r.condition
        return cls(
            id=r.id,
            owner_id=r.owner_id,
            name=r.name,
            condition=ConditionOut(
                kind=c.kind, threshold=c.threshold, slow_ms=c.slow_ms
            ),
            window=c.window_s,
            is_active=r.is_active,
            tags=list(r.tags),
            created_at=r.created_at,
        )


class IncidentOut(Out):
    id: int
    rule_id: int
    logfile_id: int
    window_start: datetime
    window_end: datetime
    key: str
    hits: int
    status: IncidentStatus
    opened_at: datetime
    closed_at: datetime | None
    close_reason: str | None
    closed_by: int | None

    @classmethod
    def of(cls, i: Incident) -> IncidentOut:
        return cls.model_validate(i)


class PageOut[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int
    pages: int


def page_of[S, T](page: Page[S], conv: Any) -> PageOut[T]:
    return PageOut[T](
        items=[conv(x) for x in page.items],
        total=page.total,
        page=page.page,
        page_size=page.page_size,
        pages=page.pages,
    )


class StatusCountOut(Out):
    status: int
    count: int

    @classmethod
    def of(cls, s: StatusCount) -> StatusCountOut:
        return cls.model_validate(s)


class PathStatOut(Out):
    path: str
    requests: int
    avg_ms: float | None
    max_ms: float | None

    @classmethod
    def of(cls, p: PathStat) -> PathStatOut:
        return cls.model_validate(p)


class MinuteLoadOut(Out):
    minute: datetime
    requests: int

    @classmethod
    def of(cls, m: MinuteLoad) -> MinuteLoadOut:
        return cls.model_validate(m)


class LoadOut(BaseModel):
    series: list[MinuteLoadOut]
    peak: MinuteLoadOut | None
    avg_per_minute: float


class FileReportOut(BaseModel):
    logfile: LogFileOut
    status_codes: list[StatusCountOut]
    slowest_paths: list[PathStatOut]
    peak_minutes: list[MinuteLoadOut]
    incidents_open: int
    incidents_closed: int

    @classmethod
    def of(cls, r: FileReport) -> FileReportOut:
        return cls(
            logfile=LogFileOut.of(r.logfile),
            status_codes=[StatusCountOut.of(s) for s in r.status_codes],
            slowest_paths=[PathStatOut.of(p) for p in r.slowest_paths],
            peak_minutes=[MinuteLoadOut.of(m) for m in r.peak_minutes],
            incidents_open=r.incidents_open,
            incidents_closed=r.incidents_closed,
        )


class AnalyzeOut(BaseModel):
    logfile_id: int
    incidents_created: int


class HealthOut(BaseModel):
    status: str
    database: str
    version: str
