"""Перегляд запитів, аналітика та звіти."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from loganalyzer.domain.errors import InvalidInputError
from loganalyzer.domain.models import (
    FileReport,
    IncidentStatus,
    LogFileStatus,
    MinuteLoad,
    Page,
    PathStat,
    ReportSnapshot,
    RequestEntry,
    StatusCount,
    User,
)
from loganalyzer.services.access import ensure_owner, scope_owner
from loganalyzer.services.ports import (
    RequestFilter,
    StatsScope,
    UnitOfWork,
    UnitOfWorkFactory,
)


def _check_period(ts_from: datetime | None, ts_to: datetime | None) -> None:
    if ts_from is not None and ts_to is not None and ts_from > ts_to:
        raise InvalidInputError("початок періоду пізніший за кінець")


SNAPSHOT_TOP = 10
SNAPSHOT_PEAKS = 5
SNAPSHOT_MIN_REQUESTS = 5


def build_snapshot(uow: UnitOfWork, scope: StatsScope) -> ReportSnapshot:
    """Три агрегації звіту за файлом: коди станів, повільні шляхи, піки."""
    return ReportSnapshot(
        status_codes=uow.stats.status_codes(scope),
        slowest_paths=uow.stats.top_paths(
            scope, "avg_ms", SNAPSHOT_TOP, SNAPSHOT_MIN_REQUESTS
        ),
        peak_minutes=uow.stats.peak_minutes(scope, SNAPSHOT_PEAKS),
    )


class ReportService:
    def __init__(self, uow: UnitOfWorkFactory) -> None:
        self._uow = uow

    def _scope(
        self,
        uow: UnitOfWork,
        actor: User,
        logfile_id: int | None,
        ts_from: datetime | None,
        ts_to: datetime | None,
    ) -> StatsScope:
        _check_period(ts_from, ts_to)
        if logfile_id is not None:
            lf = uow.logfiles.get(logfile_id)
            ensure_owner(
                actor, lf.owner_id if lf else None, "файл", logfile_id
            )
        return StatsScope(scope_owner(actor), logfile_id, ts_from, ts_to)

    def search_requests(
        self, actor: User, flt: RequestFilter, page: int, page_size: int
    ) -> Page[RequestEntry]:
        _check_period(flt.ts_from, flt.ts_to)
        with self._uow() as uow:
            if flt.logfile_id is not None:
                lf = uow.logfiles.get(flt.logfile_id)
                ensure_owner(
                    actor, lf.owner_id if lf else None, "файл", flt.logfile_id
                )
            scoped = RequestFilter(
                owner_id=scope_owner(actor),
                logfile_id=flt.logfile_id,
                status=flt.status,
                status_class=flt.status_class,
                path=flt.path,
                ip=flt.ip,
                ts_from=flt.ts_from,
                ts_to=flt.ts_to,
            )
            return uow.requests.search(scoped, page, page_size)

    def status_codes(
        self,
        actor: User,
        logfile_id: int | None = None,
        ts_from: datetime | None = None,
        ts_to: datetime | None = None,
    ) -> list[StatusCount]:
        with self._uow() as uow:
            return uow.stats.status_codes(
                self._scope(uow, actor, logfile_id, ts_from, ts_to)
            )

    def top_paths(
        self,
        actor: User,
        *,
        by: Literal["count", "avg_ms"],
        limit: int = 10,
        min_requests: int = 5,
        logfile_id: int | None = None,
        ts_from: datetime | None = None,
        ts_to: datetime | None = None,
    ) -> list[PathStat]:
        with self._uow() as uow:
            scope = self._scope(uow, actor, logfile_id, ts_from, ts_to)
            return uow.stats.top_paths(scope, by, limit, min_requests)

    def load(
        self,
        actor: User,
        logfile_id: int | None = None,
        ts_from: datetime | None = None,
        ts_to: datetime | None = None,
    ) -> tuple[list[MinuteLoad], MinuteLoad | None]:
        with self._uow() as uow:
            series = uow.stats.load_per_minute(
                self._scope(uow, actor, logfile_id, ts_from, ts_to)
            )
        peak = max(
            series,
            key=lambda m: (m.requests, -m.minute.timestamp()),
            default=None,
        )
        return series, peak

    def file_report(
        self, actor: User, logfile_id: int, top: int = 10
    ) -> FileReport:
        with self._uow() as uow:
            scope = self._scope(uow, actor, logfile_id, None, None)
            lf = uow.logfiles.get(logfile_id)
            assert lf is not None
            counts = uow.incidents.count_by_status(logfile_id)
            snap = None
            if lf.status is LogFileStatus.PROCESSED:
                snap = uow.logfiles.get_snapshot(logfile_id)
            if snap is None:
                snap = build_snapshot(uow, scope)
                if lf.status is LogFileStatus.PROCESSED:
                    # файл, оброблений до появи знімків: зберігаємо зараз
                    uow.logfiles.save_snapshot(logfile_id, snap)
                    uow.commit()
            return FileReport(
                logfile=lf,
                status_codes=snap.status_codes,
                slowest_paths=snap.slowest_paths,
                peak_minutes=snap.peak_minutes,
                incidents_open=counts.get(IncidentStatus.OPEN, 0),
                incidents_closed=counts.get(IncidentStatus.CLOSED, 0),
            )
