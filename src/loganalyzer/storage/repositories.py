"""Реалізації репозиторіїв на SQLAlchemy. Перетворюють рядки БД на доменні
об'єкти.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import (
    ColumnElement,
    CursorResult,
    Select,
    Table,
    delete,
    func,
    insert,
    select,
    update,
)
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from loganalyzer.domain.errors import ConflictError, NotFoundError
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
    RuleKind,
    StatusCount,
    Tag,
    User,
)
from loganalyzer.services.ports import (
    IncidentFilter,
    RequestFilter,
    StatsScope,
)
from loganalyzer.storage.orm import (
    IncidentRow,
    LogFileRow,
    RequestRow,
    RuleRow,
    TagRow,
    UserRow,
)

STREAM_CHUNK = 5000
INCIDENTS = cast(Table, IncidentRow.__table__)


def _now() -> datetime:
    return datetime.now(UTC)


def _paginate(
    session: Session, stmt: Select[Any], page: int, page_size: int
) -> tuple[list[Any], int]:
    total = (
        session.scalar(
            select(func.count()).select_from(stmt.order_by(None).subquery())
        )
        or 0
    )
    rows = list(
        session.scalars(stmt.limit(page_size).offset((page - 1) * page_size))
    )
    return rows, total


# --- перетворення рядків на доменні об'єкти
# -------------------------------------------


def _user(r: UserRow) -> User:
    return User(r.id, r.email, r.password_hash, Role(r.role), r.created_at)


def _logfile(r: LogFileRow) -> LogFile:
    return LogFile(
        id=r.id,
        owner_id=r.owner_id,
        filename=r.filename,
        checksum=r.checksum,
        size_bytes=r.size_bytes,
        status=LogFileStatus(r.status),
        lines_processed=r.lines_processed,
        lines_rejected=r.lines_rejected,
        uploaded_at=r.uploaded_at,
        processed_at=r.processed_at,
        error=r.error,
        stored_path=r.stored_path,
    )


def _rule(r: RuleRow) -> Rule:
    cond = RuleCondition(RuleKind(r.kind), r.threshold, r.window_s, r.slow_ms)
    return Rule(
        r.id,
        r.owner_id,
        r.name,
        cond,
        r.is_active,
        tuple(t.name for t in r.tags),
        r.created_at,
    )


def _incident(r: IncidentRow) -> Incident:
    return Incident(
        id=r.id,
        rule_id=r.rule_id,
        logfile_id=r.logfile_id,
        window_start=r.window_start,
        window_end=r.window_end,
        key=r.key,
        hits=r.hits,
        status=IncidentStatus(r.status),
        opened_at=r.opened_at,
        closed_at=r.closed_at,
        close_reason=r.close_reason,
        closed_by=r.closed_by,
    )


def _entry(r: RequestRow) -> RequestEntry:
    return RequestEntry(
        r.id,
        r.logfile_id,
        r.ts,
        r.ip,
        r.method,
        r.path,
        r.status,
        r.size_bytes,
        r.duration_ms,
    )


def _owned_files(owner_id: int) -> Select[Any]:
    return select(LogFileRow.id).where(LogFileRow.owner_id == owner_id)


# --- репозиторії
# -------------------------------------------------------------------------


class SqlUserRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, user_id: int) -> User | None:
        row = self._s.get(UserRow, user_id)
        return _user(row) if row else None

    def get_by_email(self, email: str) -> User | None:
        row = self._s.scalar(select(UserRow).where(UserRow.email == email))
        return _user(row) if row else None

    def add(self, email: str, password_hash: str, role: Role) -> User:
        row = UserRow(
            email=email,
            password_hash=password_hash,
            role=role.value,
            created_at=_now(),
        )
        self._s.add(row)
        _flush(self._s)
        return _user(row)


class SqlTagRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def list_all(self) -> list[Tag]:
        rows = self._s.scalars(select(TagRow).order_by(TagRow.name))
        return [Tag(r.id, r.name, r.description) for r in rows]

    def get(self, tag_id: int) -> Tag | None:
        r = self._s.get(TagRow, tag_id)
        return Tag(r.id, r.name, r.description) if r else None

    def get_by_names(self, names: Sequence[str]) -> list[Tag]:
        if not names:
            return []
        rows = self._s.scalars(select(TagRow).where(TagRow.name.in_(names)))
        return [Tag(r.id, r.name, r.description) for r in rows]

    def add(self, name: str, description: str) -> Tag:
        row = TagRow(name=name, description=description)
        self._s.add(row)
        _flush(self._s)
        return Tag(row.id, row.name, row.description)

    def delete(self, tag_id: int) -> None:
        self._s.execute(delete(TagRow).where(TagRow.id == tag_id))


class SqlLogFileRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, logfile_id: int) -> LogFile | None:
        row = self._s.get(LogFileRow, logfile_id, populate_existing=True)
        return _logfile(row) if row else None

    def get_by_checksum(self, owner_id: int, checksum: str) -> LogFile | None:
        row = self._s.scalar(
            select(LogFileRow).where(
                LogFileRow.owner_id == owner_id,
                LogFileRow.checksum == checksum,
            )
        )
        return _logfile(row) if row else None

    def add(
        self,
        owner_id: int,
        filename: str,
        checksum: str,
        size_bytes: int,
        stored_path: str,
    ) -> LogFile:
        row = LogFileRow(
            owner_id=owner_id,
            filename=filename,
            checksum=checksum,
            size_bytes=size_bytes,
            stored_path=stored_path,
            status=LogFileStatus.PENDING.value,
            lines_processed=0,
            lines_rejected=0,
            uploaded_at=_now(),
        )
        self._s.add(row)
        _flush(self._s)
        return _logfile(row)

    def list_page(
        self, owner_id: int | None, page: int, page_size: int
    ) -> Page[LogFile]:
        stmt = select(LogFileRow).order_by(
            LogFileRow.uploaded_at.desc(), LogFileRow.id.desc()
        )
        if owner_id is not None:
            stmt = stmt.where(LogFileRow.owner_id == owner_id)
        rows, total = _paginate(self._s, stmt, page, page_size)
        return Page([_logfile(r) for r in rows], total, page, page_size)

    def set_status(
        self,
        logfile_id: int,
        status: LogFileStatus,
        *,
        error: str | None = None,
        processed_at: datetime | None = None,
    ) -> None:
        values: dict[str, Any] = {"status": status.value, "error": error}
        if processed_at is not None:
            values["processed_at"] = processed_at
        self._s.execute(
            update(LogFileRow)
            .where(LogFileRow.id == logfile_id)
            .values(**values)
        )

    def advance(
        self, logfile_id: int, lines_processed: int, lines_rejected: int
    ) -> None:
        self._s.execute(
            update(LogFileRow)
            .where(LogFileRow.id == logfile_id)
            .values(
                lines_processed=lines_processed, lines_rejected=lines_rejected
            )
        )

    def save_snapshot(self, logfile_id: int, snapshot: ReportSnapshot) -> None:
        payload = {
            "v": 1,
            "status_codes": [
                [s.status, s.count] for s in snapshot.status_codes
            ],
            "slowest_paths": [
                [p.path, p.requests, p.avg_ms, p.max_ms]
                for p in snapshot.slowest_paths
            ],
            "peak_minutes": [
                [m.minute.isoformat(), m.requests]
                for m in snapshot.peak_minutes
            ],
        }
        self._s.execute(
            update(LogFileRow)
            .where(LogFileRow.id == logfile_id)
            .values(report_json=json.dumps(payload))
        )

    def get_snapshot(self, logfile_id: int) -> ReportSnapshot | None:
        raw = self._s.scalar(
            select(LogFileRow.report_json).where(LogFileRow.id == logfile_id)
        )
        if raw is None:
            return None
        data = json.loads(raw)
        return ReportSnapshot(
            status_codes=[StatusCount(s, c) for s, c in data["status_codes"]],
            slowest_paths=[PathStat(*row) for row in data["slowest_paths"]],
            peak_minutes=[
                MinuteLoad(datetime.fromisoformat(m), c)
                for m, c in data["peak_minutes"]
            ],
        )

    def delete(self, logfile_id: int) -> None:
        self._s.execute(delete(LogFileRow).where(LogFileRow.id == logfile_id))


class SqlRequestRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def add_many(self, logfile_id: int, records: Sequence[LogRecord]) -> None:
        rows = [
            {
                "logfile_id": logfile_id,
                "ts": r.ts,
                "ip": r.ip,
                "method": r.method,
                "path": r.path,
                "status": r.status,
                "size_bytes": r.size_bytes,
                "duration_ms": r.duration_ms,
                "user_agent": r.user_agent,
            }
            for r in records
        ]
        self._s.execute(insert(RequestRow), rows)

    def stream(self, logfile_id: int) -> Iterator[RequestEntry]:
        stmt = (
            select(RequestRow)
            .where(RequestRow.logfile_id == logfile_id)
            .order_by(RequestRow.ts, RequestRow.id)
            .execution_options(yield_per=STREAM_CHUNK)
        )
        for row in self._s.scalars(stmt):
            yield _entry(row)

    def search(
        self, flt: RequestFilter, page: int, page_size: int
    ) -> Page[RequestEntry]:
        conds: list[ColumnElement[bool]] = []
        if flt.logfile_id is not None:
            conds.append(RequestRow.logfile_id == flt.logfile_id)
        if flt.owner_id is not None:
            conds.append(RequestRow.logfile_id.in_(_owned_files(flt.owner_id)))
        if flt.status is not None:
            conds.append(RequestRow.status == flt.status)
        if flt.status_class is not None:
            low = flt.status_class * 100
            conds.append(RequestRow.status.between(low, low + 99))
        if flt.path:
            conds.append(RequestRow.path.startswith(flt.path, autoescape=True))
        if flt.ip:
            conds.append(RequestRow.ip == flt.ip)
        if flt.ts_from is not None:
            conds.append(RequestRow.ts >= flt.ts_from)
        if flt.ts_to is not None:
            conds.append(RequestRow.ts < flt.ts_to)
        stmt = (
            select(RequestRow)
            .where(*conds)
            .order_by(RequestRow.ts, RequestRow.id)
        )
        rows, total = _paginate(self._s, stmt, page, page_size)
        return Page([_entry(r) for r in rows], total, page, page_size)


class SqlRuleRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def add(
        self,
        owner_id: int,
        name: str,
        condition: RuleCondition,
        tag_ids: Sequence[int],
    ) -> Rule:
        row = RuleRow(
            owner_id=owner_id,
            name=name,
            kind=condition.kind.value,
            threshold=condition.threshold,
            window_s=condition.window_s,
            slow_ms=condition.slow_ms,
            is_active=True,
            created_at=_now(),
        )
        row.tags = self._tags(tag_ids)
        self._s.add(row)
        _flush(self._s)
        return _rule(row)

    def _tags(self, tag_ids: Sequence[int]) -> list[TagRow]:
        if not tag_ids:
            return []
        stmt = (
            select(TagRow).where(TagRow.id.in_(tag_ids)).order_by(TagRow.name)
        )
        return list(self._s.scalars(stmt))

    def get(self, rule_id: int) -> Rule | None:
        row = self._s.get(RuleRow, rule_id)
        return _rule(row) if row else None

    def get_by_name(self, owner_id: int, name: str) -> Rule | None:
        row = self._s.scalar(
            select(RuleRow).where(
                RuleRow.owner_id == owner_id, RuleRow.name == name
            )
        )
        return _rule(row) if row else None

    def list_page(
        self, owner_id: int | None, page: int, page_size: int
    ) -> Page[Rule]:
        stmt = select(RuleRow).order_by(RuleRow.id)
        if owner_id is not None:
            stmt = stmt.where(RuleRow.owner_id == owner_id)
        rows, total = _paginate(self._s, stmt, page, page_size)
        return Page([_rule(r) for r in rows], total, page, page_size)

    def active_for_owner(self, owner_id: int) -> list[Rule]:
        rows = self._s.scalars(
            select(RuleRow).where(
                RuleRow.owner_id == owner_id, RuleRow.is_active.is_(True)
            )
        )
        return [_rule(r) for r in rows]

    def update(
        self,
        rule_id: int,
        *,
        is_active: bool | None,
        tag_ids: Sequence[int] | None,
    ) -> Rule:
        row = self._s.get(RuleRow, rule_id)
        if row is None:
            raise NotFoundError(f"правило {rule_id} не знайдено")
        if is_active is not None:
            row.is_active = is_active
        if tag_ids is not None:
            row.tags = self._tags(tag_ids)
        _flush(self._s)
        return _rule(row)

    def delete(self, rule_id: int) -> None:
        self._s.execute(delete(RuleRow).where(RuleRow.id == rule_id))


class SqlIncidentRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def add_if_absent(
        self, logfile_id: int, detection: Detection, opened_at: datetime
    ) -> bool:
        """INSERT ... ON CONFLICT DO NOTHING RETURNING id за унікальним ключем
        вікна.

        Повертає True, лише якщо рядок справді вставлено (RETURNING дає id).
        """
        values = {
            "rule_id": detection.rule_id,
            "logfile_id": logfile_id,
            "window_start": detection.window_start,
            "window_end": detection.window_end,
            "key": detection.key,
            "hits": detection.hits,
            "status": IncidentStatus.OPEN.value,
            "opened_at": opened_at,
        }
        keys = ["rule_id", "logfile_id", "window_start", "key"]
        dialect = (
            postgresql
            if self._s.get_bind().dialect.name == "postgresql"
            else sqlite
        )
        stmt = (
            dialect.insert(INCIDENTS)
            .values(values)
            .on_conflict_do_nothing(index_elements=keys)
            .returning(INCIDENTS.c.id)
        )
        return self._s.execute(stmt).first() is not None

    def get(self, incident_id: int) -> Incident | None:
        row = self._s.get(IncidentRow, incident_id, populate_existing=True)
        return _incident(row) if row else None

    def get_owner_id(self, incident_id: int) -> int | None:
        return self._s.scalar(
            select(RuleRow.owner_id)
            .join(IncidentRow, IncidentRow.rule_id == RuleRow.id)
            .where(IncidentRow.id == incident_id)
        )

    def list_page(
        self, flt: IncidentFilter, page: int, page_size: int
    ) -> Page[Incident]:
        stmt = select(IncidentRow).order_by(
            IncidentRow.window_start.desc(), IncidentRow.id.desc()
        )
        if flt.owner_id is not None:
            stmt = stmt.join(RuleRow, RuleRow.id == IncidentRow.rule_id).where(
                RuleRow.owner_id == flt.owner_id
            )
        if flt.status is not None:
            stmt = stmt.where(IncidentRow.status == flt.status.value)
        if flt.rule_id is not None:
            stmt = stmt.where(IncidentRow.rule_id == flt.rule_id)
        if flt.logfile_id is not None:
            stmt = stmt.where(IncidentRow.logfile_id == flt.logfile_id)
        rows, total = _paginate(self._s, stmt, page, page_size)
        return Page([_incident(r) for r in rows], total, page, page_size)

    def close_if_open(self, incident: Incident) -> bool:
        """Умовне оновлення (compare-and-set): лише зі стану open."""
        result = self._s.execute(
            update(IncidentRow)
            .where(
                IncidentRow.id == incident.id,
                IncidentRow.status == IncidentStatus.OPEN.value,
            )
            .values(
                status=IncidentStatus.CLOSED.value,
                closed_at=incident.closed_at,
                close_reason=incident.close_reason,
                closed_by=incident.closed_by,
            )
        )
        return cast(CursorResult[Any], result).rowcount == 1

    def count_by_status(self, logfile_id: int) -> dict[IncidentStatus, int]:
        rows = self._s.execute(
            select(IncidentRow.status, func.count())
            .where(IncidentRow.logfile_id == logfile_id)
            .group_by(IncidentRow.status)
        )
        return {IncidentStatus(status): count for status, count in rows}


class SqlStatsRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def _where(self, scope: StatsScope) -> list[ColumnElement[bool]]:
        conds: list[ColumnElement[bool]] = []
        if scope.logfile_id is not None:
            conds.append(RequestRow.logfile_id == scope.logfile_id)
        if scope.owner_id is not None:
            conds.append(
                RequestRow.logfile_id.in_(_owned_files(scope.owner_id))
            )
        if scope.ts_from is not None:
            conds.append(RequestRow.ts >= scope.ts_from)
        if scope.ts_to is not None:
            conds.append(RequestRow.ts < scope.ts_to)
        return conds

    def status_codes(self, scope: StatsScope) -> list[StatusCount]:
        """Розподіл кодів станів — один запит GROUP BY до бази."""
        rows = self._s.execute(
            select(RequestRow.status, func.count())
            .where(*self._where(scope))
            .group_by(RequestRow.status)
            .order_by(RequestRow.status)
        )
        return [StatusCount(status, count) for status, count in rows]

    def top_paths(
        self,
        scope: StatsScope,
        order_by: Literal["count", "avg_ms"],
        limit: int,
        min_requests: int,
    ) -> list[PathStat]:
        cnt = func.count().label("cnt")
        avg = func.avg(RequestRow.duration_ms).label("avg_ms")
        mx = func.max(RequestRow.duration_ms).label("max_ms")
        stmt = (
            select(RequestRow.path, cnt, avg, mx)
            .where(*self._where(scope))
            .group_by(RequestRow.path)
            .having(func.count() >= min_requests)
        )
        if order_by == "count":
            stmt = stmt.order_by(cnt.desc(), RequestRow.path)
        else:
            stmt = stmt.where(RequestRow.duration_ms.is_not(None)).order_by(
                avg.desc(), RequestRow.path
            )
        rows = self._s.execute(stmt.limit(limit))
        return [
            PathStat(
                path,
                count,
                None if a is None else round(float(a), 2),
                None if m is None else float(m),
            )
            for path, count, a, m in rows
        ]

    def _minute(self) -> ColumnElement[Any]:
        if self._s.get_bind().dialect.name == "postgresql":
            return func.date_trunc("minute", RequestRow.ts)
        return func.strftime("%Y-%m-%d %H:%M:00", RequestRow.ts)

    @staticmethod
    def _to_dt(value: datetime | str) -> datetime:
        if isinstance(value, str):
            return datetime.fromisoformat(value).replace(tzinfo=UTC)
        return (
            value.astimezone(UTC)
            if value.tzinfo
            else value.replace(tzinfo=UTC)
        )

    def load_per_minute(self, scope: StatsScope) -> list[MinuteLoad]:
        minute = self._minute().label("minute")
        rows = self._s.execute(
            select(minute, func.count())
            .where(*self._where(scope))
            .group_by(minute)
            .order_by(minute)
        )
        return [MinuteLoad(self._to_dt(m), c) for m, c in rows]

    def peak_minutes(self, scope: StatsScope, limit: int) -> list[MinuteLoad]:
        minute = self._minute().label("minute")
        cnt = func.count().label("cnt")
        rows = self._s.execute(
            select(minute, cnt)
            .where(*self._where(scope))
            .group_by(minute)
            .order_by(cnt.desc(), minute)
            .limit(limit)
        )
        return [MinuteLoad(self._to_dt(m), c) for m, c in rows]


def _flush(session: Session) -> None:
    """Порушення унікальності перетворюється на доменний конфлікт без втрати
    причини.
    """
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError("порушено обмеження унікальності") from exc
