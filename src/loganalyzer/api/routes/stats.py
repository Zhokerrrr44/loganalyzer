from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from loganalyzer.api.deps import ContainerDep, CurrentUser, utc
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import (
    LoadOut,
    MinuteLoadOut,
    PathStatOut,
    StatusCountOut,
)

router = APIRouter(prefix="/api/v1/stats", tags=["stats"])

From = Annotated[datetime | None, Query(alias="from")]
To = Annotated[datetime | None, Query(alias="to")]


@router.get(
    "/status-codes",
    response_model=list[StatusCountOut],
    responses=responses(401, 404, 422),
    summary="Розподіл кодів станів",
)
def status_codes(
    user: CurrentUser,
    c: ContainerDep,
    logfile_id: int | None = None,
    ts_from: From = None,
    ts_to: To = None,
) -> list[StatusCountOut]:
    """Розподіл кодів станів за період (один GROUP BY-запит до БД)."""
    rows = c.reports.status_codes(user, logfile_id, utc(ts_from), utc(ts_to))
    return [StatusCountOut.of(r) for r in rows]


@router.get(
    "/top-paths",
    response_model=list[PathStatOut],
    responses=responses(401, 404, 422),
    summary="Топ шляхів",
)
def top_paths(
    user: CurrentUser,
    c: ContainerDep,
    by: Literal["count", "avg_ms"] = "count",
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
    min_requests: Annotated[int, Query(ge=1)] = 5,
    logfile_id: int | None = None,
    ts_from: From = None,
    ts_to: To = None,
) -> list[PathStatOut]:
    """Топ шляхів за кількістю запитів або за середньою тривалістю."""
    rows = c.reports.top_paths(
        user,
        by=by,
        limit=limit,
        min_requests=min_requests,
        logfile_id=logfile_id,
        ts_from=utc(ts_from),
        ts_to=utc(ts_to),
    )
    return [PathStatOut.of(r) for r in rows]


@router.get(
    "/load",
    response_model=LoadOut,
    responses=responses(401, 404, 422),
    summary="Навантаження по хвилинах",
)
def load(
    user: CurrentUser,
    c: ContainerDep,
    logfile_id: int | None = None,
    ts_from: From = None,
    ts_to: To = None,
) -> LoadOut:
    """Навантаження по хвилинах із визначенням пікової хвилини."""
    series, peak = c.reports.load(user, logfile_id, utc(ts_from), utc(ts_to))
    avg = sum(m.requests for m in series) / len(series) if series else 0.0
    return LoadOut(
        series=[MinuteLoadOut.of(m) for m in series],
        peak=MinuteLoadOut.of(peak) if peak else None,
        avg_per_minute=round(avg, 2),
    )
