from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from loganalyzer.api.deps import ContainerDep, CurrentUser, PageParams, utc
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import PageOut, RequestOut, page_of
from loganalyzer.services.ports import RequestFilter

router = APIRouter(prefix="/api/v1/requests", tags=["requests"])


@router.get(
    "",
    response_model=PageOut[RequestOut],
    responses=responses(401, 404, 422),
    summary="Перегляд запитів із фільтрами",
)
def search_requests(
    user: CurrentUser,
    c: ContainerDep,
    p: PageParams,
    logfile_id: int | None = None,
    status: Annotated[int | None, Query(ge=100, le=599)] = None,
    status_class: Annotated[
        int | None, Query(ge=1, le=5, description="5 -> 5xx")
    ] = None,
    path: Annotated[
        str | None, Query(max_length=2048, description="Префікс шляху")
    ] = None,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    ts_from: Annotated[datetime | None, Query(alias="from")] = None,
    ts_to: Annotated[datetime | None, Query(alias="to")] = None,
) -> PageOut[RequestOut]:
    """Перегляд запитів; фільтрація й пагінація виконуються в БД."""
    flt = RequestFilter(
        logfile_id=logfile_id,
        status=status,
        status_class=status_class,
        path=path,
        ip=ip,
        ts_from=utc(ts_from),
        ts_to=utc(ts_to),
    )
    return page_of(
        c.reports.search_requests(user, flt, p.page, p.page_size),
        RequestOut.of,
    )
