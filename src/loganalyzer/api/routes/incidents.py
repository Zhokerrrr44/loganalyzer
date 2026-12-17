from fastapi import APIRouter

from loganalyzer.api.deps import ContainerDep, CurrentUser, PageParams
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import IncidentOut, PageOut, page_of
from loganalyzer.domain.models import IncidentStatus
from loganalyzer.services.schemas import IncidentClose

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


@router.get(
    "",
    response_model=PageOut[IncidentOut],
    responses=responses(401, 422),
    summary="Журнал інцидентів",
)
def list_incidents(
    user: CurrentUser,
    c: ContainerDep,
    p: PageParams,
    status: IncidentStatus | None = None,
    rule_id: int | None = None,
    logfile_id: int | None = None,
) -> PageOut[IncidentOut]:
    """Журнал інцидентів зі статусами «відкритий» і «закритий»."""
    page = c.incidents.list_page(
        user,
        status=status,
        rule_id=rule_id,
        logfile_id=logfile_id,
        page=p.page,
        page_size=p.page_size,
    )
    return page_of(page, IncidentOut.of)


@router.get(
    "/{incident_id}",
    response_model=IncidentOut,
    responses=responses(401, 404),
    summary="Інцидент за ідентифікатором",
)
def get_incident(
    incident_id: int, user: CurrentUser, c: ContainerDep
) -> IncidentOut:
    return IncidentOut.of(c.incidents.get(user, incident_id))


@router.post(
    "/{incident_id}/close",
    response_model=IncidentOut,
    responses=responses(401, 404, 409, 422),
    summary="Закриття інциденту з причиною",
)
def close_incident(
    incident_id: int, body: IncidentClose, user: CurrentUser, c: ContainerDep
) -> IncidentOut:
    """Ключова операція. Повтор із тією самою причиною — 200 без змін;
    закритий інцидент з іншою причиною — 409."""
    incident, _changed = c.incidents.close(user, incident_id, body.reason)
    return IncidentOut.of(incident)
