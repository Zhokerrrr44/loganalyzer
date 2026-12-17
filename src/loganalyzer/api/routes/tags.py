from fastapi import APIRouter, status

from loganalyzer.api.deps import ContainerDep, CurrentUser
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import TagOut
from loganalyzer.services.schemas import TagCreate

router = APIRouter(prefix="/api/v1/tags", tags=["tags"])


@router.get(
    "",
    response_model=list[TagOut],
    responses=responses(401),
    summary="Довідник тегів",
)
def list_tags(_user: CurrentUser, c: ContainerDep) -> list[TagOut]:
    """Довідник тегів (доступний усім автентифікованим користувачам)."""
    return [TagOut.of(t) for t in c.tags.list_all()]


@router.post(
    "",
    response_model=TagOut,
    status_code=status.HTTP_201_CREATED,
    responses=responses(401, 403, 409, 422),
    summary="Додавання тегу (адміністратор)",
)
def create_tag(body: TagCreate, user: CurrentUser, c: ContainerDep) -> TagOut:
    """Додавання тегу — лише адміністратор."""
    return TagOut.of(c.tags.create(user, body))


@router.delete(
    "/{tag_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=responses(401, 403, 422),
    summary="Видалення тегу (адміністратор)",
)
def delete_tag(tag_id: int, user: CurrentUser, c: ContainerDep) -> None:
    c.tags.delete(user, tag_id)
