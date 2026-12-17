from fastapi import APIRouter, Response, status

from loganalyzer.api.deps import ContainerDep, CurrentUser, PageParams
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import PageOut, RuleOut, page_of
from loganalyzer.services.schemas import RuleCreate, RuleUpdate

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])


@router.post(
    "",
    response_model=RuleOut,
    status_code=status.HTTP_201_CREATED,
    responses=responses(
        401, 409, 422, ok_200="Правило з тим самим визначенням уже існує"
    ),
    summary="Створення правила виявлення",
)
def create_rule(
    body: RuleCreate, user: CurrentUser, c: ContainerDep, response: Response
) -> RuleOut:
    """Ідемпотентне створення: повтор того самого запиту повертає 200 і наявне
    правило;
    та сама назва з іншим визначенням — 409."""
    rule, created = c.rules.create(user, body)
    if created:
        response.headers["Location"] = f"/api/v1/rules/{rule.id}"
    else:
        response.status_code = status.HTTP_200_OK
    return RuleOut.of(rule)


@router.get(
    "",
    response_model=PageOut[RuleOut],
    responses=responses(401, 422),
    summary="Перелік правил",
)
def list_rules(
    user: CurrentUser, c: ContainerDep, p: PageParams
) -> PageOut[RuleOut]:
    return page_of(c.rules.list_page(user, p.page, p.page_size), RuleOut.of)


@router.get(
    "/{rule_id}",
    response_model=RuleOut,
    responses=responses(401, 404),
    summary="Правило за ідентифікатором",
)
def get_rule(rule_id: int, user: CurrentUser, c: ContainerDep) -> RuleOut:
    return RuleOut.of(c.rules.get(user, rule_id))


@router.patch(
    "/{rule_id}",
    response_model=RuleOut,
    responses=responses(401, 404, 422),
    summary="Зміна правила",
)
def update_rule(
    rule_id: int, body: RuleUpdate, user: CurrentUser, c: ContainerDep
) -> RuleOut:
    return RuleOut.of(c.rules.update(user, rule_id, body))


@router.delete(
    "/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=responses(401, 404),
    summary="Видалення правила",
)
def delete_rule(rule_id: int, user: CurrentUser, c: ContainerDep) -> None:
    c.rules.delete(user, rule_id)
