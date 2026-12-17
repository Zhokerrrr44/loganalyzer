"""Залежності FastAPI: контейнер, поточний користувач, пагінація."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Query, Request
from fastapi.security import OAuth2PasswordBearer

from loganalyzer.bootstrap import Container
from loganalyzer.domain.errors import AuthenticationError
from loganalyzer.domain.models import User

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ContainerDep = Annotated[Container, Depends(get_container)]


def current_user(
    container: ContainerDep, token: Annotated[str | None, Depends(oauth2)]
) -> User:
    if not token:
        raise AuthenticationError("відсутній токен доступу")
    return container.auth.resolve(token)


CurrentUser = Annotated[User, Depends(current_user)]


@dataclass(frozen=True, slots=True)
class Pagination:
    page: int
    page_size: int


def pagination(
    page: Annotated[int, Query(ge=1, description="Номер сторінки, з 1")] = 1,
    page_size: Annotated[
        int, Query(ge=1, le=200, description="Записів на сторінці")
    ] = 50,
) -> Pagination:
    return Pagination(page, page_size)


PageParams = Annotated[Pagination, Depends(pagination)]


def utc(value: datetime | None) -> datetime | None:
    """Час без зони трактується як UTC."""
    if value is None:
        return None
    return (
        value.replace(tzinfo=UTC)
        if value.tzinfo is None
        else value.astimezone(UTC)
    )
