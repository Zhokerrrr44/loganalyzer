from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.security import OAuth2PasswordRequestForm

from loganalyzer.api.deps import ContainerDep, CurrentUser
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import TokenOut, UserOut
from loganalyzer.services.schemas import UserRegister

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    response_model=UserOut,
    responses=responses(409, 422),
    summary="Реєстрація користувача",
)
def register(body: UserRegister, c: ContainerDep) -> UserOut:
    return UserOut.of(c.auth.register(body.email, body.password))


@router.post(
    "/token",
    response_model=TokenOut,
    responses=responses(401, 422),
    summary="Отримання токена доступу (OAuth2 password flow)",
)
def token(
    form: Annotated[OAuth2PasswordRequestForm, Depends()], c: ContainerDep
) -> TokenOut:
    return TokenOut(access_token=c.auth.login(form.username, form.password))


@router.get(
    "/me",
    response_model=UserOut,
    responses=responses(401),
    summary="Поточний користувач",
)
def me(user: CurrentUser) -> UserOut:
    return UserOut.of(user)
