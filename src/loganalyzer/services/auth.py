"""Реєстрація, автентифікація та створення облікових записів."""

from __future__ import annotations

from loganalyzer.domain.errors import AuthenticationError, ConflictError
from loganalyzer.domain.models import Role, User
from loganalyzer.services.ports import (
    PasswordHasher,
    TokenCodec,
    UnitOfWorkFactory,
)


class AuthService:
    def __init__(
        self,
        uow: UnitOfWorkFactory,
        hasher: PasswordHasher,
        tokens: TokenCodec,
    ) -> None:
        self._uow = uow
        self._hasher = hasher
        self._tokens = tokens

    def register(
        self, email: str, password: str, role: Role = Role.USER
    ) -> User:
        email = email.lower()
        with self._uow() as uow:
            if uow.users.get_by_email(email) is not None:
                raise ConflictError("користувач з такою адресою вже існує")
            user = uow.users.add(email, self._hasher.hash(password), role)
            uow.commit()
            return user

    def ensure_user(self, email: str, password: str, role: Role) -> User:
        """Ідемпотентне створення облікового запису (для seed і CLI)."""
        with self._uow() as uow:
            existing = uow.users.get_by_email(email.lower())
        return (
            existing
            if existing is not None
            else self.register(email, password, role)
        )

    def login(self, email: str, password: str) -> str:
        with self._uow() as uow:
            user = uow.users.get_by_email(email.lower())
        # Однакова відповідь для невідомої адреси та хибного пароля.
        if user is None or not self._hasher.verify(
            password, user.password_hash
        ):
            raise AuthenticationError("невірна адреса або пароль")
        return self._tokens.issue(user.id)

    def resolve(self, token: str) -> User:
        user_id = self._tokens.decode(token)
        with self._uow() as uow:
            user = uow.users.get(user_id)
        if user is None:
            raise AuthenticationError("користувача не знайдено")
        return user

    def get_by_email(self, email: str) -> User:
        with self._uow() as uow:
            user = uow.users.get_by_email(email.lower())
        if user is None:
            raise AuthenticationError(f"користувача {email} не знайдено")
        return user
