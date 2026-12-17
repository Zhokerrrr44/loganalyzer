"""Перевірка прав доступу до ресурсів."""

from loganalyzer.domain.errors import NotFoundError, PermissionDeniedError
from loganalyzer.domain.models import User


def ensure_owner(
    user: User, owner_id: int | None, what: str, obj_id: int
) -> None:
    """Чужий ресурс маскується під відсутній (404), щоб не підтверджувати його
    існування.
    """
    if owner_id is None or not user.can_access(owner_id):
        raise NotFoundError(f"{what} {obj_id} не знайдено")


def ensure_admin(user: User) -> None:
    if not user.is_admin:
        raise PermissionDeniedError("операція доступна лише адміністратору")


def scope_owner(user: User) -> int | None:
    """Фільтр за власником для запитів: адміністратор бачить усе."""
    return None if user.is_admin else user.id
