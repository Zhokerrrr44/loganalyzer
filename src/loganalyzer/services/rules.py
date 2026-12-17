"""Сценарії керування правилами виявлення та довідником тегів."""

from __future__ import annotations

import logging

from loganalyzer.domain.errors import ConflictError, InvalidInputError
from loganalyzer.domain.models import Page, Rule, Tag, User
from loganalyzer.services.access import ensure_admin, ensure_owner, scope_owner
from loganalyzer.services.ports import UnitOfWork, UnitOfWorkFactory
from loganalyzer.services.schemas import RuleCreate, RuleUpdate, TagCreate

log = logging.getLogger(__name__)


def _resolve_tags(uow: UnitOfWork, names: list[str]) -> list[int]:
    tags = uow.tags.get_by_names(names)
    missing = sorted(set(names) - {t.name for t in tags})
    if missing:
        raise InvalidInputError(f"невідомі теги: {', '.join(missing)}")
    return [t.id for t in tags]


class RuleService:
    def __init__(self, uow: UnitOfWorkFactory) -> None:
        self._uow = uow

    def create(self, actor: User, data: RuleCreate) -> tuple[Rule, bool]:
        """Створює правило. Повторний запит з тим самим визначенням повертає
        наявне правило (created=False); з іншим визначенням — конфлікт."""
        condition = data.to_condition()
        tags = tuple(data.tags)
        with self._uow() as uow:
            tag_ids = _resolve_tags(uow, data.tags)
            existing = uow.rules.get_by_name(actor.id, data.name)
            if existing is None:
                try:
                    rule = uow.rules.add(
                        actor.id, data.name, condition, tag_ids
                    )
                    uow.commit()
                except ConflictError:
                    # Паралельний запит встиг створити правило з тією самою
                    # назвою.
                    uow.rollback()
                    existing = uow.rules.get_by_name(actor.id, data.name)
                    if existing is None:
                        raise
                else:
                    log.info("rule created", extra={"rule_id": rule.id})
                    return rule, True
        if existing.same_definition(condition, tags):
            return existing, False
        raise ConflictError(
            f"правило «{data.name}» вже існує з іншим визначенням"
        )

    def list_page(self, actor: User, page: int, page_size: int) -> Page[Rule]:
        with self._uow() as uow:
            return uow.rules.list_page(scope_owner(actor), page, page_size)

    def get(self, actor: User, rule_id: int) -> Rule:
        with self._uow() as uow:
            rule = uow.rules.get(rule_id)
        ensure_owner(
            actor, rule.owner_id if rule else None, "правило", rule_id
        )
        assert rule is not None
        return rule

    def update(self, actor: User, rule_id: int, data: RuleUpdate) -> Rule:
        self.get(actor, rule_id)
        with self._uow() as uow:
            tag_ids = (
                None if data.tags is None else _resolve_tags(uow, data.tags)
            )
            rule = uow.rules.update(
                rule_id, is_active=data.is_active, tag_ids=tag_ids
            )
            uow.commit()
            return rule

    def delete(self, actor: User, rule_id: int) -> None:
        self.get(actor, rule_id)
        with self._uow() as uow:
            uow.rules.delete(rule_id)
            uow.commit()


class TagService:
    def __init__(self, uow: UnitOfWorkFactory) -> None:
        self._uow = uow

    def list_all(self) -> list[Tag]:
        with self._uow() as uow:
            return uow.tags.list_all()

    def create(self, actor: User, data: TagCreate) -> Tag:
        ensure_admin(actor)
        with self._uow() as uow:
            if uow.tags.get_by_names([data.name]):
                raise ConflictError(f"тег «{data.name}» вже існує")
            tag = uow.tags.add(data.name, data.description)
            uow.commit()
            return tag

    def ensure(self, name: str, description: str) -> Tag:
        with self._uow() as uow:
            found = uow.tags.get_by_names([name])
            if found:
                return found[0]
            tag = uow.tags.add(name, description)
            uow.commit()
            return tag

    def delete(self, actor: User, tag_id: int) -> None:
        ensure_admin(actor)
        with self._uow() as uow:
            if uow.tags.get(tag_id) is None:
                raise InvalidInputError(f"тег {tag_id} не існує")
            uow.tags.delete(tag_id)
            uow.commit()
