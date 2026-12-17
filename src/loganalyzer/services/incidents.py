"""Журнал інцидентів і ключова операція — закриття інциденту."""

from __future__ import annotations

import logging

from loganalyzer.domain.errors import NotFoundError
from loganalyzer.domain.models import Incident, IncidentStatus, Page, User
from loganalyzer.services.access import ensure_owner, scope_owner
from loganalyzer.services.ports import (
    Clock,
    IncidentFilter,
    UnitOfWork,
    UnitOfWorkFactory,
)

log = logging.getLogger(__name__)


class IncidentService:
    def __init__(self, uow: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    def list_page(
        self,
        actor: User,
        *,
        status: IncidentStatus | None,
        rule_id: int | None,
        logfile_id: int | None,
        page: int,
        page_size: int,
    ) -> Page[Incident]:
        flt = IncidentFilter(
            owner_id=scope_owner(actor),
            status=status,
            rule_id=rule_id,
            logfile_id=logfile_id,
        )
        with self._uow() as uow:
            return uow.incidents.list_page(flt, page, page_size)

    def get(self, actor: User, incident_id: int) -> Incident:
        with self._uow() as uow:
            return self._load(uow, actor, incident_id)

    def close(
        self, actor: User, incident_id: int, reason: str
    ) -> tuple[Incident, bool]:
        """Закриває інцидент (стан open -> closed) із причиною та часом.

        Оновлення умовне (``WHERE status = 'open'``): з двох одночасних запитів
        стан змінює лише один; другий отримує ідемпотентну відповідь або
        конфлікт.
        """
        now = self._clock.now()
        with self._uow() as uow:
            incident = self._load(uow, actor, incident_id)
            if not incident.close(reason, now, actor.id):
                return incident, False
            if uow.incidents.close_if_open(incident):
                uow.commit()
                log.info("incident closed", extra={"incident_id": incident_id})
                return incident, True
            uow.rollback()
            # Інцидент закрили паралельно: перечитуємо й застосовуємо ті самі
            # правила.
            fresh = self._load(uow, actor, incident_id)
            fresh.close(reason, now, actor.id)
            return fresh, False

    @staticmethod
    def _load(uow: UnitOfWork, actor: User, incident_id: int) -> Incident:
        incident = uow.incidents.get(incident_id)
        if incident is None:
            raise NotFoundError(f"інцидент {incident_id} не знайдено")
        ensure_owner(
            actor,
            uow.incidents.get_owner_id(incident_id),
            "інцидент",
            incident_id,
        )
        return incident
