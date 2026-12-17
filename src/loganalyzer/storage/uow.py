"""Unit of Work: межа транзакції для одного сценарію використання."""

from __future__ import annotations

from types import TracebackType
from typing import Self

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from loganalyzer.domain.errors import ConflictError
from loganalyzer.storage.repositories import (
    SqlIncidentRepository,
    SqlLogFileRepository,
    SqlRequestRepository,
    SqlRuleRepository,
    SqlStatsRepository,
    SqlTagRepository,
    SqlUserRepository,
)


class SqlAlchemyUnitOfWork:
    session: Session
    users: SqlUserRepository
    tags: SqlTagRepository
    logfiles: SqlLogFileRepository
    requests: SqlRequestRepository
    rules: SqlRuleRepository
    incidents: SqlIncidentRepository
    stats: SqlStatsRepository

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._factory = session_factory

    def __enter__(self) -> Self:
        self.session = self._factory()
        self.users = SqlUserRepository(self.session)
        self.tags = SqlTagRepository(self.session)
        self.logfiles = SqlLogFileRepository(self.session)
        self.requests = SqlRequestRepository(self.session)
        self.rules = SqlRuleRepository(self.session)
        self.incidents = SqlIncidentRepository(self.session)
        self.stats = SqlStatsRepository(self.session)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        # Усе, що не зафіксовано явно, відкочується.
        self.session.rollback()
        self.session.close()

    def commit(self) -> None:
        try:
            self.session.commit()
        except IntegrityError as exc:
            self.session.rollback()
            raise ConflictError("порушено обмеження цілісності даних") from exc

    def rollback(self) -> None:
        self.session.rollback()
