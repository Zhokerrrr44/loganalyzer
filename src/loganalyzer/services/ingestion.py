"""Сценарії завантаження та обробки файлів журналу."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import batched
from pathlib import Path

from loganalyzer.domain.detection import WindowDetector
from loganalyzer.domain.errors import ConflictError, NotFoundError
from loganalyzer.domain.models import (
    Detection,
    LogFile,
    LogFileStatus,
    LogRecord,
    Page,
    User,
)
from loganalyzer.domain.parser import ParseStats, parse_stream
from loganalyzer.services.access import ensure_owner, scope_owner
from loganalyzer.services.ports import (
    Clock,
    LogStorage,
    StatsScope,
    StoredFile,
    UnitOfWorkFactory,
)
from loganalyzer.services.reports import build_snapshot

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ProcessResult:
    logfile: LogFile
    incidents_created: int
    elapsed_s: float


class IngestionService:
    def __init__(
        self,
        uow: UnitOfWorkFactory,
        storage: LogStorage,
        clock: Clock,
        batch_size: int = 5000,
    ) -> None:
        self._uow = uow
        self._storage = storage
        self._clock = clock
        self._batch = batch_size

    def register(
        self, owner: User, stored: StoredFile, filename: str
    ) -> tuple[LogFile, bool]:
        """Реєструє файл. Той самий вміст (за SHA-256) повторно не
        реєструється.
        """
        with self._uow() as uow:
            existing = uow.logfiles.get_by_checksum(owner.id, stored.checksum)
            if existing is not None:
                if Path(existing.stored_path) != stored.path:
                    self._storage.delete(stored.path)
                log.info(
                    "duplicate logfile", extra={"logfile_id": existing.id}
                )
                return existing, False
            lf = uow.logfiles.add(
                owner.id,
                filename,
                stored.checksum,
                stored.size_bytes,
                str(stored.path),
            )
            uow.commit()
            log.info(
                "logfile registered",
                extra={"logfile_id": lf.id, "bytes": lf.size_bytes},
            )
            return lf, True

    def process(self, logfile_id: int) -> ProcessResult:
        """Порядково читає файл, зберігає запити й створює інциденти.

        Кожен пакет рядків фіксується однією транзакцією разом з інцидентами
        та позицією обробки, тож після збою обробка продовжується з місця
        зупинки.
        """
        started = time.perf_counter()
        with self._uow() as uow:
            lf = uow.logfiles.get(logfile_id)
            if lf is None:
                raise NotFoundError(f"файл {logfile_id} не знайдено")
            if lf.status is LogFileStatus.PROCESSED:
                return ProcessResult(lf, 0, 0.0)
            rules = uow.rules.active_for_owner(lf.owner_id)
            uow.logfiles.set_status(lf.id, LogFileStatus.PROCESSING)
            uow.commit()

        detector = WindowDetector((r.id, r.condition) for r in rules)
        stats = ParseStats(
            total=lf.lines_processed, rejected=lf.lines_rejected
        )
        created = 0
        try:
            with self._storage.read_lines(
                Path(lf.stored_path), skip=lf.lines_processed
            ) as lines:
                records = parse_stream(
                    lines, stats, start_line=lf.lines_processed
                )
                for batch in batched(records, self._batch):
                    detections = [
                        d for rec in batch for d in detector.feed(rec)
                    ]
                    created += self._commit_batch(
                        lf.id, batch, detections, stats, final=False
                    )
            created += self._commit_batch(
                lf.id, (), detector.flush(), stats, final=True
            )
        except Exception as exc:
            with self._uow() as uow:
                uow.logfiles.set_status(
                    lf.id, LogFileStatus.FAILED, error=type(exc).__name__
                )
                uow.commit()
            log.exception(
                "logfile processing failed", extra={"logfile_id": lf.id}
            )
            raise
        elapsed = time.perf_counter() - started
        with self._uow() as uow:
            done = uow.logfiles.get(lf.id)
        assert done is not None
        log.info(
            "logfile processed",
            extra={
                "logfile_id": lf.id,
                "lines": stats.total,
                "rejected": stats.rejected,
                "incidents": created,
                "elapsed_s": round(elapsed, 3),
            },
        )
        return ProcessResult(done, created, elapsed)

    def _commit_batch(
        self,
        logfile_id: int,
        batch: Sequence[LogRecord],
        detections: list[Detection],
        stats: ParseStats,
        *,
        final: bool,
    ) -> int:
        now = self._clock.now()
        with self._uow() as uow:
            if batch:
                uow.requests.add_many(logfile_id, batch)
            created = sum(
                uow.incidents.add_if_absent(logfile_id, d, now)
                for d in detections
            )
            uow.logfiles.advance(logfile_id, stats.total, stats.rejected)
            if final:
                uow.logfiles.set_status(
                    logfile_id, LogFileStatus.PROCESSED, processed_at=now
                )
                # Матеріалізація звіту в тій самій транзакції, що й статус.
                snap = build_snapshot(uow, StatsScope(logfile_id=logfile_id))
                uow.logfiles.save_snapshot(logfile_id, snap)
            uow.commit()
        return created

    def reanalyze(self, actor: User, logfile_id: int) -> int:
        """Повторно застосовує активні правила до збережених запитів файлу.

        Ідемпотентно: унікальний ключ (rule_id, logfile_id, window_start, key)
        не дозволяє створити дубль інциденту.
        """
        with self._uow() as uow:
            lf = uow.logfiles.get(logfile_id)
            ensure_owner(
                actor, lf.owner_id if lf else None, "файл", logfile_id
            )
            assert lf is not None
            if lf.status is not LogFileStatus.PROCESSED:
                raise ConflictError(
                    f"файл {logfile_id} ще не оброблено (стан {lf.status})"
                )
            rules = uow.rules.active_for_owner(lf.owner_id)
            detector = WindowDetector((r.id, r.condition) for r in rules)
            now = self._clock.now()
            created = 0
            for entry in uow.requests.stream(lf.id):
                for d in detector.feed(entry):
                    created += uow.incidents.add_if_absent(lf.id, d, now)
            for d in detector.flush():
                created += uow.incidents.add_if_absent(lf.id, d, now)
            uow.commit()
        log.info(
            "logfile reanalyzed",
            extra={"logfile_id": logfile_id, "incidents": created},
        )
        return created


class LogFileService:
    def __init__(self, uow: UnitOfWorkFactory, storage: LogStorage) -> None:
        self._uow = uow
        self._storage = storage

    def list_page(
        self, actor: User, page: int, page_size: int
    ) -> Page[LogFile]:
        with self._uow() as uow:
            return uow.logfiles.list_page(scope_owner(actor), page, page_size)

    def get(self, actor: User, logfile_id: int) -> LogFile:
        with self._uow() as uow:
            lf = uow.logfiles.get(logfile_id)
        ensure_owner(actor, lf.owner_id if lf else None, "файл", logfile_id)
        assert lf is not None
        return lf

    def delete(self, actor: User, logfile_id: int) -> None:
        lf = self.get(actor, logfile_id)
        with self._uow() as uow:
            uow.logfiles.delete(lf.id)
            uow.commit()
        self._storage.delete(Path(lf.stored_path))
