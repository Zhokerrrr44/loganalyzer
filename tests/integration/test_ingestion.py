"""Інтеграція сервісу завантаження зі сховищем: транзакції, ідемпотентність, відновлення."""

import gzip
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy import func, select, update

from loganalyzer.bootstrap import Container
from loganalyzer.domain.errors import ConflictError, NotFoundError
from loganalyzer.domain.models import (
    IncidentStatus,
    LogFileStatus,
    RuleKind,
    User,
)
from loganalyzer.services.schemas import ConditionIn, RuleCreate
from loganalyzer.storage.orm import IncidentRow, LogFileRow, RequestRow
from tests.helpers import at, incident_log, line, write


def _rule(c: Container, user: User, threshold: int = 20) -> None:
    c.rules.create(
        user,
        RuleCreate(
            name="5xx",
            condition=ConditionIn(
                kind=RuleKind.SERVER_ERRORS, threshold=threshold
            ),
            window=60,
        ),
    )


def _count(c: Container, model: type) -> int:
    with c.engine.connect() as conn:
        return conn.scalar(select(func.count()).select_from(model)) or 0


def _upload(c: Container, user: User, path: Path) -> int:
    lf, _ = c.ingestion.register(user, c.storage.import_path(path), path.name)
    return lf.id


def test_process_counts_lines_and_creates_one_incident(
    container: Container, alice: User, tmp_path: Path
) -> None:
    _rule(container, alice)
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    res = container.ingestion.process(lid)
    assert res.logfile.status is LogFileStatus.PROCESSED
    assert res.logfile.lines_processed == 232
    assert res.logfile.lines_rejected == 2
    assert (
        res.incidents_created == 1
    )  # 30 помилок 5xx за хвилину -> один інцидент
    assert _count(container, RequestRow) == 230
    page = container.incidents.list_page(
        alice,
        status=IncidentStatus.OPEN,
        rule_id=None,
        logfile_id=lid,
        page=1,
        page_size=10,
    )
    assert page.total == 1 and page.items[0].hits == 30


def test_same_file_twice_creates_no_duplicates(
    container: Container, alice: User, tmp_path: Path
) -> None:
    _rule(container, alice)
    path = write(tmp_path / "a.log", incident_log())
    lid = _upload(container, alice, path)
    container.ingestion.process(lid)
    lf2, created = container.ingestion.register(
        alice, container.storage.import_path(path), "copy"
    )
    assert created is False and lf2.id == lid
    assert (
        container.ingestion.process(lid).incidents_created == 0
    )  # уже оброблено
    assert container.ingestion.reanalyze(alice, lid) == 0  # повторний аналіз
    assert _count(container, IncidentRow) == 1
    assert _count(container, RequestRow) == 230


def test_reanalyze_applies_new_rule_once(
    container: Container, alice: User, tmp_path: Path
) -> None:
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    container.ingestion.process(lid)
    assert _count(container, IncidentRow) == 0
    _rule(container, alice)
    assert container.ingestion.reanalyze(alice, lid) == 1
    assert container.ingestion.reanalyze(alice, lid) == 0


def test_crash_mid_file_resumes_from_committed_position(
    container: Container,
    alice: User,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lines = [line(at(i), ip=f"10.0.0.{i % 9}") for i in range(1000)]
    lid = _upload(container, alice, write(tmp_path / "big.log", lines))
    original = container.storage.read_lines

    @contextmanager
    def failing(path: Path, skip: int = 0) -> Iterator[Iterator[str]]:
        with original(path, skip) as it:

            def gen() -> Iterator[str]:
                for n, raw in enumerate(it):
                    if n == 450:
                        raise OSError("disk read error")
                    yield raw

            yield gen()

    monkeypatch.setattr(container.storage, "read_lines", failing)
    with pytest.raises(OSError):
        container.ingestion.process(lid)
    lf = container.logfiles.get(alice, lid)
    assert lf.status is LogFileStatus.FAILED
    assert lf.lines_processed == 400  # зафіксовано 4 пакети по 100 рядків
    assert _count(container, RequestRow) == 400

    monkeypatch.setattr(container.storage, "read_lines", original)
    res = container.ingestion.process(lid)
    assert res.logfile.status is LogFileStatus.PROCESSED
    assert res.logfile.lines_processed == 1000
    assert (
        _count(container, RequestRow) == 1000
    )  # без дублів після відновлення


def test_gzip_file_is_supported(
    container: Container, alice: User, tmp_path: Path
) -> None:
    path = tmp_path / "access.log.1.gz"
    with gzip.open(path, "wt") as fh:
        fh.write("\n".join(line(at(i)) for i in range(50)) + "\n")
    lid = _upload(container, alice, path)
    assert container.ingestion.process(lid).logfile.lines_processed == 50


def test_other_user_cannot_reanalyze(
    container: Container, alice: User, bob: User, tmp_path: Path
) -> None:
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    container.ingestion.process(lid)
    with pytest.raises(NotFoundError):
        container.ingestion.reanalyze(bob, lid)


def test_reanalyze_requires_processed_file(
    container: Container, alice: User, tmp_path: Path
) -> None:
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    with pytest.raises(ConflictError):
        container.ingestion.reanalyze(alice, lid)


def test_report_snapshot_is_materialized(
    container: Container, alice: User, tmp_path: Path
) -> None:
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    container.ingestion.process(lid)
    with container.engine.connect() as conn:
        raw = conn.scalar(
            select(LogFileRow.report_json).where(LogFileRow.id == lid)
        )
    assert raw is not None  # знімок збережено разом зі статусом processed
    report = container.reports.file_report(alice, lid)
    assert {s.status: s.count for s in report.status_codes} == {
        200: 200,
        503: 30,
    }
    assert report.peak_minutes[0].minute.tzinfo is not None
    # знімок збігається з обчисленим наживо
    live = container.reports.status_codes(alice, lid)
    assert report.status_codes == live


def test_snapshot_is_backfilled_for_old_files(
    container: Container, alice: User, tmp_path: Path
) -> None:
    lid = _upload(container, alice, write(tmp_path / "a.log", incident_log()))
    container.ingestion.process(lid)
    with container.engine.begin() as conn:  # файл, оброблений до міграції 0003
        conn.execute(
            update(LogFileRow)
            .where(LogFileRow.id == lid)
            .values(report_json=None)
        )
    first = container.reports.file_report(alice, lid)
    with container.engine.connect() as conn:
        raw = conn.scalar(
            select(LogFileRow.report_json).where(LogFileRow.id == lid)
        )
    assert raw is not None
    assert container.reports.file_report(alice, lid) == first
