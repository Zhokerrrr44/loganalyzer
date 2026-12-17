"""Ключова операція за паралельних звернень."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from loganalyzer.bootstrap import Container
from loganalyzer.domain.errors import ConflictError
from loganalyzer.domain.models import RuleKind, User
from loganalyzer.services.schemas import ConditionIn, RuleCreate
from tests.helpers import incident_log, write


def _incident_id(c: Container, user: User, tmp_path: Path) -> int:
    c.rules.create(
        user,
        RuleCreate(
            name="5xx",
            condition=ConditionIn(kind=RuleKind.SERVER_ERRORS, threshold=5),
            window=60,
        ),
    )
    lf, _ = c.ingestion.register(
        user,
        c.storage.import_path(write(tmp_path / "a.log", incident_log())),
        "a.log",
    )
    c.ingestion.process(lf.id)
    page = c.incidents.list_page(
        user, status=None, rule_id=None, logfile_id=None, page=1, page_size=1
    )
    return page.items[0].id


def test_parallel_close_changes_state_once(
    container: Container, alice: User, tmp_path: Path
) -> None:
    iid = _incident_id(container, alice, tmp_path)

    def close(_: int) -> bool:
        return container.incidents.close(alice, iid, "відновлено")[1]

    with ThreadPoolExecutor(max_workers=8) as pool:
        changed = list(pool.map(close, range(16)))
    assert changed.count(True) == 1
    assert changed.count(False) == 15
    assert container.incidents.get(alice, iid).close_reason == "відновлено"


def test_parallel_close_with_different_reasons(
    container: Container, alice: User, tmp_path: Path
) -> None:
    iid = _incident_id(container, alice, tmp_path)

    def close(i: int) -> str:
        try:
            _, changed = container.incidents.close(
                alice, iid, f"reason-{i % 2}"
            )
        except ConflictError:
            return "conflict"
        return "changed" if changed else "same"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(close, range(10)))
    assert results.count("changed") == 1
    assert results.count("conflict") >= 1
    assert "conflict" not in results or results.count("changed") == 1


def test_parallel_rule_create_is_idempotent(
    container: Container, alice: User
) -> None:
    body = RuleCreate(
        name="burst",
        condition=ConditionIn(kind=RuleKind.IP_BURST, threshold=100),
        window=60,
    )

    def create(_: int) -> bool:
        return container.rules.create(alice, body)[1]

    with ThreadPoolExecutor(max_workers=6) as pool:
        created = list(pool.map(create, range(12)))
    assert created.count(True) == 1
    assert container.rules.list_page(alice, 1, 50).total == 1


def test_rule_name_conflict(container: Container, alice: User) -> None:
    base = {"name": "r", "window": 60}
    container.rules.create(
        alice,
        RuleCreate(
            condition=ConditionIn(kind=RuleKind.IP_BURST, threshold=1), **base
        ),
    )
    with pytest.raises(ConflictError):
        container.rules.create(
            alice,
            RuleCreate(
                condition=ConditionIn(kind=RuleKind.IP_BURST, threshold=2),
                **base,
            ),
        )
