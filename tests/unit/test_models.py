from datetime import UTC, datetime, timedelta

import pytest

from loganalyzer.domain.errors import ConflictError, InvalidInputError
from loganalyzer.domain.models import (
    Incident,
    IncidentStatus,
    LogFile,
    LogFileStatus,
    LogRecord,
    Page,
    Role,
    Rule,
    RuleCondition,
    RuleKind,
    User,
)

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)


def _incident() -> Incident:
    return Incident(
        id=1,
        rule_id=1,
        logfile_id=1,
        window_start=NOW - timedelta(hours=1),
        window_end=NOW - timedelta(minutes=59),
        key="",
        hits=42,
        status=IncidentStatus.OPEN,
        opened_at=NOW,
    )


def test_close_sets_reason_time_and_actor() -> None:
    inc = _incident()
    assert (
        inc.close(
            "  відновлено бекенд  ", NOW + timedelta(minutes=5), by_user=3
        )
        is True
    )
    assert inc.status is IncidentStatus.CLOSED
    assert inc.close_reason == "відновлено бекенд"
    assert inc.closed_at == NOW + timedelta(minutes=5)
    assert inc.closed_by == 3


def test_close_is_idempotent_with_same_reason() -> None:
    inc = _incident()
    inc.close("fixed", NOW, 1)
    assert inc.close("fixed", NOW + timedelta(hours=1), 2) is False
    assert inc.closed_by == 1


def test_close_with_other_reason_conflicts() -> None:
    inc = _incident()
    inc.close("fixed", NOW, 1)
    with pytest.raises(ConflictError):
        inc.close("something else", NOW, 1)


@pytest.mark.parametrize("reason", ["", "   ", "x" * 501])
def test_close_requires_valid_reason(reason: str) -> None:
    with pytest.raises(InvalidInputError):
        _incident().close(reason, NOW, 1)


def test_close_cannot_precede_opening() -> None:
    with pytest.raises(InvalidInputError):
        _incident().close("fixed", NOW - timedelta(seconds=1), 1)


@pytest.mark.parametrize(
    ("kwargs", "ok"),
    [
        (
            {"kind": RuleKind.SERVER_ERRORS, "threshold": 5, "window_s": 60},
            True,
        ),
        (
            {"kind": RuleKind.SERVER_ERRORS, "threshold": 0, "window_s": 60},
            False,
        ),
        (
            {"kind": RuleKind.SERVER_ERRORS, "threshold": 5, "window_s": 5},
            False,
        ),
        (
            {
                "kind": RuleKind.SERVER_ERRORS,
                "threshold": 5,
                "window_s": 90_000,
            },
            False,
        ),
        (
            {"kind": RuleKind.SLOW_REQUESTS, "threshold": 5, "window_s": 60},
            False,
        ),
        (
            {
                "kind": RuleKind.SLOW_REQUESTS,
                "threshold": 5,
                "window_s": 60,
                "slow_ms": 500,
            },
            True,
        ),
        (
            {
                "kind": RuleKind.IP_BURST,
                "threshold": 5,
                "window_s": 60,
                "slow_ms": 500,
            },
            False,
        ),
    ],
)
def test_rule_condition_invariants(kwargs: dict, ok: bool) -> None:  # type: ignore[type-arg]
    if ok:
        RuleCondition(**kwargs)
    else:
        with pytest.raises(InvalidInputError):
            RuleCondition(**kwargs)


def test_log_record_invariants() -> None:
    base = {
        "ip": "1.1.1.1",
        "ts": NOW,
        "method": "GET",
        "path": "/",
        "protocol": "HTTP/1.1",
        "status": 200,
        "size_bytes": 1,
        "referer": "-",
        "user_agent": "-",
        "duration_ms": 1.0,
    }
    LogRecord(**base)  # type: ignore[arg-type]
    for bad in (
        {"ts": NOW.replace(tzinfo=None)},
        {"size_bytes": -1},
        {"duration_ms": -1.0},
    ):
        with pytest.raises(ValueError):
            LogRecord(**(base | bad))  # type: ignore[arg-type]


def test_rule_same_definition_ignores_tag_order() -> None:
    cond = RuleCondition(RuleKind.IP_BURST, 10, 60)
    rule = Rule(1, 1, "r", cond, True, ("b", "a"), NOW)
    assert rule.same_definition(cond, ("a", "b"))
    assert not rule.same_definition(
        RuleCondition(RuleKind.IP_BURST, 11, 60), ("a", "b")
    )


def test_logfile_ratio_and_page_count() -> None:
    lf = LogFile(
        1, 1, "a.log", "x", 10, LogFileStatus.PROCESSED, 200, 3, NOW, NOW
    )
    assert lf.lines_accepted == 197
    assert lf.rejected_ratio == pytest.approx(0.015)
    empty = LogFile(
        2, 1, "b.log", "y", 0, LogFileStatus.PENDING, 0, 0, NOW, None
    )
    assert empty.rejected_ratio == 0.0
    assert Page([], total=101, page=1, page_size=50).pages == 3


def test_user_access() -> None:
    user = User(1, "u@x", "h", Role.USER, NOW)
    admin = User(2, "a@x", "h", Role.ADMIN, NOW)
    assert user.can_access(1) and not user.can_access(2)
    assert admin.can_access(1) and admin.is_admin
