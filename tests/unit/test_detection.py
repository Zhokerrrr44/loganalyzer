from datetime import UTC, datetime

from loganalyzer.domain.detection import WindowDetector
from loganalyzer.domain.models import RuleCondition, RuleKind
from loganalyzer.domain.parser import parse_line
from tests.helpers import at, line

FIVE_XX = RuleCondition(RuleKind.SERVER_ERRORS, threshold=10, window_s=60)


def _feed(det: WindowDetector, lines: list[str]) -> list:  # type: ignore[type-arg]
    out = []
    for raw in lines:
        out += det.feed(parse_line(raw))
    return out + det.flush()


def test_one_incident_per_window_not_per_request() -> None:
    det = WindowDetector([(1, FIVE_XX)])
    found = _feed(
        det, [line(at(i), status=500) for i in range(50)]
    )  # 50 помилок за 50 с
    assert len(found) == 1
    assert found[0].hits == 50
    assert found[0].window_start == datetime(2026, 11, 10, 10, 0, tzinfo=UTC)
    assert found[0].window_end == datetime(2026, 11, 10, 10, 1, tzinfo=UTC)


def test_threshold_is_strictly_greater() -> None:
    det = WindowDetector([(1, FIVE_XX)])
    assert _feed(det, [line(at(i), status=502) for i in range(10)]) == []
    det = WindowDetector([(1, FIVE_XX)])
    assert len(_feed(det, [line(at(i), status=502) for i in range(11)])) == 1


def test_errors_split_between_windows() -> None:
    det = WindowDetector([(1, FIVE_XX)])
    lines = [
        line(at(i), status=500) for i in range(30, 90)
    ]  # 30 у першому вікні, 30 у другому
    found = _feed(det, lines)
    assert [d.hits for d in found] == [30, 30]


def test_non_matching_requests_are_ignored() -> None:
    det = WindowDetector([(1, FIVE_XX)])
    assert _feed(det, [line(at(i), status=200) for i in range(100)]) == []


def test_ip_burst_is_keyed_by_ip() -> None:
    cond = RuleCondition(RuleKind.IP_BURST, threshold=20, window_s=60)
    det = WindowDetector([(7, cond)])
    lines = [line(at(i % 60), ip="198.51.100.77") for i in range(40)]
    lines += [line(at(i % 60), ip=f"192.0.2.{i}") for i in range(40)]
    found = _feed(det, sorted(lines, key=lambda s: s.split("[")[1]))
    assert [(d.key, d.hits) for d in found] == [("198.51.100.77", 40)]


def test_client_errors_and_slow_requests() -> None:
    det = WindowDetector(
        [
            (1, RuleCondition(RuleKind.CLIENT_ERRORS, 2, 60)),
            (2, RuleCondition(RuleKind.SLOW_REQUESTS, 2, 60, slow_ms=1000)),
        ]
    )
    lines = [line(at(i), status=404) for i in range(3)]
    lines += [line(at(10 + i), rt=2.5) for i in range(3)] + [
        line(at(20), rt=None)
    ]
    found = _feed(det, lines)
    assert sorted((d.rule_id, d.hits) for d in found) == [(1, 3), (2, 3)]


def test_windows_close_as_time_advances() -> None:
    det = WindowDetector([(1, FIVE_XX)], grace_s=10)
    for i in range(20):
        assert det.feed(parse_line(line(at(i), status=500))) == []
    # Запит через 75 с: вікно [0, 60) закрито (75 - 10 >= 60) — спрацювання до кінця файлу.
    emitted = det.feed(parse_line(line(at(75))))
    assert len(emitted) == 1
    assert det.flush() == []


def test_state_does_not_grow_with_input() -> None:
    cond = RuleCondition(RuleKind.IP_BURST, threshold=1000, window_s=60)
    det = WindowDetector([(1, cond)], grace_s=30)
    peak = 0
    for i in range(20_000):
        det.feed(parse_line(line(at(i * 0.5), ip=f"10.0.0.{i % 20}")))
        peak = max(peak, det.open_windows)
    # Відкритих лічильників — лише для кількох останніх хвилин, а не для всіх 20 000 запитів.
    assert peak <= 3 * 20


def test_late_record_within_grace_is_counted() -> None:
    det = WindowDetector(
        [(1, RuleCondition(RuleKind.SERVER_ERRORS, 2, 60))], grace_s=60
    )
    det.feed(parse_line(line(at(61), status=200)))
    det.feed(
        parse_line(line(at(1), status=500))
    )  # запізнілий запис у попереднє вікно
    det.feed(parse_line(line(at(2), status=500)))
    det.feed(parse_line(line(at(3), status=500)))
    found = det.flush()
    assert [d.hits for d in found] == [3]
