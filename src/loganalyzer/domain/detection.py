"""Потокове виявлення спрацювань правил у фіксованих (tumbling) вікнах часу.

Правило створює не більше одного спрацювання на пару «вікно + ключ»,
незалежно від кількості запитів, що підпадають під умову. Стан детектора
містить лише відкриті вікна, тому пам'ять не залежить від розміру файлу.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterable
from datetime import UTC, datetime

from loganalyzer.domain.models import Detection, Observed, RuleCondition

DEFAULT_GRACE_S = 60

type _Slot = tuple[int, int, str]  # (rule_id, window_start_epoch, key)


class WindowDetector:
    def __init__(
        self,
        rules: Iterable[tuple[int, RuleCondition]],
        grace_s: int = DEFAULT_GRACE_S,
    ) -> None:
        self._rules = list(rules)
        self._thresholds = {rid: cond.threshold for rid, cond in self._rules}
        self._grace_s = grace_s
        self._open: dict[
            int, dict[_Slot, int]
        ] = {}  # window_end -> лічильники
        self._ends: list[int] = []  # купа кінців відкритих вікон
        self._watermark = 0

    @property
    def open_windows(self) -> int:
        return sum(len(v) for v in self._open.values())

    def feed(self, item: Observed) -> list[Detection]:
        """Враховує запит і повертає спрацювання вікон, які вже закрилися."""
        epoch = int(item.ts.timestamp())
        for rule_id, cond in self._rules:
            if not cond.matches(item):
                continue
            start = epoch - epoch % cond.window_s
            end = start + cond.window_s
            bucket = self._open.get(end)
            if bucket is None:
                bucket = self._open[end] = {}
                heapq.heappush(self._ends, end)
            slot = (rule_id, start, cond.key_of(item))
            bucket[slot] = bucket.get(slot, 0) + 1
        if epoch > self._watermark:
            self._watermark = epoch
            return self._close_until(epoch - self._grace_s)
        return []

    def flush(self) -> list[Detection]:
        """Закриває всі вікна (кінець файлу)."""
        return self._close_until(None)

    def _close_until(self, cutoff: int | None) -> list[Detection]:
        out: list[Detection] = []
        while self._ends and (cutoff is None or self._ends[0] <= cutoff):
            end = heapq.heappop(self._ends)
            for (rule_id, start, key), hits in self._open.pop(end).items():
                if hits > self._threshold(rule_id):
                    out.append(
                        Detection(
                            rule_id=rule_id,
                            window_start=datetime.fromtimestamp(start, UTC),
                            window_end=datetime.fromtimestamp(end, UTC),
                            key=key,
                            hits=hits,
                        )
                    )
        return out

    def _threshold(self, rule_id: int) -> int:
        return self._thresholds[rule_id]
