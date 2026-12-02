"""Text and tabular scanning."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from pii_guard.detectors import DEFAULT_DETECTORS, Detector, Match, PIIType, find_all
from pii_guard.masking import Strategy, strategy_fn


def mask_text(
    text: str,
    strategy: Strategy | Mapping[PIIType, Strategy] = Strategy.REDACT,
    *,
    key: bytes | None = None,
    salt: str = "",
    detectors: Iterable[Detector] = DEFAULT_DETECTORS,
) -> str:
    """Replace every PII value in ``text``. A mapping picks a strategy per type."""
    matches = find_all(text, detectors)
    if not matches:
        return text

    def fn_for(m: Match) -> Callable[[Match], str]:
        chosen = strategy.get(m.pii_type, Strategy.REDACT) if isinstance(strategy, Mapping) else strategy
        return strategy_fn(chosen, key=key, salt=salt)

    out: list[str] = []
    cursor = 0
    for m in matches:
        out.append(text[cursor : m.start])
        out.append(fn_for(m)(m))
        cursor = m.end
    out.append(text[cursor:])
    return "".join(out)


@dataclass
class ColumnReport:
    """How much of a column looks like PII, by type."""

    column: str
    rows_scanned: int = 0
    hits: Counter[PIIType] = field(default_factory=Counter)

    def hit_rate(self, pii_type: PIIType) -> float:
        return self.hits[pii_type] / self.rows_scanned if self.rows_scanned else 0.0

    @property
    def dominant_type(self) -> PIIType | None:
        if not self.hits:
            return None
        return self.hits.most_common(1)[0][0]

    def is_pii(self, threshold: float = 0.3) -> bool:
        """A column is PII when at least ``threshold`` of sampled rows match one type."""
        return self.dominant_type is not None and self.hit_rate(self.dominant_type) >= threshold


def scan_rows(
    rows: Iterable[Mapping[str, object]],
    *,
    sample_size: int | None = 1_000,
    detectors: Iterable[Detector] = DEFAULT_DETECTORS,
) -> dict[str, ColumnReport]:
    """Profile columns of row dicts (for example from ``csv.DictReader``)."""
    detectors = tuple(detectors)
    reports: dict[str, ColumnReport] = {}
    for i, row in enumerate(rows):
        if sample_size is not None and i >= sample_size:
            break
        for column, value in row.items():
            report = reports.setdefault(column, ColumnReport(column))
            report.rows_scanned += 1
            if value is None:
                continue
            types = {m.pii_type for m in find_all(str(value), detectors)}
            report.hits.update(types)
    return reports
