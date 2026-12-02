"""pandas integration (install with ``pip install pii-guard[pandas]``)."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, cast

from pii_guard.masking import Strategy
from pii_guard.scanner import ColumnReport, mask_text, scan_rows

if TYPE_CHECKING:
    import pandas as pd


def profile(df: pd.DataFrame, sample_size: int = 1_000) -> dict[str, ColumnReport]:
    """Detect which columns hold PII, sampling up to ``sample_size`` rows."""
    head = df.head(sample_size)
    sample = head.astype(object).where(head.notna(), None)
    records = cast(list[dict[str, object]], sample.to_dict(orient="records"))
    return scan_rows(records, sample_size=None)


def apply_policy(
    df: pd.DataFrame,
    policy: Mapping[str, Strategy],
    *,
    key: bytes | None = None,
    salt: str = "",
) -> pd.DataFrame:
    """Return a copy of ``df`` with each listed column masked by its strategy.

    Columns not in ``policy`` are left untouched; unknown columns raise, so a
    policy cannot silently stop protecting a column that was renamed.
    """
    missing = set(policy) - set(df.columns)
    if missing:
        raise KeyError(f"policy references columns not in the frame: {sorted(missing)}")

    def masker(strategy: Strategy) -> Any:
        def mask_one(value: object) -> object:
            if value is None or (isinstance(value, float) and math.isnan(value)):
                return value
            return mask_text(str(value), strategy, key=key, salt=salt)

        return mask_one

    out = df.copy()
    for column, strategy in policy.items():
        out[column] = out[column].map(masker(strategy))
    return out
