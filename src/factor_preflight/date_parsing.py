"""Deterministic parsing for factor-panel observation dates."""

from __future__ import annotations

from typing import Any

import pandas as pd


def parse_dates_utc(values: pd.Series) -> pd.Series:
    """Parse ISO-8601 dates into ``datetime64[ns, UTC]`` without mixed-zone failures.

    Offset-aware values are converted to their UTC instant. Naive values are interpreted as
    UTC. Values that cannot be parsed become ``NaT`` so schema audit can emit its stable
    ``SCHEMA_DATE_PARSE`` finding. The fallback is deliberately limited to date-parser
    exceptions; unrelated program errors are not swallowed.
    """
    try:
        return pd.to_datetime(values, errors="coerce", format="ISO8601", utc=True)
    except (TypeError, ValueError, OverflowError):
        parsed: list[Any] = []
        for value in values:
            try:
                parsed.append(
                    pd.to_datetime([value], errors="coerce", format="ISO8601", utc=True)[0]
                )
            except (TypeError, ValueError, OverflowError):
                parsed.append(pd.NaT)
        return pd.Series(parsed, index=values.index, dtype="datetime64[ns, UTC]")
