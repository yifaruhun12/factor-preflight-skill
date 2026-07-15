"""Deterministic parsers for optional input scalar values."""

from __future__ import annotations

import math
from numbers import Real
from typing import Any

import pandas as pd
from pandas.api.types import is_scalar

TRUE_UNIVERSE_VALUES = frozenset({"1", "true", "t", "yes", "y"})
FALSE_UNIVERSE_VALUES = frozenset({"0", "false", "f", "no", "n"})


def parse_universe_member(value: Any) -> bool | None:
    """Parse an accepted universe-membership scalar or return null when invalid."""
    if not is_scalar(value):
        return None
    try:
        if bool(pd.isna(value)):
            return None
    except (TypeError, ValueError):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, Real):
        numeric = float(value)
        if not math.isfinite(numeric) or numeric not in {0.0, 1.0}:
            return None
        return numeric == 1.0
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in TRUE_UNIVERSE_VALUES:
            return True
        if normalized in FALSE_UNIVERSE_VALUES:
            return False
    return None
