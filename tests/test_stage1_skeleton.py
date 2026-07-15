from __future__ import annotations

import importlib
import tomllib
from pathlib import Path

from pydantic import ValidationError

from factor_preflight import __version__
from factor_preflight.models import AuditConfig, OutlierConfig, ThresholdConfig

ROOT = Path(__file__).resolve().parents[1]


def test_package_imports() -> None:
    package = importlib.import_module("factor_preflight")

    assert package.__version__ == __version__


def test_pyproject_is_valid_toml() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert data["project"]["name"] == "factor-preflight"
    assert data["project"]["requires-python"] == ">=3.11"


def test_default_config_can_be_instantiated() -> None:
    config = AuditConfig()

    assert config.columns.date == "date"
    assert config.columns.security == "security_id"
    assert config.thresholds.minimum_coverage_rate == 0.90
    assert config.runtime.strict is False


def test_nested_config_accepts_valid_overrides() -> None:
    config = AuditConfig(
        thresholds=ThresholdConfig(minimum_daily_observations=10),
        outlier=OutlierConfig(method="iqr", threshold=3.0),
    )

    assert config.thresholds.minimum_daily_observations == 10
    assert config.outlier.method == "iqr"


def test_default_config_rejects_invalid_threshold() -> None:
    try:
        ThresholdConfig(minimum_coverage_rate=1.1)
    except ValidationError as exc:
        assert "less than or equal to 1" in str(exc)
    else:
        raise AssertionError("Expected Pydantic validation error")
