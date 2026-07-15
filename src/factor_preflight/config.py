"""Configuration loading for FactorPreflight."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from yaml import YAMLError

from factor_preflight.errors import ExitCode, FactorPreflightError
from factor_preflight.models import AuditConfig


def load_config(path: Path | None = None) -> AuditConfig:
    """Load an audit configuration from YAML or return defaults."""
    if path is None:
        return AuditConfig()

    if not path.exists():
        raise FactorPreflightError(
            "CONFIG_PARSE_ERROR",
            ExitCode.CLI_OR_CONFIG,
            f"Configuration file does not exist: {path}",
            {"path": str(path)},
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FactorPreflightError(
            "CONFIG_PARSE_ERROR",
            ExitCode.CLI_OR_CONFIG,
            f"Configuration file cannot be read: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc

    try:
        loaded: Any = yaml.safe_load(raw_text)
    except YAMLError as exc:
        raise FactorPreflightError(
            "CONFIG_PARSE_ERROR",
            ExitCode.CLI_OR_CONFIG,
            f"Configuration file cannot be parsed as YAML: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc

    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise FactorPreflightError(
            "CONFIG_VALIDATION_ERROR",
            ExitCode.CLI_OR_CONFIG,
            "Configuration root must be a mapping.",
            {"path": str(path)},
        )

    try:
        return AuditConfig.model_validate(loaded)
    except ValidationError as exc:
        raise FactorPreflightError(
            "CONFIG_VALIDATION_ERROR",
            ExitCode.CLI_OR_CONFIG,
            "Configuration values failed validation.",
            {"path": str(path), "errors": exc.errors()},
        ) from exc
