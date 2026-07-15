"""Structured errors and stable exit codes."""

from __future__ import annotations

from enum import IntEnum
from typing import Any

from factor_preflight.models import StructuredError


class ExitCode(IntEnum):
    """Stable CLI exit codes."""

    OK = 0
    AUDIT_FAILED = 1
    CLI_OR_CONFIG = 2
    INPUT_DATA = 3
    OUTPUT_WRITE = 4
    INTERNAL = 5


class FactorPreflightError(Exception):
    """Exception carrying a structured error suitable for JSON output."""

    def __init__(
        self,
        error_code: str,
        exit_code: ExitCode,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.structured_error = StructuredError(
            error_code=error_code,
            exit_code=int(exit_code),
            message=message,
            details=details or {},
        )
