"""Input readers for supported FactorPreflight file formats."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import pandas as pd
from pandas.errors import EmptyDataError, ParserError

from factor_preflight.errors import ExitCode, FactorPreflightError

InputFormat = Literal["csv", "jsonl"]


def infer_input_format(path: Path) -> InputFormat:
    """Infer supported input format from a file extension."""
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    raise FactorPreflightError(
        "INPUT_UNSUPPORTED_FORMAT",
        ExitCode.INPUT_DATA,
        f"Unsupported input format for file: {path}",
        {"path": str(path), "suffix": suffix},
    )


def read_input_file(path: Path, input_format: InputFormat | None = None) -> pd.DataFrame:
    """Read CSV or JSONL input into a DataFrame without mutating the source file."""
    if not path.exists():
        raise FactorPreflightError(
            "INPUT_NOT_FOUND",
            ExitCode.INPUT_DATA,
            f"Input file does not exist: {path}",
            {"path": str(path)},
        )
    if not path.is_file():
        raise FactorPreflightError(
            "INPUT_PARSE_ERROR",
            ExitCode.INPUT_DATA,
            f"Input path is not a file: {path}",
            {"path": str(path)},
        )
    try:
        if path.stat().st_size == 0:
            raise FactorPreflightError(
                "INPUT_EMPTY",
                ExitCode.INPUT_DATA,
                f"Input file is empty: {path}",
                {"path": str(path)},
            )
    except OSError as exc:
        raise FactorPreflightError(
            "INPUT_PARSE_ERROR",
            ExitCode.INPUT_DATA,
            f"Input file metadata cannot be read: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc

    resolved_format = input_format or infer_input_format(path)
    try:
        if resolved_format == "csv":
            frame = pd.read_csv(path)
        elif resolved_format == "jsonl":
            frame = pd.read_json(path, lines=True)
        else:
            raise FactorPreflightError(
                "INPUT_UNSUPPORTED_FORMAT",
                ExitCode.INPUT_DATA,
                f"Unsupported input format: {resolved_format}",
                {"path": str(path), "format": resolved_format},
            )
    except EmptyDataError as exc:
        raise FactorPreflightError(
            "INPUT_EMPTY",
            ExitCode.INPUT_DATA,
            f"Input file has no records: {path}",
            {"path": str(path), "format": resolved_format},
        ) from exc
    except (ParserError, ValueError) as exc:
        raise FactorPreflightError(
            "INPUT_PARSE_ERROR",
            ExitCode.INPUT_DATA,
            f"Input file cannot be parsed as {resolved_format}: {path}",
            {"path": str(path), "format": resolved_format, "reason": str(exc)},
        ) from exc

    if frame.empty:
        raise FactorPreflightError(
            "INPUT_EMPTY",
            ExitCode.INPUT_DATA,
            f"Input file contains zero records: {path}",
            {"path": str(path), "format": resolved_format},
        )
    return frame.copy(deep=True)
