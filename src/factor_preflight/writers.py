"""Deterministic output writers for JSON, JSONL, and Markdown."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from factor_preflight.errors import ExitCode, FactorPreflightError


def _to_plain(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", exclude_none=True)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {
            str(key): _to_plain(item)
            for key, item in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, list | tuple):
        return [_to_plain(item) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return 0.0 if value == 0.0 else value
    return value


def to_json_text(payload: Any) -> str:
    """Serialize payload as deterministic JSON without NaN or Infinity."""
    return json.dumps(_to_plain(payload), ensure_ascii=False, allow_nan=False, sort_keys=True)


def write_json_file(path: Path, payload: Any) -> None:
    """Write a deterministic JSON document."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(to_json_text(payload) + "\n", encoding="utf-8")
    except OSError as exc:
        raise FactorPreflightError(
            "OUTPUT_WRITE_ERROR",
            ExitCode.OUTPUT_WRITE,
            f"JSON output cannot be written: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc


def write_jsonl_file(path: Path, records: Iterable[Any]) -> None:
    """Write one deterministic JSON object per line."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [to_json_text(record) for record in records]
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    except OSError as exc:
        raise FactorPreflightError(
            "OUTPUT_WRITE_ERROR",
            ExitCode.OUTPUT_WRITE,
            f"JSONL output cannot be written: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc


def write_markdown_report(path: Path, title: str, sections: dict[str, str]) -> None:
    """Write a basic Markdown report artifact."""
    lines = [f"# {title}", ""]
    for heading, body in sections.items():
        lines.extend([f"## {heading}", "", body.strip(), ""])
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines), encoding="utf-8")
    except OSError as exc:
        raise FactorPreflightError(
            "OUTPUT_WRITE_ERROR",
            ExitCode.OUTPUT_WRITE,
            f"Markdown report cannot be written: {path}",
            {"path": str(path), "reason": str(exc)},
        ) from exc
