"""Schema and input format audit checks for Stage 3."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from factor_preflight.config import load_config
from factor_preflight.date_parsing import parse_dates_utc
from factor_preflight.errors import ExitCode, FactorPreflightError
from factor_preflight.input_values import parse_universe_member
from factor_preflight.io import InputFormat, read_input_file
from factor_preflight.models import (
    AuditConfig,
    AuditFinding,
    AuditMetrics,
    AuditResult,
    AuditSummary,
    FindingStatus,
    Severity,
    StructuredError,
)

SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.ERROR: 1,
    Severity.WARNING: 2,
    Severity.INFO: 3,
    "critical": 0,
    "error": 1,
    "warning": 2,
    "info": 3,
}


def schema_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.FAILED,
) -> AuditFinding:
    """Create a stable schema finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="schema",
        message=message,
        evidence=evidence or {},
    )


def finding_from_error(error: FactorPreflightError) -> AuditFinding | None:
    """Map file/config structured errors to schema findings where appropriate."""
    code = error.structured_error.error_code
    if code in {"CONFIG_PARSE_ERROR", "CONFIG_VALIDATION_ERROR"}:
        return schema_finding(
            "SCHEMA_INVALID_CONFIG",
            Severity.CRITICAL,
            "Configuration is invalid for schema audit.",
            error.structured_error.details,
        )
    if code == "INPUT_EMPTY":
        return schema_finding(
            "SCHEMA_EMPTY_INPUT",
            Severity.CRITICAL,
            "Input contains zero records or no usable data.",
            error.structured_error.details,
        )
    if code == "INPUT_UNSUPPORTED_FORMAT":
        return schema_finding(
            "SCHEMA_UNSUPPORTED_FORMAT",
            Severity.CRITICAL,
            "Input format is not supported.",
            error.structured_error.details,
        )
    if code == "INPUT_NOT_FOUND":
        return schema_finding(
            "SCHEMA_INPUT_NOT_FOUND",
            Severity.CRITICAL,
            "Input file does not exist and cannot be audited.",
            error.structured_error.details,
        )
    return None


def sort_findings(findings: list[AuditFinding]) -> list[AuditFinding]:
    """Sort findings using the deterministic rule from SPEC.md."""
    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_RANK[finding.severity],
            finding.rule_id,
            str(finding.evidence.get("date", "\uffff")),
            str(finding.evidence.get("security_id", "\uffff")),
            json.dumps(finding.evidence, ensure_ascii=False, sort_keys=True, default=str),
        ),
    )


def result_from_findings(
    findings: list[AuditFinding],
    row_count: int | None = None,
    column_count: int | None = None,
    extra_metrics: dict[str, Any] | None = None,
) -> AuditResult:
    """Build an AuditResult from schema findings."""
    sorted_findings = sort_findings(findings)
    if any(finding.status == FindingStatus.FAILED for finding in sorted_findings):
        status = FindingStatus.FAILED
    elif any(finding.status == FindingStatus.WARNING for finding in sorted_findings):
        status = FindingStatus.WARNING
    else:
        status = FindingStatus.PASSED
    return AuditResult(
        summary=AuditSummary(status=status, row_count=row_count, column_count=column_count),
        metrics=AuditMetrics(rows=row_count, extra=extra_metrics or {}),
        findings=sorted_findings,
    )


def result_from_error(error: FactorPreflightError) -> AuditResult:
    """Build an audit result for a structured file/config error."""
    finding = finding_from_error(error)
    return AuditResult(
        summary=AuditSummary(status=FindingStatus.FAILED),
        findings=[finding] if finding is not None else [],
        errors=[error.structured_error],
    )


def has_blocking_findings(result: AuditResult) -> bool:
    """Return true when strict mode should fail the command."""
    return any(
        finding.status == FindingStatus.FAILED
        and finding.severity in {Severity.ERROR, Severity.CRITICAL, "error", "critical"}
        for finding in result.findings
    )


def detect_duplicate_columns(path: Path, input_format: InputFormat | None = None) -> list[str]:
    """Detect duplicate physical columns before Pandas mangles CSV names."""
    resolved_format = input_format
    if resolved_format is None:
        suffix = path.suffix.lower()
        if suffix == ".csv":
            resolved_format = "csv"
        elif suffix in {".jsonl", ".ndjson"}:
            resolved_format = "jsonl"
    if resolved_format not in {"csv", "jsonl"} or not path.exists() or not path.is_file():
        return []
    try:
        with path.open("r", encoding="utf-8", newline="") as handle:
            if resolved_format == "csv":
                first_row = next(csv.reader(handle), [])
                counts = Counter(first_row)
                return sorted(column for column, count in counts.items() if count > 1)
            duplicates: set[str] = set()

            def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                counts = Counter(key for key, _ in pairs)
                duplicates.update(key for key, count in counts.items() if count > 1)
                return dict(pairs)

            for line in handle:
                if line.strip():
                    json.loads(line, object_pairs_hook=object_pairs)
    except (OSError, StopIteration, csv.Error, UnicodeDecodeError, json.JSONDecodeError):
        return []
    return sorted(duplicates)


def _examples_from_mask(
    frame: pd.DataFrame,
    mask: pd.Series,
    config: AuditConfig,
    value_column: str | None = None,
) -> list[dict[str, Any]]:
    max_examples = config.runtime.max_examples_per_finding
    examples: list[dict[str, Any]] = []
    for idx in frame.index[mask].tolist()[:max_examples]:
        row = frame.loc[idx]
        example: dict[str, Any] = {"row_index": int(idx) if isinstance(idx, int) else str(idx)}
        date_column = config.columns.date
        security_column = config.columns.security
        if date_column in frame.columns:
            example["date"] = _safe_scalar(row[date_column])
        if security_column in frame.columns:
            example["security_id"] = _safe_scalar(row[security_column])
        if value_column is not None and value_column in frame.columns:
            example["value"] = _safe_scalar(row[value_column])
        examples.append(example)
    return examples


def _safe_scalar(value: Any) -> Any:
    if pd.isna(value):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value


def _is_blank_like(series: pd.Series) -> pd.Series:
    text = series.astype("string")
    return series.isna() | text.str.strip().eq("")


def audit_schema_dataframe(
    frame: pd.DataFrame,
    config: AuditConfig,
    duplicate_columns: list[str] | None = None,
) -> AuditResult:
    """Audit required schema and scalar parseability without mutating the input frame."""
    data = frame.copy(deep=True)
    findings: list[AuditFinding] = []

    if duplicate_columns:
        findings.append(
            schema_finding(
                "SCHEMA_DUPLICATE_COLUMNS",
                Severity.ERROR,
                "Input contains duplicate physical column names.",
                {"columns": duplicate_columns, "duplicate_column_count": len(duplicate_columns)},
            )
        )

    required_columns = [config.columns.date, config.columns.security, config.columns.factor]
    missing_columns = [column for column in required_columns if column not in data.columns]
    if missing_columns:
        findings.append(
            schema_finding(
                "SCHEMA_REQUIRED_COLUMNS",
                Severity.ERROR,
                "Input is missing required columns.",
                {"missing_columns": missing_columns, "required_columns": required_columns},
            )
        )

    if len(data) == 0:
        findings.append(
            schema_finding(
                "SCHEMA_EMPTY_INPUT",
                Severity.CRITICAL,
                "Input contains zero records.",
                {"row_count": 0},
            )
        )
        return result_from_findings(findings, row_count=0, column_count=len(data.columns))

    if config.columns.date in data.columns:
        date_series = data[config.columns.date]
        parsed_dates = parse_dates_utc(date_series)
        missing_dates = _is_blank_like(date_series)
        invalid_dates = parsed_dates.isna() & ~missing_dates
        affected_dates = missing_dates | invalid_dates
        if affected_dates.any():
            findings.append(
                schema_finding(
                    "SCHEMA_DATE_PARSE",
                    Severity.ERROR,
                    "Some date values are missing or cannot be parsed.",
                    {
                        "column": config.columns.date,
                        "invalid_count": int(invalid_dates.sum()),
                        "missing_count": int(missing_dates.sum()),
                        "affected_count": int(affected_dates.sum()),
                        "examples": _examples_from_mask(data, affected_dates, config),
                    },
                )
            )

    if config.columns.security in data.columns:
        security_empty = _is_blank_like(data[config.columns.security])
        if security_empty.any():
            findings.append(
                schema_finding(
                    "SCHEMA_SECURITY_EMPTY",
                    Severity.ERROR,
                    "Some security identifiers are empty.",
                    {
                        "column": config.columns.security,
                        "invalid_count": int(security_empty.sum()),
                        "examples": _examples_from_mask(data, security_empty, config),
                    },
                )
            )

    if config.columns.factor in data.columns:
        factor_series = data[config.columns.factor]
        blank_factor = _is_blank_like(factor_series)
        numeric_factor = pd.to_numeric(factor_series, errors="coerce")
        numeric_parse_failed = numeric_factor.isna() & ~blank_factor
        finite_missing = numeric_factor.isna() & ~numeric_parse_failed
        infinite_factor = numeric_factor.isin([float("inf"), float("-inf")])

        if numeric_parse_failed.any():
            findings.append(
                schema_finding(
                    "SCHEMA_FACTOR_NUMERIC",
                    Severity.ERROR,
                    "Some factor values cannot be converted to numeric values.",
                    {
                        "column": config.columns.factor,
                        "invalid_count": int(numeric_parse_failed.sum()),
                        "examples": _examples_from_mask(data, numeric_parse_failed, config),
                    },
                )
            )
        if finite_missing.any():
            missing_rate = float(finite_missing.mean())
            threshold = config.thresholds.maximum_missing_rate
            threshold_exceeded = missing_rate > threshold
            findings.append(
                schema_finding(
                    "SCHEMA_FACTOR_MISSING",
                    Severity.ERROR if threshold_exceeded else Severity.WARNING,
                    "Some factor values are missing or NaN.",
                    {
                        "column": config.columns.factor,
                        "missing_count": int(finite_missing.sum()),
                        "missing_rate": missing_rate,
                        "threshold": threshold,
                        "threshold_exceeded": threshold_exceeded,
                        "examples": _examples_from_mask(data, finite_missing, config),
                    },
                    status=(FindingStatus.FAILED if threshold_exceeded else FindingStatus.WARNING),
                )
            )
        if infinite_factor.any():
            findings.append(
                schema_finding(
                    "SCHEMA_FACTOR_INFINITE",
                    Severity.ERROR,
                    "Some factor values are positive or negative infinity.",
                    {
                        "column": config.columns.factor,
                        "infinite_count": int(infinite_factor.sum()),
                        "positive_infinity_count": int((numeric_factor == float("inf")).sum()),
                        "negative_infinity_count": int((numeric_factor == float("-inf")).sum()),
                        "examples": _examples_from_mask(data, infinite_factor, config),
                    },
                )
            )

    universe_column = config.columns.universe_member
    if universe_column is not None and universe_column in data.columns:
        parsed_universe = data[universe_column].map(parse_universe_member)
        invalid_universe = parsed_universe.isna()
        if invalid_universe.any():
            findings.append(
                schema_finding(
                    "SCHEMA_UNIVERSE_MEMBER_INVALID",
                    Severity.ERROR,
                    "Some universe membership values are invalid.",
                    {
                        "column": universe_column,
                        "invalid_count": int(invalid_universe.sum()),
                        "accepted_text_values": [
                            "0",
                            "1",
                            "false",
                            "f",
                            "no",
                            "n",
                            "true",
                            "t",
                            "yes",
                            "y",
                        ],
                        "examples": _examples_from_mask(
                            data,
                            invalid_universe,
                            config,
                            value_column=universe_column,
                        ),
                    },
                )
            )

    return result_from_findings(
        findings,
        row_count=len(data),
        column_count=len(data.columns),
        extra_metrics={"schema_module": "completed"},
    )


def audit_schema_file(
    input_path: Path,
    config: AuditConfig,
    input_format: InputFormat | None = None,
) -> AuditResult:
    """Read an input file and run Stage 3 schema audit checks."""
    duplicate_columns = detect_duplicate_columns(input_path, input_format)
    if duplicate_columns:
        details = {
            "path": str(input_path),
            "duplicate_columns": duplicate_columns,
            "duplicate_column_count": len(duplicate_columns),
        }
        finding = schema_finding(
            "SCHEMA_DUPLICATE_COLUMNS",
            Severity.ERROR,
            "Input contains duplicate physical column names.",
            {"columns": duplicate_columns, "duplicate_column_count": len(duplicate_columns)},
        )
        return AuditResult(
            summary=AuditSummary(status=FindingStatus.FAILED),
            findings=[finding],
            errors=[
                StructuredError(
                    error_code="INPUT_DUPLICATE_COLUMNS",
                    exit_code=int(ExitCode.INPUT_DATA),
                    message="Input contains duplicate physical column names.",
                    details=details,
                )
            ],
        )
    try:
        frame = read_input_file(input_path, input_format)
    except FactorPreflightError as exc:
        return result_from_error(exc)
    return audit_schema_dataframe(frame, config, duplicate_columns=duplicate_columns)


def load_config_for_schema(
    config_path: Path | None,
) -> tuple[AuditConfig | None, AuditResult | None]:
    """Load config while mapping invalid config to a schema audit result."""
    try:
        return load_config(config_path), None
    except FactorPreflightError as exc:
        return None, result_from_error(exc)
