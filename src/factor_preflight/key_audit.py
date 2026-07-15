"""Primary key and duplicate data audit checks for Stage 4."""

from __future__ import annotations

import re
from typing import Any

import pandas as pd

from factor_preflight.models import AuditConfig, AuditFinding, FindingStatus, Severity


def key_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.FAILED,
) -> AuditFinding:
    """Create a stable key audit finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="key",
        message=message,
        evidence=evidence or {},
    )


def audit_key_dataframe(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    """Audit primary key uniqueness and security identifier consistency."""
    data = frame.copy(deep=True)
    columns = config.columns
    required = [columns.date, columns.security, columns.factor]
    if any(column not in data.columns for column in required) or data.empty:
        return []

    findings: list[AuditFinding] = []
    findings.extend(_audit_security_identifiers(data, config))
    findings.extend(_audit_full_duplicate_rows(data, config))
    findings.extend(_audit_duplicate_keys(data, config))
    return findings


def _audit_security_identifiers(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    security_column = config.columns.security
    security_text = frame[security_column].astype("string")
    empty_mask = frame[security_column].isna() | security_text.str.strip().eq("")
    whitespace_mask = ~empty_mask & security_text.ne(security_text.str.strip())

    findings: list[AuditFinding] = []
    if empty_mask.any():
        findings.append(
            key_finding(
                "KEY_SECURITY_EMPTY",
                Severity.ERROR,
                "Some security identifiers are empty in the primary key.",
                {
                    "column": security_column,
                    "invalid_count": int(empty_mask.sum()),
                    "examples": _row_examples(frame, empty_mask, config),
                },
            )
        )
    if whitespace_mask.any():
        findings.append(
            key_finding(
                "KEY_SECURITY_WHITESPACE",
                Severity.WARNING,
                "Some security identifiers contain leading or trailing whitespace.",
                {
                    "column": security_column,
                    "affected_count": int(whitespace_mask.sum()),
                    "examples": _row_examples(frame, whitespace_mask, config),
                },
                status=FindingStatus.WARNING,
            )
        )

    normalized = security_text.str.strip().map(_normalize_security_format)
    format_groups: list[dict[str, Any]] = []
    for normalized_value, group in frame.assign(_normalized_security=normalized).groupby(
        "_normalized_security", dropna=True, sort=True
    ):
        if normalized_value == "" or pd.isna(normalized_value):
            continue
        raw_values = sorted(
            {
                str(value)
                for value in group[security_column].tolist()
                if not pd.isna(value) and str(value).strip() != ""
            }
        )
        stripped_values = sorted({value.strip() for value in raw_values})
        if len(raw_values) > 1 or len(stripped_values) > 1:
            format_groups.append(
                {
                    "normalized_security": str(normalized_value),
                    "raw_values": raw_values[: config.runtime.max_examples_per_finding],
                    "row_indices": _limited_indices(group.index.tolist(), config),
                }
            )

    if format_groups:
        findings.append(
            key_finding(
                "KEY_SECURITY_FORMAT_INCONSISTENT",
                Severity.WARNING,
                "Security identifiers have inconsistent casing or formatting.",
                {
                    "group_count": len(format_groups),
                    "examples": format_groups[: config.runtime.max_examples_per_finding],
                },
                status=FindingStatus.WARNING,
            )
        )
    return findings


def _audit_full_duplicate_rows(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    duplicate_mask = frame.duplicated(keep=False)
    if not duplicate_mask.any():
        return []
    duplicated_rows = frame[duplicate_mask]
    examples: list[dict[str, Any]] = []
    for _, group in duplicated_rows.groupby(list(frame.columns), dropna=False, sort=True):
        if len(examples) < config.runtime.max_examples_per_finding:
            examples.append(
                {
                    "row_indices": _limited_indices(group.index.tolist(), config),
                    "duplicate_count": int(len(group)),
                }
            )
    return [
        key_finding(
            "KEY_FULL_DUPLICATE_ROWS",
            Severity.WARNING,
            "Input contains completely duplicate rows.",
            {
                "duplicate_row_count": int(duplicate_mask.sum()),
                "duplicate_group_count": int(len(duplicated_rows.drop_duplicates())),
                "examples": examples,
            },
            status=FindingStatus.WARNING,
        )
    ]


def _audit_duplicate_keys(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    columns = config.columns
    key_columns = [columns.date, columns.security]
    key_duplicate_mask = frame.duplicated(subset=key_columns, keep=False)
    if not key_duplicate_mask.any():
        return []

    same_value_groups: list[dict[str, Any]] = []
    conflict_groups: list[dict[str, Any]] = []
    duplicate_frame = frame[key_duplicate_mask]

    for key_values, group in duplicate_frame.groupby(key_columns, dropna=False, sort=True):
        normalized_factors = _normalized_factor_values(group[columns.factor])
        evidence = _key_group_evidence(key_values, group, normalized_factors, config)
        unique_factors = sorted(set(normalized_factors), key=str)
        if len(unique_factors) > 1:
            conflict_groups.append(evidence)
        elif not _group_is_all_full_duplicates(group):
            same_value_groups.append(evidence)

    findings: list[AuditFinding] = []
    if same_value_groups:
        findings.append(
            key_finding(
                "KEY_DUPLICATE_SAME_VALUE",
                Severity.WARNING,
                "Some primary keys repeat with the same factor value.",
                {
                    "key_columns": key_columns,
                    "duplicate_key_group_count": len(same_value_groups),
                    "examples": same_value_groups[: config.runtime.max_examples_per_finding],
                },
                status=FindingStatus.WARNING,
            )
        )
    if conflict_groups:
        findings.append(
            key_finding(
                "KEY_DUPLICATE_CONFLICT",
                Severity.ERROR,
                "Some primary keys repeat with conflicting factor values.",
                {
                    "key_columns": key_columns,
                    "conflict_key_group_count": len(conflict_groups),
                    "examples": conflict_groups[: config.runtime.max_examples_per_finding],
                },
            )
        )
    return findings


def _row_examples(
    frame: pd.DataFrame, mask: pd.Series, config: AuditConfig
) -> list[dict[str, Any]]:
    examples: list[dict[str, Any]] = []
    max_examples = config.runtime.max_examples_per_finding
    for idx in frame.index[mask].tolist()[:max_examples]:
        row = frame.loc[idx]
        examples.append(
            {
                "row_index": _safe_index(idx),
                "date": _safe_scalar(row[config.columns.date])
                if config.columns.date in frame.columns
                else None,
                "security_id": _safe_scalar(row[config.columns.security])
                if config.columns.security in frame.columns
                else None,
            }
        )
    return examples


def _key_group_evidence(
    key_values: Any,
    group: pd.DataFrame,
    normalized_factors: list[str],
    config: AuditConfig,
) -> dict[str, Any]:
    if not isinstance(key_values, tuple):
        key_values = (key_values,)
    return {
        "date": _safe_scalar(key_values[0]),
        "security_id": _safe_scalar(key_values[1]),
        "record_count": int(len(group)),
        "row_indices": _limited_indices(group.index.tolist(), config),
        "factor_values": sorted(set(normalized_factors), key=str),
    }


def _normalized_factor_values(series: pd.Series) -> list[str]:
    numeric = pd.to_numeric(series, errors="coerce")
    values: list[str] = []
    for original, numeric_value in zip(series.tolist(), numeric.tolist(), strict=False):
        if pd.isna(numeric_value):
            values.append(f"raw:{original}")
        else:
            values.append(f"num:{float(numeric_value):.17g}")
    return values


def _group_is_all_full_duplicates(group: pd.DataFrame) -> bool:
    return len(group.drop_duplicates()) == 1


def _normalize_security_format(value: Any) -> str:
    if pd.isna(value):
        return ""
    text = str(value).strip().upper()
    return re.sub(r"[^A-Z0-9]", "", text)


def _limited_indices(indices: list[Any], config: AuditConfig) -> list[Any]:
    return [_safe_index(index) for index in indices[: config.runtime.max_examples_per_finding]]


def _safe_index(index: Any) -> Any:
    return int(index) if isinstance(index, int) else str(index)


def _safe_scalar(value: Any) -> Any:
    if pd.isna(value):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value
