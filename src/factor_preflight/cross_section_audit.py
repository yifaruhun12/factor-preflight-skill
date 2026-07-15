"""Cross-section validity and outlier audit checks for Stage 6."""

from __future__ import annotations

from typing import Any

import pandas as pd

from factor_preflight.date_parsing import parse_dates_utc
from factor_preflight.models import AuditConfig, AuditFinding, FindingStatus, Severity


def cross_section_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.FAILED,
) -> AuditFinding:
    """Create a stable cross-section audit finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="cross_section",
        message=message,
        evidence=evidence or {},
    )


def audit_cross_section_dataframe(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    """Audit daily cross-section statistics, outliers, and grouping feasibility."""
    data = frame.copy(deep=True)
    columns = config.columns
    required = [columns.date, columns.factor]
    if any(column not in data.columns for column in required) or data.empty:
        return []

    data["_fp_date"] = parse_dates_utc(data[columns.date])
    data["_fp_factor_numeric"] = pd.to_numeric(data[columns.factor], errors="coerce")
    data = data[
        data["_fp_date"].notna()
        & data["_fp_factor_numeric"].notna()
        & ~data["_fp_factor_numeric"].isin([float("inf"), float("-inf")])
    ].copy()
    if data.empty:
        return []

    data["_fp_date_key"] = data["_fp_date"].dt.strftime("%Y-%m-%d")
    metrics: list[dict[str, Any]] = []
    for date_key, group in data.groupby("_fp_date_key", sort=True):
        values = group["_fp_factor_numeric"].astype(float)
        stats = _cross_section_stats(str(date_key), values, config)
        metrics.append(stats)

    findings: list[AuditFinding] = []
    findings.extend(_constant_findings(metrics, config))
    findings.extend(_near_constant_findings(metrics, config))
    findings.extend(_outlier_findings(metrics, config))
    findings.extend(_group_feasibility_findings(metrics, config))
    return findings


def _cross_section_stats(date_key: str, values: pd.Series, config: AuditConfig) -> dict[str, Any]:
    valid_count = int(values.count())
    unique_count = int(values.nunique(dropna=True))
    value_counts = values.value_counts(dropna=True, sort=True)
    max_identical_count = int(value_counts.max()) if not value_counts.empty else 0
    max_identical_value_ratio = 0.0 if valid_count == 0 else max_identical_count / valid_count

    q1 = float(values.quantile(0.25)) if valid_count else None
    q3 = float(values.quantile(0.75)) if valid_count else None
    median = float(values.median()) if valid_count else None
    mad = float((values - median).abs().median()) if median is not None else None
    iqr = None if q1 is None or q3 is None else float(q3 - q1)
    std = float(values.std(ddof=0)) if valid_count else None
    outlier_mask, method_zero = _outlier_mask(values, median, q1, q3, mad, iqr, std, config)
    outlier_count = int(outlier_mask.sum())

    return {
        "date": date_key,
        "valid_sample_count": valid_count,
        "unique_value_count": unique_count,
        "mean": float(values.mean()) if valid_count else None,
        "median": median,
        "std": std,
        "min": float(values.min()) if valid_count else None,
        "max": float(values.max()) if valid_count else None,
        "q1": q1,
        "q3": q3,
        "iqr": iqr,
        "mad": mad,
        "maximum_identical_value_ratio": max_identical_value_ratio,
        "outlier_method": config.outlier.method,
        "outlier_threshold": config.outlier.threshold,
        "outlier_count": outlier_count,
        "outlier_rate": 0.0 if valid_count == 0 else outlier_count / valid_count,
        "method_zero": method_zero,
    }


def _outlier_mask(
    values: pd.Series,
    median: float | None,
    q1: float | None,
    q3: float | None,
    mad: float | None,
    iqr: float | None,
    std: float | None,
    config: AuditConfig,
) -> tuple[pd.Series, bool]:
    false_mask = pd.Series(False, index=values.index)
    if values.empty:
        return false_mask, True
    method = config.outlier.method
    threshold = config.outlier.threshold
    if method == "mad":
        if median is None or mad is None or mad == 0:
            return false_mask, True
        return (values - median).abs() / mad > threshold, False
    if method == "iqr":
        if q1 is None or q3 is None or iqr is None or iqr == 0:
            return false_mask, True
        lower = q1 - threshold * iqr
        upper = q3 + threshold * iqr
        return (values < lower) | (values > upper), False
    if std is None or std == 0 or median is None:
        return false_mask, True
    mean = float(values.mean())
    return (values - mean).abs() / std > threshold, False


def _constant_findings(metrics: list[dict[str, Any]], config: AuditConfig) -> list[AuditFinding]:
    constants = [metric for metric in metrics if metric["unique_value_count"] <= 1]
    if not constants:
        return []
    return [
        cross_section_finding(
            "CROSS_SECTION_CONSTANT",
            Severity.ERROR,
            "Some dates have constant factor cross sections.",
            {
                "affected_date_count": len(constants),
                "examples": _limit_examples(constants, config),
            },
        )
    ]


def _near_constant_findings(
    metrics: list[dict[str, Any]], config: AuditConfig
) -> list[AuditFinding]:
    near_constant = [
        metric
        for metric in metrics
        if metric["unique_value_count"] > 1
        and (
            metric["unique_value_count"] < config.thresholds.minimum_unique_values
            or metric["maximum_identical_value_ratio"]
            > config.thresholds.maximum_identical_value_ratio
        )
    ]
    if not near_constant:
        return []
    return [
        cross_section_finding(
            "CROSS_SECTION_NEAR_CONSTANT",
            Severity.WARNING,
            "Some dates have near-constant factor cross sections.",
            {
                "minimum_unique_values": config.thresholds.minimum_unique_values,
                "maximum_identical_value_ratio": config.thresholds.maximum_identical_value_ratio,
                "affected_date_count": len(near_constant),
                "examples": _limit_examples(near_constant, config),
            },
            status=FindingStatus.WARNING,
        )
    ]


def _outlier_findings(metrics: list[dict[str, Any]], config: AuditConfig) -> list[AuditFinding]:
    excessive = [
        metric
        for metric in metrics
        if metric["outlier_rate"] > config.thresholds.maximum_outlier_rate
    ]
    if not excessive:
        return []
    return [
        cross_section_finding(
            "CROSS_SECTION_OUTLIER_RATE",
            Severity.WARNING,
            "Some dates have outlier rates above the configured maximum.",
            {
                "threshold": config.thresholds.maximum_outlier_rate,
                "method": config.outlier.method,
                "method_threshold": config.outlier.threshold,
                "affected_date_count": len(excessive),
                "examples": _limit_examples(excessive, config),
            },
            status=FindingStatus.WARNING,
        )
    ]


def _group_feasibility_findings(
    metrics: list[dict[str, Any]], config: AuditConfig
) -> list[AuditFinding]:
    insufficient = [
        metric
        for metric in metrics
        if metric["unique_value_count"] < config.thresholds.quantile_groups
    ]
    if not insufficient:
        return []
    return [
        cross_section_finding(
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            Severity.ERROR,
            "Some dates cannot form the configured number of quantile groups.",
            {
                "quantile_groups": config.thresholds.quantile_groups,
                "affected_date_count": len(insufficient),
                "examples": _limit_examples(insufficient, config),
            },
        )
    ]


def _limit_examples(items: list[dict[str, Any]], config: AuditConfig) -> list[dict[str, Any]]:
    return items[: config.runtime.max_examples_per_finding]
