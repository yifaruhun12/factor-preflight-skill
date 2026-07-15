"""Coverage and sample stability audit checks for Stage 5."""

from __future__ import annotations

from typing import Any

import pandas as pd

from factor_preflight.date_parsing import parse_dates_utc
from factor_preflight.input_values import parse_universe_member
from factor_preflight.models import AuditConfig, AuditFinding, FindingStatus, Severity


def coverage_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.FAILED,
) -> AuditFinding:
    """Create a stable coverage audit finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="coverage",
        message=message,
        evidence=evidence or {},
    )


def audit_coverage_dataframe(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    """Audit daily coverage, sample stability, universe changes, and date gaps."""
    data = frame.copy(deep=True)
    columns = config.columns
    required = [columns.date, columns.security, columns.factor]
    if any(column not in data.columns for column in required) or data.empty:
        return []

    data["_fp_date"] = parse_dates_utc(data[columns.date])
    data = data[data["_fp_date"].notna()].copy()
    if data.empty:
        return []

    data["_fp_date_key"] = data["_fp_date"].dt.strftime("%Y-%m-%d")
    data["_fp_factor_numeric"] = pd.to_numeric(data[columns.factor], errors="coerce")
    data["_fp_factor_valid"] = data["_fp_factor_numeric"].notna() & data["_fp_factor_numeric"].map(
        lambda value: bool(pd.notna(value) and value not in [float("inf"), float("-inf")])
    )

    universe_column = columns.universe_member
    has_universe_member = universe_column is not None and universe_column in data.columns
    if has_universe_member:
        data["_fp_in_universe"] = data[universe_column].map(_is_universe_member)
        denominator_basis = "universe_member"
    else:
        data["_fp_in_universe"] = True
        denominator_basis = "observed_unique_securities"

    daily_metrics = _daily_metrics(data, config, denominator_basis)
    findings: list[AuditFinding] = []

    if not has_universe_member:
        findings.append(
            coverage_finding(
                "COVERAGE_IMPLIED_DENOMINATOR",
                Severity.INFO,
                (
                    "Coverage denominator uses observed unique securities because "
                    "universe_member is absent."
                ),
                {
                    "denominator_basis": denominator_basis,
                    "date_count": len(daily_metrics),
                },
                status=FindingStatus.PASSED,
            )
        )

    low_coverage = [
        metric
        for metric in daily_metrics
        if metric["coverage_rate"] is not None
        and metric["coverage_rate"] < config.thresholds.minimum_coverage_rate
    ]
    if low_coverage:
        findings.append(
            coverage_finding(
                "COVERAGE_LOW_DAILY_COVERAGE",
                Severity.ERROR,
                "Some dates have coverage below the configured minimum.",
                {
                    "threshold": config.thresholds.minimum_coverage_rate,
                    "affected_date_count": len(low_coverage),
                    "examples": _limit_examples(low_coverage, config),
                },
            )
        )

    low_samples = [
        metric
        for metric in daily_metrics
        if metric["sample_count"] < config.thresholds.minimum_daily_observations
    ]
    if low_samples:
        findings.append(
            coverage_finding(
                "COVERAGE_LOW_SAMPLE_COUNT",
                Severity.ERROR,
                "Some dates have too few valid factor observations.",
                {
                    "threshold": config.thresholds.minimum_daily_observations,
                    "affected_date_count": len(low_samples),
                    "examples": _limit_examples(low_samples, config),
                },
            )
        )

    universe_changes = _universe_changes(daily_metrics, config)
    if universe_changes:
        findings.append(
            coverage_finding(
                "COVERAGE_UNIVERSE_CHANGE",
                Severity.WARNING,
                "Universe size changes exceed the configured threshold.",
                {
                    "threshold": config.thresholds.maximum_universe_change_rate,
                    "affected_transition_count": len(universe_changes),
                    "examples": _limit_examples(universe_changes, config),
                },
                status=FindingStatus.WARNING,
            )
        )

    date_gaps = _date_gaps(data, config)
    if date_gaps:
        findings.append(
            coverage_finding(
                "COVERAGE_DATE_GAP",
                Severity.WARNING,
                "Observation dates contain calendar gaps greater than one day.",
                {
                    "gap_count": len(date_gaps),
                    "examples": _limit_examples(date_gaps, config),
                },
                status=FindingStatus.WARNING,
            )
        )

    return findings


def _daily_metrics(
    data: pd.DataFrame,
    config: AuditConfig,
    denominator_basis: str,
) -> list[dict[str, Any]]:
    metrics: list[dict[str, Any]] = []
    for date_key, group in data.groupby("_fp_date_key", sort=True):
        denominator_group = group[group["_fp_in_universe"]]
        denominator = int(denominator_group[config.columns.security].nunique(dropna=True))
        valid_securities = denominator_group[denominator_group["_fp_factor_valid"]][
            config.columns.security
        ].nunique(dropna=True)
        valid_factor_count = int(valid_securities)
        missing_count = max(denominator - valid_factor_count, 0)
        coverage_rate = None if denominator == 0 else valid_factor_count / denominator
        metrics.append(
            {
                "date": str(date_key),
                "total_records": int(len(group)),
                "unique_securities": int(group[config.columns.security].nunique(dropna=True)),
                "valid_factor_count": valid_factor_count,
                "missing_count": missing_count,
                "coverage_denominator": denominator,
                "coverage_rate": coverage_rate,
                "sample_count": valid_factor_count,
                "denominator_basis": denominator_basis,
            }
        )
    return metrics


def _universe_changes(
    daily_metrics: list[dict[str, Any]],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for previous, current in zip(daily_metrics, daily_metrics[1:], strict=False):
        previous_count = previous["coverage_denominator"]
        current_count = current["coverage_denominator"]
        if previous_count <= 0:
            continue
        change_rate = (current_count - previous_count) / previous_count
        if abs(change_rate) > config.thresholds.maximum_universe_change_rate:
            changes.append(
                {
                    "previous_date": previous["date"],
                    "date": current["date"],
                    "previous_universe_count": previous_count,
                    "current_universe_count": current_count,
                    "change_rate": float(change_rate),
                    "direction": "increase" if change_rate > 0 else "decrease",
                }
            )
    return changes


def _date_gaps(data: pd.DataFrame, config: AuditConfig) -> list[dict[str, Any]]:
    dates = sorted(data["_fp_date"].dt.normalize().drop_duplicates().tolist())
    gaps: list[dict[str, Any]] = []
    for previous, current in zip(dates, dates[1:], strict=False):
        days = int((current - previous).days)
        if days > 1:
            gaps.append(
                {
                    "previous_date": previous.strftime("%Y-%m-%d"),
                    "date": current.strftime("%Y-%m-%d"),
                    "gap_days": days,
                }
            )
    # Keep the complete affected set here. Presentation limits are applied only by
    # _limit_examples at the finding boundary, so a zero example limit cannot
    # suppress COVERAGE_DATE_GAP itself or corrupt its count.
    return gaps


def _is_universe_member(value: Any) -> bool:
    return parse_universe_member(value) is True


def _limit_examples(items: list[dict[str, Any]], config: AuditConfig) -> list[dict[str, Any]]:
    return items[: config.runtime.max_examples_per_finding]
