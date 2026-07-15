"""Time-series stability audit checks for Stage 7."""

from __future__ import annotations

from typing import Any

import pandas as pd

from factor_preflight.date_parsing import parse_dates_utc
from factor_preflight.models import AuditConfig, AuditFinding, FindingStatus, Severity


def time_series_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.WARNING,
) -> AuditFinding:
    """Create a stable time-series audit finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="time_series",
        message=message,
        evidence=evidence or {},
    )


def audit_time_series_dataframe(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    """Audit security-level and market-level time-series stability."""
    data = frame.copy(deep=True)
    columns = config.columns
    required = [columns.date, columns.security, columns.factor]
    if any(column not in data.columns for column in required) or data.empty:
        return []

    data["_fp_row_order"] = range(len(data))
    data["_fp_date"] = parse_dates_utc(data[columns.date])
    data["_fp_factor_numeric"] = pd.to_numeric(data[columns.factor], errors="coerce")
    data["_fp_factor_finite"] = data["_fp_factor_numeric"].notna() & ~data[
        "_fp_factor_numeric"
    ].isin([float("inf"), float("-inf")])
    data = data[data["_fp_date"].notna() & data[columns.security].notna()].copy()
    if data.empty:
        return []
    data["_fp_security"] = data[columns.security].astype("string")
    data["_fp_date_key"] = data["_fp_date"].dt.strftime("%Y-%m-%d")

    findings: list[AuditFinding] = []
    findings.extend(_date_order_findings(data, config))
    ordered = data.sort_values(["_fp_security", "_fp_date", "_fp_row_order"], kind="mergesort")
    findings.extend(_stale_factor_findings(ordered, config))
    findings.extend(_missing_streak_findings(ordered, config))
    findings.extend(_security_stale_findings(ordered, config))
    findings.extend(_frequency_findings(ordered, config))
    findings.extend(_market_shift_findings(data, config))
    findings.extend(_date_span_findings(data, config))
    return findings


def _date_order_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    examples: list[dict[str, Any]] = []
    for security, group in data.sort_values(
        ["_fp_security", "_fp_row_order"], kind="mergesort"
    ).groupby("_fp_security", sort=True):
        previous_date = None
        previous_row = None
        for _, row in group.iterrows():
            current_date = row["_fp_date"]
            if previous_date is not None and current_date < previous_date:
                assert previous_row is not None
                examples.append(
                    {
                        "security_id": str(security),
                        "previous_row_index": int(previous_row),
                        "row_index": int(row["_fp_row_order"]),
                        "previous_date": previous_date.strftime("%Y-%m-%d"),
                        "date": current_date.strftime("%Y-%m-%d"),
                    }
                )
                break
            previous_date = current_date
            previous_row = row["_fp_row_order"]
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_DATE_ORDER",
            Severity.WARNING,
            "Some securities have dates that move backward in input order.",
            {
                "affected_security_count": len(examples),
                "examples": _limit_examples(examples, config),
            },
        )
    ]


def _stale_factor_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    examples: list[dict[str, Any]] = []
    tolerance = config.time_series.equality_tolerance
    threshold = config.time_series.maximum_stale_observations
    for security, group in data.groupby("_fp_security", sort=True):
        run_start_date = None
        run_start_row = None
        previous_value = None
        run_length = 0
        for _, row in group.iterrows():
            if not bool(row["_fp_factor_finite"]):
                if config.time_series.missing_breaks_streak:
                    previous_value = None
                    run_length = 0
                    run_start_date = None
                    run_start_row = None
                continue
            current_value = float(row["_fp_factor_numeric"])
            if previous_value is not None and abs(current_value - previous_value) <= tolerance:
                run_length += 1
            else:
                run_length = 1
                run_start_date = row["_fp_date"]
                run_start_row = row["_fp_row_order"]
            previous_value = current_value
            if run_length > threshold:
                assert run_start_date is not None
                assert run_start_row is not None
                examples.append(
                    {
                        "security_id": str(security),
                        "start_date": run_start_date.strftime("%Y-%m-%d"),
                        "end_date": row["_fp_date"].strftime("%Y-%m-%d"),
                        "start_row_index": int(run_start_row),
                        "end_row_index": int(row["_fp_row_order"]),
                        "stale_observation_count": int(run_length),
                        "value": current_value,
                    }
                )
                break
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_STALE_FACTOR",
            Severity.WARNING,
            "Some securities have factor values unchanged for too many observations.",
            {
                "threshold": threshold,
                "equality_tolerance": tolerance,
                "affected_security_count": len(examples),
                "examples": _limit_examples(examples, config),
            },
        )
    ]


def _missing_streak_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    examples: list[dict[str, Any]] = []
    threshold = config.time_series.maximum_stale_observations
    for security, group in data.groupby("_fp_security", sort=True):
        run_start_date = None
        run_start_row = None
        run_length = 0
        for _, row in group.iterrows():
            if not bool(row["_fp_factor_finite"]):
                if run_length == 0:
                    run_start_date = row["_fp_date"]
                    run_start_row = row["_fp_row_order"]
                run_length += 1
            else:
                run_length = 0
                run_start_date = None
                run_start_row = None
            if run_length > threshold:
                assert run_start_date is not None
                assert run_start_row is not None
                examples.append(
                    {
                        "security_id": str(security),
                        "start_date": run_start_date.strftime("%Y-%m-%d"),
                        "end_date": row["_fp_date"].strftime("%Y-%m-%d"),
                        "start_row_index": int(run_start_row),
                        "end_row_index": int(row["_fp_row_order"]),
                        "missing_observation_count": int(run_length),
                    }
                )
                break
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_MISSING_STREAK",
            Severity.WARNING,
            "Some securities have too many consecutive missing factor observations.",
            {
                "threshold": threshold,
                "affected_security_count": len(examples),
                "examples": _limit_examples(examples, config),
            },
        )
    ]


def _security_stale_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    examples: list[dict[str, Any]] = []
    threshold = config.time_series.distribution_shift_window
    for security, group in data.groupby("_fp_security", sort=True):
        unique_dates = sorted(group["_fp_date"].dt.normalize().drop_duplicates().tolist())
        for previous, current in zip(unique_dates, unique_dates[1:], strict=False):
            gap_days = int((current - previous).days)
            if gap_days > threshold:
                examples.append(
                    {
                        "security_id": str(security),
                        "previous_date": previous.strftime("%Y-%m-%d"),
                        "date": current.strftime("%Y-%m-%d"),
                        "gap_days": gap_days,
                    }
                )
                break
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_SECURITY_STALE",
            Severity.WARNING,
            "Some securities have long gaps without new records.",
            {
                "gap_days_threshold": threshold,
                "affected_security_count": len(examples),
                "examples": _limit_examples(examples, config),
            },
        )
    ]


def _frequency_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    examples: list[dict[str, Any]] = []
    for security, group in data.groupby("_fp_security", sort=True):
        unique_dates = sorted(group["_fp_date"].dt.normalize().drop_duplicates().tolist())
        intervals = sorted(
            {
                int((current - previous).days)
                for previous, current in zip(unique_dates, unique_dates[1:], strict=False)
            }
        )
        intervals = [interval for interval in intervals if interval > 0]
        if len(intervals) > 1:
            examples.append({"security_id": str(security), "observed_intervals_days": intervals})
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_FREQUENCY_UNSTABLE",
            Severity.WARNING,
            "Some securities have unstable observation frequency.",
            {
                "affected_security_count": len(examples),
                "examples": _limit_examples(examples, config),
            },
        )
    ]


def _market_shift_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    valid = data[data["_fp_factor_finite"]].copy()
    if valid.empty:
        return []
    daily = (
        valid.groupby("_fp_date_key", sort=True)["_fp_factor_numeric"]
        .agg(daily_mean="mean", daily_std=lambda series: float(series.std(ddof=0)))
        .reset_index()
        .rename(columns={"_fp_date_key": "date"})
    )
    window = config.time_series.distribution_shift_window
    threshold = config.time_series.distribution_shift_threshold
    if len(daily) <= window:
        return []

    mean_examples: list[dict[str, Any]] = []
    std_examples: list[dict[str, Any]] = []
    distribution_examples: list[dict[str, Any]] = []
    for idx in range(window, len(daily)):
        history = daily.iloc[idx - window : idx]
        current = daily.iloc[idx]
        mean_score = _shift_score(float(current["daily_mean"]), history["daily_mean"])
        std_score = _shift_score(float(current["daily_std"]), history["daily_std"])
        if mean_score > threshold:
            mean_examples.append(
                {
                    "date": str(current["date"]),
                    "daily_mean": float(current["daily_mean"]),
                    "shift_score": mean_score,
                    "window": window,
                }
            )
        if std_score > threshold:
            std_examples.append(
                {
                    "date": str(current["date"]),
                    "daily_std": float(current["daily_std"]),
                    "shift_score": std_score,
                    "window": window,
                }
            )
        if max(mean_score, std_score) > threshold:
            distribution_examples.append(
                {
                    "date": str(current["date"]),
                    "mean_shift_score": mean_score,
                    "std_shift_score": std_score,
                    "window": window,
                }
            )

    findings: list[AuditFinding] = []
    if mean_examples:
        findings.append(
            time_series_finding(
                "TIME_SERIES_MEAN_SHIFT",
                Severity.WARNING,
                "Daily cross-sectional mean shifts relative to rolling history.",
                {"threshold": threshold, "examples": _limit_examples(mean_examples, config)},
            )
        )
    if std_examples:
        findings.append(
            time_series_finding(
                "TIME_SERIES_STD_SHIFT",
                Severity.WARNING,
                "Daily cross-sectional standard deviation shifts relative to rolling history.",
                {"threshold": threshold, "examples": _limit_examples(std_examples, config)},
            )
        )
    if distribution_examples:
        findings.append(
            time_series_finding(
                "TIME_SERIES_DISTRIBUTION_SHIFT",
                Severity.WARNING,
                "Daily factor distribution shifts relative to rolling history.",
                {
                    "threshold": threshold,
                    "examples": _limit_examples(distribution_examples, config),
                },
            )
        )
    return findings


def _date_span_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    threshold = config.time_series.distribution_shift_window
    dates = sorted(data["_fp_date"].dt.normalize().drop_duplicates().tolist())
    examples: list[dict[str, Any]] = []
    for previous, current in zip(dates, dates[1:], strict=False):
        gap_days = int((current - previous).days)
        if gap_days > threshold:
            examples.append(
                {
                    "previous_date": previous.strftime("%Y-%m-%d"),
                    "date": current.strftime("%Y-%m-%d"),
                    "gap_days": gap_days,
                }
            )
    if not examples:
        return []
    return [
        time_series_finding(
            "TIME_SERIES_DATE_SPAN",
            Severity.WARNING,
            "Market-level observation dates contain unusually large calendar gaps.",
            {"gap_days_threshold": threshold, "examples": _limit_examples(examples, config)},
        )
    ]


def _shift_score(current: float, history: pd.Series) -> float:
    history_mean = float(history.mean())
    history_std = float(history.std(ddof=0))
    if history_std == 0:
        return 0.0 if current == history_mean else abs(current - history_mean)
    return abs(current - history_mean) / history_std


def _limit_examples(items: list[dict[str, Any]], config: AuditConfig) -> list[dict[str, Any]]:
    return items[: config.runtime.max_examples_per_finding]
