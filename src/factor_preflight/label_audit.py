"""Forward-return label, IC, and grouping diagnostics for Stage 8."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

import pandas as pd

from factor_preflight.date_parsing import parse_dates_utc
from factor_preflight.models import AuditConfig, AuditFinding, FindingStatus, Severity


def label_finding(
    rule_id: str,
    severity: Severity,
    message: str,
    evidence: dict[str, Any] | None = None,
    status: FindingStatus = FindingStatus.FAILED,
) -> AuditFinding:
    """Create a stable label audit finding."""
    return AuditFinding(
        rule_id=rule_id,
        status=status,
        severity=severity,
        module="label",
        message=message,
        evidence=evidence or {},
    )


def audit_label_dataframe(frame: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    """Audit forward-return labels and compute deterministic IC diagnostics.

    The label module is intentionally diagnostic only. It does not construct
    positions, calculate transaction costs, validate future-return timing, or
    infer investment recommendations.
    """
    columns = config.columns
    if not config.label_analysis.enabled or columns.forward_return is None:
        return []
    if columns.forward_return not in frame.columns or frame.empty:
        return []
    required = [columns.date, columns.security, columns.factor, columns.forward_return]
    if any(column not in frame.columns for column in required):
        return []

    data = frame.copy(deep=True)
    data["_fp_date"] = parse_dates_utc(data[columns.date])
    data["_fp_date_key"] = data["_fp_date"].dt.strftime("%Y-%m-%d")
    data["_fp_security_key"] = data[columns.security].astype("string").str.strip()
    if columns.horizon is not None and columns.horizon in data.columns:
        data["_fp_horizon_key"] = data[columns.horizon].astype("string").fillna("").str.strip()
    data["_fp_factor_numeric"] = pd.to_numeric(data[columns.factor], errors="coerce")
    data["_fp_return_numeric"] = pd.to_numeric(data[columns.forward_return], errors="coerce")

    findings: list[AuditFinding] = []
    findings.extend(_return_numeric_findings(data, config))
    findings.extend(_return_nonfinite_findings(data, config))
    findings.extend(_label_key_alignment_findings(data, config))
    findings.extend(_mixed_horizon_findings(data, config))
    findings.extend(_return_distribution_findings(data, config))

    valid_pairs = data[
        data["_fp_date"].notna()
        & data["_fp_security_key"].notna()
        & (data["_fp_security_key"] != "")
        & _is_finite(data["_fp_factor_numeric"])
        & _is_finite(data["_fp_return_numeric"])
    ].copy()
    if valid_pairs.empty:
        findings.append(
            label_finding(
                "LABEL_IC_NOT_COMPUTABLE",
                Severity.WARNING,
                "No valid factor-return pairs are available for IC computation.",
                {"reason": "no_valid_pairs"},
                status=FindingStatus.WARNING,
            )
        )
        return findings

    daily = _daily_ic_metrics(valid_pairs, config)
    findings.extend(_insufficient_pair_findings(daily, config))
    findings.extend(_ic_not_computable_findings(daily, config))
    summary = _ic_summary(daily, config)
    if summary is not None:
        findings.append(
            label_finding(
                "LABEL_IC_SUMMARY",
                Severity.INFO,
                "Daily IC diagnostics were computed.",
                summary,
                status=FindingStatus.PASSED,
            )
        )

    if config.label_analysis.calculate_quantile_returns:
        quantile = _quantile_return_summary(valid_pairs, config)
        no_eligible_dates = quantile["used_date_count"] == 0
        findings.append(
            label_finding(
                "LABEL_QUANTILE_RETURNS",
                Severity.WARNING if no_eligible_dates else Severity.INFO,
                (
                    "No date formed the requested quantile groups."
                    if no_eligible_dates
                    else "Quantile group forward-return diagnostics were computed."
                ),
                quantile,
                status=(FindingStatus.WARNING if no_eligible_dates else FindingStatus.PASSED),
            )
        )
    return findings


def _is_blank_like(series: pd.Series) -> pd.Series:
    return series.isna() | series.astype("string").str.strip().isin(
        ["", "nan", "NaN", "None", "null"]
    )


def _is_finite(series: pd.Series) -> pd.Series:
    return series.notna() & ~series.isin([float("inf"), float("-inf")])


def _return_numeric_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    column = config.columns.forward_return
    assert column is not None
    blank = _is_blank_like(data[column])
    parsed = data["_fp_return_numeric"]
    parse_failed = parsed.isna() & ~blank
    if not parse_failed.any():
        return []
    return [
        label_finding(
            "LABEL_RETURN_NUMERIC",
            Severity.ERROR,
            "Some forward return values cannot be converted to numeric values.",
            {
                "column": column,
                "invalid_count": int(parse_failed.sum()),
                "examples": _examples_from_mask(data, parse_failed, config),
            },
        )
    ]


def _return_nonfinite_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    column = config.columns.forward_return
    assert column is not None
    parsed = data["_fp_return_numeric"]
    blank = _is_blank_like(data[column])
    missing = parsed.isna() & blank
    infinite = parsed.isin([float("inf"), float("-inf")])
    if not missing.any() and not infinite.any():
        return []
    return [
        label_finding(
            "LABEL_RETURN_NONFINITE",
            Severity.ERROR,
            "Some forward return labels are missing, NaN, or infinite.",
            {
                "column": column,
                "missing_count": int(missing.sum()),
                "infinite_count": int(infinite.sum()),
                "positive_infinity_count": int((parsed == float("inf")).sum()),
                "negative_infinity_count": int((parsed == float("-inf")).sum()),
                "examples": _examples_from_mask(data, missing | infinite, config),
            },
        )
    ]


def _label_key_alignment_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    keyed = data[
        data["_fp_date_key"].notna()
        & data["_fp_security_key"].notna()
        & (data["_fp_security_key"] != "")
    ].copy()
    if keyed.empty:
        return []
    duplicates = keyed.duplicated(["_fp_date_key", "_fp_security_key"], keep=False)
    if not duplicates.any():
        return []

    examples: list[dict[str, Any]] = []
    for (date_key, security_key), group in keyed[duplicates].groupby(
        ["_fp_date_key", "_fp_security_key"], sort=True
    ):
        returns = [
            _safe_float(value)
            for value in sorted(group["_fp_return_numeric"].dropna().astype(float).unique())
        ]
        examples.append(
            {
                "date": str(date_key),
                "security_id": str(security_key),
                "record_count": int(len(group)),
                "unique_forward_return_count": len(returns),
                "forward_return_values": returns[: config.runtime.max_examples_per_finding],
            }
        )
    return [
        label_finding(
            "LABEL_KEY_ALIGNMENT",
            Severity.ERROR,
            "Forward return labels are not one-to-one by the configured primary key.",
            {
                "primary_key": [config.columns.date, config.columns.security],
                "duplicate_key_group_count": len(examples),
                "examples": examples[: config.runtime.max_examples_per_finding],
            },
        )
    ]


def _mixed_horizon_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    horizon_column = config.columns.horizon
    if horizon_column is None or horizon_column not in data.columns:
        return []
    values = sorted(
        str(value)
        for value in data[horizon_column].dropna().astype("string").str.strip().unique()
        if str(value) != ""
    )
    if len(values) <= 1:
        return []
    return [
        label_finding(
            "LABEL_MIXED_HORIZON",
            Severity.WARNING,
            "Multiple forward-return horizons appear in one audit run.",
            {"horizon_column": horizon_column, "horizon_count": len(values), "horizons": values},
            status=FindingStatus.WARNING,
        )
    ]


def _return_distribution_findings(data: pd.DataFrame, config: AuditConfig) -> list[AuditFinding]:
    finite_returns = data.loc[_is_finite(data["_fp_return_numeric"]), "_fp_return_numeric"].astype(
        float
    )
    if len(finite_returns) < 2:
        return []
    mask, method_zero = _return_outlier_mask(finite_returns, config)
    outlier_count = int(mask.sum())
    outlier_rate = outlier_count / len(finite_returns)
    if outlier_rate <= config.thresholds.maximum_outlier_rate:
        return []
    return [
        label_finding(
            "LABEL_RETURN_DISTRIBUTION",
            Severity.WARNING,
            "Forward return distribution has an excessive outlier rate.",
            {
                "method": config.outlier.method,
                "method_threshold": config.outlier.threshold,
                "maximum_outlier_rate": config.thresholds.maximum_outlier_rate,
                "valid_return_count": int(len(finite_returns)),
                "outlier_count": outlier_count,
                "outlier_rate": _safe_float(outlier_rate),
                "mean": _safe_float(float(finite_returns.mean())),
                "std": _safe_float(float(finite_returns.std(ddof=0))),
                "min": _safe_float(float(finite_returns.min())),
                "max": _safe_float(float(finite_returns.max())),
                "method_zero": method_zero,
            },
            status=FindingStatus.WARNING,
        )
    ]


def _return_outlier_mask(values: pd.Series, config: AuditConfig) -> tuple[pd.Series, bool]:
    false_mask = pd.Series(False, index=values.index)
    method = config.outlier.method
    threshold = config.outlier.threshold
    median = float(values.median())
    if method == "mad":
        mad = float((values - median).abs().median())
        if mad == 0:
            return false_mask, True
        return (values - median).abs() / mad > threshold, False
    if method == "iqr":
        q1 = float(values.quantile(0.25))
        q3 = float(values.quantile(0.75))
        iqr = q3 - q1
        if iqr == 0:
            return false_mask, True
        return (values < q1 - threshold * iqr) | (values > q3 + threshold * iqr), False
    std = float(values.std(ddof=0))
    if std == 0:
        return false_mask, True
    mean = float(values.mean())
    return (values - mean).abs() / std > threshold, False


def _daily_ic_metrics(valid_pairs: pd.DataFrame, config: AuditConfig) -> list[dict[str, Any]]:
    daily: list[dict[str, Any]] = []
    has_horizon = "_fp_horizon_key" in valid_pairs.columns
    for date_key, group in valid_pairs.groupby("_fp_date_key", sort=True, dropna=False):
        # The original DataFrame index and physical row order are never business
        # inputs to an IC calculation.  Numeric columns complete the ordering for
        # malformed duplicate keys without silently deduplicating observations.
        ordered = group.sort_values(
            [
                "_fp_date_key",
                *(["_fp_horizon_key"] if has_horizon else []),
                "_fp_security_key",
                "_fp_factor_numeric",
                "_fp_return_numeric",
            ],
            kind="mergesort",
        )
        factor_values = ordered["_fp_factor_numeric"].astype(float).tolist()
        return_values = ordered["_fp_return_numeric"].astype(float).tolist()
        valid_pair_count = len(factor_values)
        factor_unique = len(set(factor_values))
        return_unique = len(set(return_values))
        reasons: list[str] = []
        if valid_pair_count < 2:
            reasons.append("fewer_than_two_valid_pairs")
        if factor_unique < 2:
            reasons.append("constant_factor")
        if return_unique < 2:
            reasons.append("constant_forward_return")

        pearson = None
        rank_ic = None
        if not reasons:
            if config.label_analysis.calculate_pearson_ic:
                pearson = _canonical_ic_value(deterministic_pearson(factor_values, return_values))
            if config.label_analysis.calculate_rank_ic:
                rank_ic = _canonical_ic_value(
                    deterministic_pearson(
                        _average_ranks(factor_values),
                        _average_ranks(return_values),
                    )
                )
        if (
            not reasons
            and (
                config.label_analysis.calculate_pearson_ic
                or config.label_analysis.calculate_rank_ic
            )
            and pearson is None
            and rank_ic is None
        ):
            reasons.append("numerical_variance_not_computable")
        item: dict[str, Any] = {
            "date": str(date_key),
            "valid_pair_count": valid_pair_count,
            "factor_unique_count": factor_unique,
            "return_unique_count": return_unique,
            "pearson_ic": pearson,
            "spearman_rank_ic": rank_ic,
            "not_computable_reasons": reasons,
        }
        daily.append(item)
    return daily


def deterministic_pearson(x: Sequence[float], y: Sequence[float]) -> float | None:
    """Compute a finite Pearson correlation with a fixed reduction order.

    Correlation is invariant to positive scale changes, so each input is scaled
    before the two-pass calculation.  This prevents finite extreme values from
    overflowing the covariance accumulation while retaining a deterministic
    calculation for normal inputs.
    """
    if len(x) != len(y) or len(x) < 2:
        return None
    try:
        x_values = [float(value) for value in x]
        y_values = [float(value) for value in y]
    except (TypeError, ValueError):
        return None
    if not all(math.isfinite(value) for value in [*x_values, *y_values]):
        return None

    x_scale = max(abs(value) for value in x_values)
    y_scale = max(abs(value) for value in y_values)
    if x_scale == 0.0 or y_scale == 0.0:
        return None
    scaled_x = [value / x_scale for value in x_values]
    scaled_y = [value / y_scale for value in y_values]
    count = len(scaled_x)
    mean_x = math.fsum(scaled_x) / count
    mean_y = math.fsum(scaled_y) / count
    centered_x = [value - mean_x for value in scaled_x]
    centered_y = [value - mean_y for value in scaled_y]
    covariance = math.fsum(
        left * right for left, right in zip(centered_x, centered_y, strict=True)
    )
    variance_x = math.fsum(value * value for value in centered_x)
    variance_y = math.fsum(value * value for value in centered_y)
    if variance_x <= 0.0 or variance_y <= 0.0:
        return None
    denominator = math.sqrt(variance_x) * math.sqrt(variance_y)
    if denominator == 0.0 or not math.isfinite(denominator):
        return None
    correlation = covariance / denominator
    if not math.isfinite(correlation):
        return None
    # Rounding can place a mathematically bounded correlation just beyond a
    # boundary. Clamp only to the mathematical domain; precision is normalized
    # separately when exposing IC diagnostics.
    correlation = min(1.0, max(-1.0, correlation))
    return 0.0 if correlation == 0.0 else correlation


def _average_ranks(values: Sequence[float]) -> list[float]:
    """Return order-invariant average ranks without ``rank(method='first')``."""
    ranks = [0.0] * len(values)
    ordered_indices = sorted(range(len(values)), key=lambda index: values[index])
    position = 0
    while position < len(ordered_indices):
        end = position + 1
        current_value = values[ordered_indices[position]]
        while end < len(ordered_indices) and values[ordered_indices[end]] == current_value:
            end += 1
        average_rank = (position + 1 + end) / 2.0
        for index in ordered_indices[position:end]:
            ranks[index] = average_rank
        position = end
    return ranks


def _canonical_ic_value(value: float | None) -> float | None:
    """Apply the documented IC output precision and remove negative zero."""
    if value is None or not math.isfinite(value):
        return None
    rounded = round(value, 12)
    return 0.0 if rounded == 0.0 else rounded


def _insufficient_pair_findings(
    daily: list[dict[str, Any]], config: AuditConfig
) -> list[AuditFinding]:
    insufficient = [
        item
        for item in daily
        if item["valid_pair_count"] < config.thresholds.minimum_ic_observations
    ]
    if not insufficient:
        return []
    return [
        label_finding(
            "LABEL_INSUFFICIENT_IC_PAIRS",
            Severity.WARNING,
            "Some dates have fewer valid factor-return pairs than the IC threshold.",
            {
                "minimum_ic_observations": config.thresholds.minimum_ic_observations,
                "affected_date_count": len(insufficient),
                "examples": insufficient[: config.runtime.max_examples_per_finding],
            },
            status=FindingStatus.WARNING,
        )
    ]


def _ic_not_computable_findings(
    daily: list[dict[str, Any]], config: AuditConfig
) -> list[AuditFinding]:
    not_computable = [item for item in daily if item["not_computable_reasons"]]
    if not not_computable:
        return []
    return [
        label_finding(
            "LABEL_IC_NOT_COMPUTABLE",
            Severity.WARNING,
            "IC cannot be computed for some dates.",
            {
                "affected_date_count": len(not_computable),
                "examples": not_computable[: config.runtime.max_examples_per_finding],
            },
            status=FindingStatus.WARNING,
        )
    ]


def _ic_summary(daily: list[dict[str, Any]], config: AuditConfig) -> dict[str, Any] | None:
    pearson_values = [
        item["pearson_ic"] for item in daily if isinstance(item.get("pearson_ic"), float)
    ]
    rank_values = [
        item["spearman_rank_ic"]
        for item in daily
        if isinstance(item.get("spearman_rank_ic"), float)
    ]
    if not pearson_values and not rank_values:
        return None
    return {
        "minimum_ic_observations": config.thresholds.minimum_ic_observations,
        "daily": daily[: config.runtime.max_examples_per_finding],
        "pearson": _ic_aggregate(pearson_values),
        "spearman_rank": _ic_aggregate(rank_values),
    }


def _ic_aggregate(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "ic_mean": None,
            "ic_std": None,
            "icir": None,
            "positive_ratio": None,
            "effective_date_count": 0,
        }
    mean = math.fsum(values) / len(values)
    variance = math.fsum((value - mean) ** 2 for value in values) / len(values)
    std = math.sqrt(variance)
    return {
        "ic_mean": _canonical_ic_value(mean),
        "ic_std": _canonical_ic_value(std),
        "icir": _canonical_ic_value(mean / std) if std != 0 else None,
        "positive_ratio": _canonical_ic_value(sum(value > 0 for value in values) / len(values)),
        "effective_date_count": len(values),
    }


def _quantile_return_summary(valid_pairs: pd.DataFrame, config: AuditConfig) -> dict[str, Any]:
    group_count = config.thresholds.quantile_groups
    pieces: list[pd.DataFrame] = []
    skipped_dates: list[dict[str, Any]] = []
    for date_key, group in valid_pairs.groupby("_fp_date_key", sort=True):
        valid_pair_count = int(len(group))
        unique_count = int(group["_fp_factor_numeric"].nunique(dropna=True))
        if valid_pair_count < group_count:
            skipped_dates.append(
                {
                    "date": str(date_key),
                    "valid_pair_count": valid_pair_count,
                    "unique_factor_count": unique_count,
                    "requested_group_count": group_count,
                    "effective_group_count": None,
                    "reason": "insufficient_valid_pairs",
                }
            )
            continue
        if unique_count < group_count:
            skipped_dates.append(
                {
                    "date": str(date_key),
                    "valid_pair_count": valid_pair_count,
                    "unique_factor_count": unique_count,
                    "requested_group_count": group_count,
                    "effective_group_count": None,
                    "reason": "insufficient_unique_factor_values",
                }
            )
            continue

        ranked = group["_fp_factor_numeric"].rank(method="average")
        quantile_groups = pd.qcut(ranked, group_count, labels=False, duplicates="drop")
        effective_group_count = int(quantile_groups.nunique(dropna=True))
        if quantile_groups.isna().any() or effective_group_count != group_count:
            skipped_dates.append(
                {
                    "date": str(date_key),
                    "valid_pair_count": valid_pair_count,
                    "unique_factor_count": unique_count,
                    "requested_group_count": group_count,
                    "effective_group_count": effective_group_count,
                    "reason": "insufficient_effective_quantile_groups",
                }
            )
            continue

        assigned = group.copy()
        assigned["_fp_quantile_group"] = quantile_groups.astype(int) + 1
        pieces.append(assigned)

    if pieces:
        assigned_all = pd.concat(pieces, ignore_index=True).sort_values(
            [
                "_fp_date_key",
                "_fp_quantile_group",
                "_fp_factor_numeric",
                "_fp_security_key",
                "_fp_return_numeric",
            ],
            kind="mergesort",
        )
        group_means = (
            assigned_all.groupby("_fp_quantile_group", sort=True)["_fp_return_numeric"]
            .mean()
            .astype(float)
        )
    else:
        assigned_all = valid_pairs.iloc[0:0].copy()
        group_means = pd.Series(dtype="float64")
    quantile_returns = [
        {"group": int(group), "average_forward_return": _safe_float(float(value))}
        for group, value in group_means.items()
    ]
    values = [item["average_forward_return"] for item in quantile_returns]
    diffs: list[float] = []
    for left, right in zip(values, values[1:], strict=False):
        if left is not None and right is not None:
            diffs.append(right - left)
    monotonicity_score = None
    if diffs:
        nonnegative = sum(diff >= 0 for diff in diffs)
        nonpositive = sum(diff <= 0 for diff in diffs)
        monotonicity_score = _safe_float(max(nonnegative, nonpositive) / len(diffs))

    return {
        "quantile_groups": group_count,
        "tie_policy": "average_rank_keep_ties",
        "assigned_observation_count": int(len(assigned_all)),
        "used_date_count": int(assigned_all["_fp_date_key"].nunique()),
        "skipped_date_count": len(skipped_dates),
        "skipped_examples": skipped_dates[: config.runtime.max_examples_per_finding],
        "group_returns": quantile_returns,
        "monotonicity_score": monotonicity_score,
    }


def _examples_from_mask(
    data: pd.DataFrame, mask: pd.Series, config: AuditConfig
) -> list[dict[str, Any]]:
    examples: list[dict[str, Any]] = []
    for index, row in data.loc[mask].head(config.runtime.max_examples_per_finding).iterrows():
        examples.append(
            {
                "row_index": int(index),
                "date": None if pd.isna(row.get("_fp_date_key")) else str(row.get("_fp_date_key")),
                "security_id": None
                if pd.isna(row.get("_fp_security_key"))
                else str(row.get("_fp_security_key")),
                "value": None
                if pd.isna(row.get(config.columns.forward_return))
                else str(row.get(config.columns.forward_return)),
            }
        )
    return examples


def _safe_float(value: float) -> float | None:
    if pd.isna(value) or value in [float("inf"), float("-inf")]:
        return None
    return float(value)
