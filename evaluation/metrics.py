"""Independent scoring helpers for complete golden finding contracts."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

FindingKey = tuple[str, str, str]


def finding_key(finding: Mapping[str, Any]) -> FindingKey:
    """Return the classification key used by the golden evaluator."""
    return (
        str(finding["rule_id"]),
        str(finding["status"]),
        str(finding["severity"]),
    )


def score_finding_sets(
    expected_findings: Iterable[Mapping[str, Any]],
    actual_findings: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    """Score complete finding multisets and expose exact TP, FP, and FN instances."""
    expected = Counter(finding_key(item) for item in expected_findings)
    actual = Counter(finding_key(item) for item in actual_findings)
    true_positive = expected & actual
    false_positive = actual - expected
    false_negative = expected - actual
    return {
        "true_positive": sum(true_positive.values()),
        "false_positive": sum(false_positive.values()),
        "false_negative": sum(false_negative.values()),
        "exact": expected == actual,
        "false_positive_findings": _expand_counter(false_positive),
        "false_negative_findings": _expand_counter(false_negative),
    }


def counter_exact(
    expected_findings: Iterable[Mapping[str, Any]],
    actual_findings: Iterable[Mapping[str, Any]],
    fields: tuple[str, ...],
) -> bool:
    """Compare a selected multiset projection such as rule IDs or severities."""
    expected = Counter(tuple(str(item[field]) for field in fields) for item in expected_findings)
    actual = Counter(tuple(str(item[field]) for field in fields) for item in actual_findings)
    return expected == actual


def evidence_contains(actual: Any, expected: Any) -> bool:
    """Match explicitly declared evidence predicates without requiring incidental fields."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and evidence_contains(actual[key], value)
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        return isinstance(actual, list) and all(item in actual for item in expected)
    return bool(actual == expected)


def evidence_contract_exact(
    expected_findings: Iterable[Mapping[str, Any]],
    actual_findings: Iterable[Mapping[str, Any]],
) -> bool:
    """Validate evidence predicates for every expected finding after key matching."""
    actual_by_key: dict[FindingKey, list[Mapping[str, Any]]] = {}
    for finding in actual_findings:
        actual_by_key.setdefault(finding_key(finding), []).append(finding)

    for expected in expected_findings:
        candidates = actual_by_key.get(finding_key(expected), [])
        if not candidates:
            return False
        expected_evidence = expected.get("evidence", {})
        if not any(
            evidence_contains(item.get("evidence", {}), expected_evidence) for item in candidates
        ):
            return False
    return True


def precision_recall_f1(
    true_positive: int, false_positive: int, false_negative: int
) -> dict[str, float]:
    """Calculate micro-averaged finding classification metrics."""
    precision_denominator = true_positive + false_positive
    recall_denominator = true_positive + false_negative
    precision = true_positive / precision_denominator if precision_denominator else 0.0
    recall = true_positive / recall_denominator if recall_denominator else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def _expand_counter(counter: Counter[FindingKey]) -> list[dict[str, str]]:
    return [
        {"rule_id": key[0], "status": key[1], "severity": key[2]}
        for key in sorted(counter)
        for _ in range(counter[key])
    ]
