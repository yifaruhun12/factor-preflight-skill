"""Pydantic models for FactorPreflight configuration, outputs, and errors."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class FactorPreflightModel(BaseModel):
    """Base model with deterministic validation defaults."""

    model_config = ConfigDict(extra="forbid", use_enum_values=True)


class Severity(StrEnum):
    """Finding severity ordered by audit impact."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    """Stable status values for audit findings."""

    PASSED = "passed"
    WARNING = "warning"
    FAILED = "failed"
    SKIPPED = "skipped"


class ColumnMapping(FactorPreflightModel):
    """Logical-to-physical input column mapping."""

    date: str = Field(default="date", min_length=1)
    security: str = Field(default="security_id", min_length=1)
    factor: str = Field(default="factor_value", min_length=1)
    forward_return: str | None = "forward_return"
    industry: str | None = "industry"
    market_cap: str | None = "market_cap"
    universe_member: str | None = "universe_member"
    horizon: str | None = "horizon"

    @field_validator("*")
    @classmethod
    def strip_column_names(cls, value: str | None) -> str | None:
        """Reject blank column names while preserving explicit optional nulls."""
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("column names must not be blank")
        return stripped


class ThresholdConfig(FactorPreflightModel):
    """Configurable numeric thresholds shared by audit modules."""

    minimum_daily_observations: int = Field(default=50, ge=1)
    minimum_coverage_rate: float = Field(default=0.90, ge=0.0, le=1.0)
    minimum_unique_values: int = Field(default=10, ge=1)
    maximum_missing_rate: float = Field(default=0.05, ge=0.0, le=1.0)
    maximum_outlier_rate: float = Field(default=0.02, ge=0.0, le=1.0)
    maximum_identical_value_ratio: float = Field(default=0.20, ge=0.0, le=1.0)
    maximum_universe_change_rate: float = Field(default=0.30, ge=0.0, le=1.0)
    minimum_ic_observations: int = Field(default=30, ge=2)
    quantile_groups: int = Field(default=5, ge=2)


class OutlierConfig(FactorPreflightModel):
    """Outlier detection configuration."""

    method: Literal["mad", "iqr", "zscore"] = "mad"
    threshold: float = Field(default=5.0, gt=0.0)


class TimeSeriesConfig(FactorPreflightModel):
    """Time-series stability configuration."""

    maximum_stale_observations: int = Field(default=20, ge=1)
    equality_tolerance: float = Field(default=1.0e-12, ge=0.0)
    missing_breaks_streak: bool = True
    distribution_shift_window: int = Field(default=20, ge=2)
    distribution_shift_threshold: float = Field(default=5.0, gt=0.0)


class LabelAnalysisConfig(FactorPreflightModel):
    """Return label and IC diagnostics configuration."""

    enabled: bool = True
    calculate_pearson_ic: bool = True
    calculate_rank_ic: bool = True
    calculate_quantile_returns: bool = True


class RuntimeConfig(FactorPreflightModel):
    """Runtime behavior that affects execution and output volume."""

    strict: bool = False
    max_examples_per_finding: int = Field(default=20, ge=0)


class AuditConfig(FactorPreflightModel):
    """Top-level audit configuration."""

    columns: ColumnMapping = Field(default_factory=ColumnMapping)
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    outlier: OutlierConfig = Field(default_factory=OutlierConfig)
    time_series: TimeSeriesConfig = Field(default_factory=TimeSeriesConfig)
    label_analysis: LabelAnalysisConfig = Field(default_factory=LabelAnalysisConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)


class AuditFinding(FactorPreflightModel):
    """Machine-readable audit finding."""

    rule_id: str
    status: FindingStatus
    severity: Severity
    message: str
    module: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class AuditSummary(FactorPreflightModel):
    """High-level audit summary."""

    status: FindingStatus = FindingStatus.SKIPPED
    row_count: int | None = Field(default=None, ge=0)
    column_count: int | None = Field(default=None, ge=0)
    total_findings: int = 0
    failed_findings: int = 0
    warning_findings: int = 0
    critical_findings: int = 0
    error_findings: int = 0


class AuditMetrics(FactorPreflightModel):
    """Metric container for audit modules."""

    rows: int | None = None
    dates: int | None = None
    securities: int | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class StructuredError(FactorPreflightModel):
    """Structured error payload for CLI and I/O failures."""

    error_code: str
    exit_code: int
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class RuleDefinition(FactorPreflightModel):
    """Stable rule metadata exposed by the CLI."""

    rule_id: str
    title: str
    module: str
    default_severity: Severity
    description: str
    stage: int
    order_sensitive: bool = False


class ArtifactPaths(FactorPreflightModel):
    """Paths to user-facing artifacts written by a command."""

    result: Path | None = None
    details: Path | None = None
    report: Path | None = None


class AuditResult(FactorPreflightModel):
    """Top-level audit result."""

    summary: AuditSummary = Field(default_factory=AuditSummary)
    metrics: AuditMetrics = Field(default_factory=AuditMetrics)
    findings: list[AuditFinding] = Field(default_factory=list)
    errors: list[StructuredError] = Field(default_factory=list)
    artifacts: ArtifactPaths = Field(default_factory=ArtifactPaths)

    @model_validator(mode="after")
    def align_summary_counts(self) -> AuditResult:
        """Keep summary finding counts consistent when a result is constructed."""
        self.summary.total_findings = len(self.findings)
        self.summary.failed_findings = sum(
            finding.status == FindingStatus.FAILED for finding in self.findings
        )
        self.summary.warning_findings = sum(
            finding.status == FindingStatus.WARNING for finding in self.findings
        )
        self.summary.critical_findings = sum(
            finding.severity == Severity.CRITICAL for finding in self.findings
        )
        self.summary.error_findings = sum(
            finding.severity == Severity.ERROR for finding in self.findings
        )
        return self
