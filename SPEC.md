# FactorPreflight Specification

FactorPreflight audits factor panel data before formal IC analysis, grouping diagnostics, or backtesting. It is intentionally narrow: it checks whether data is structurally and statistically suitable for downstream research workflows, but it does not build portfolios, calculate trading costs, or issue investment advice.

## Inputs

Supported input formats planned for the CLI:

- CSV
- JSONL

Default logical columns:

| Logical field | Default column | Required | Description |
| --- | --- | --- | --- |
| date | `date` | yes | Observation date. Parsed to a normalized date string. |
| security | `security_id` | yes | Security identifier. Empty values are invalid. |
| factor | `factor_value` | yes | Factor value. Must be numeric for audit modules. |
| forward_return | `forward_return` | no | Future return label used only by label diagnostics. |
| industry | `industry` | no | Optional grouping metadata. |
| market_cap | `market_cap` | no | Optional size metadata. |
| universe_member | `universe_member` | no | Optional universe denominator flag using a documented boolean representation. |
| horizon | `horizon` | no | Optional forward return horizon label. |

Column names are configurable through `columns`.

Dates must be non-null, non-blank, and parseable. Blank, null, and unparseable
values are reported by `SCHEMA_DATE_PARSE`.

ISO-8601 dates accept UTC `Z`, explicit numeric timezone offsets, and naive
dates/timestamps. Internally, all successfully parsed dates are stored as
`datetime64[ns, UTC]`: offset-aware values are converted to their UTC instant,
and naive values are interpreted as UTC. Mixed timezone representations must
therefore not change results or raise an internal error. Row-level date parse
failures remain schema findings; in strict mode they return exit code `1`, not
`INTERNAL_ERROR`/`5`.

Accepted `universe_member` values are booleans, numeric `0` or `1`, and the
case-insensitive strings `0`, `1`, `false`, `f`, `no`, `n`, `true`, `t`, `yes`,
or `y` after surrounding whitespace is removed. Nulls, blank strings, non-binary
numbers, and all other strings are invalid and produce
`SCHEMA_UNIVERSE_MEMBER_INVALID`; they are never silently coerced to `false`.

## Default Primary Key

The default primary key is:

- `date`
- `security_id`

FactorPreflight does not repair duplicate keys, drop rows, or pick winners among conflicting rows.

## Coverage Definition

Coverage is computed per date.

1. If `universe_member` exists, the denominator is the count of securities marked as in-universe for that date.
2. If `universe_member` does not exist, the denominator is the count of unique securities appearing on that date.
3. When the second denominator is used, FactorPreflight emits a coverage-basis informational finding.

Coverage rate is:

`valid_factor_count / denominator`

For coverage auditing, `valid_factor_count` is the count of unique securities with a finite numeric factor value inside the denominator universe for that date. `sample_count` uses the same value. Calendar date gaps greater than one day are reported because FactorPreflight does not know exchange-specific trading calendars at this stage.

If the denominator is zero, coverage is undefined and must be reported as a finding rather than silently converted to zero.

## Missing Values

Missing factor values include:

- empty field
- parser-recognized null
- `NaN`
- non-finite numeric values after conversion

Positive and negative infinity are invalid numeric values and must be reported separately from ordinary missing values when possible.

## Boundary Comparisons

Unless a rule explicitly says otherwise:

- Minimum thresholds fail when observed value is strictly less than the threshold.
- Maximum thresholds fail when observed value is strictly greater than the threshold.
- Values exactly equal to the threshold pass.

Examples:

- `coverage_rate == minimum_coverage_rate` passes.
- `outlier_rate == maximum_outlier_rate` passes.
- `missing_rate > maximum_missing_rate` produces a `failed/error` finding.
- `missing_rate == maximum_missing_rate` does not fail; if missing values exist,
  it remains visible as a non-blocking `warning/warning` finding.

Input error classification is path-first: a path that does not exist produces
`INPUT_NOT_FOUND` and `SCHEMA_INPUT_NOT_FOUND`, regardless of its suffix. An
existing file with an unsupported suffix produces `UNSUPPORTED_INPUT_FORMAT` and
`SCHEMA_UNSUPPORTED_FORMAT`.

Duplicate physical CSV headers and duplicate JSONL object keys are input-data
errors. They are detected from source text before Pandas can rename or discard
them, producing `SCHEMA_DUPLICATE_COLUMNS`, `INPUT_DUPLICATE_COLUMNS`, and
exit code `3`.

## Finding Ordering

Findings must sort deterministically by:

1. severity rank: `critical`, `error`, `warning`, `info`
2. `rule_id`
3. normalized `date`, with missing date last
4. `security_id`, with missing security last
5. stable evidence key string

The sort order must not depend on input row order unless row order is the explicit evidence.

## Determinism and Physical Row Order

Exact-input determinism means that repeated audits of the same input bytes, configuration,
and version produce identical structured results (apart from documented runtime/path/machine
metadata). Permutation invariance applies to analytical metrics and rules whose
`order_sensitive` metadata is `false`: reordering otherwise identical records must not change
those results. A rule marked `order_sensitive: true` is permitted to inspect physical input
order. `TIME_SERIES_DATE_ORDER` is currently the only such rule; its finding may therefore
change across row permutations without changing IC, quantile, coverage, cross-section, or
other order-insensitive results.

## Determinism and Physical Row Order

Exact-input determinism means that repeated audits of the same input bytes, configuration,
and version produce identical structured results (apart from documented runtime/path/machine
metadata). Permutation invariance applies to analytical metrics and rules whose
`order_sensitive` metadata is `false`: reordering otherwise identical records must not change
those results. A rule marked `order_sensitive: true` is permitted to inspect physical input
order. `TIME_SERIES_DATE_ORDER` is currently the only such rule; its finding may therefore
change across row permutations without changing IC, quantile, coverage, cross-section, or
other order-insensitive results.

## Floating-Point Serialization

JSON output must not contain `NaN`, `Infinity`, or `-Infinity`.

Float values are serialized using normal JSON numbers when finite. Non-finite values must be represented as structured evidence strings or null with an explanatory field.

Metrics intended for deterministic comparison should be rounded in presentation layers only when the specification for that metric requires it. Core calculations should retain ordinary Python float precision.

## Strict Mode

`runtime.strict` controls exit behavior, not whether findings are emitted.

- Non-strict mode attempts to continue with valid rows where safe.
- Strict mode returns a non-zero exit code when errors indicate unsafe input or failed audit rules.
- Strict mode must not create unhandled tracebacks for row-level data problems.

## stdout and stderr

- stdout defaults to a single valid JSON document.
- JSONL output files contain one valid JSON object per line.
- Markdown report output is written only to requested files.
- Logs and diagnostics go to stderr.

## Output Path Safety

Before any audit artifact is opened, FactorPreflight compares normalized absolute paths for the
data input, optional configuration input, result JSON, findings JSONL, and Markdown report. Path
normalization resolves `.` and `..`, follows existing symbolic links where the platform permits,
and uses case-insensitive comparison on Windows.

The command rejects all of the following:

- an output path that refers to the data input
- an output path that refers to the configuration input
- two or more output roles that refer to the same file

An output-path conflict produces structured error `OUTPUT_PATH_CONFLICT` and exit code `2` because
the conflict is an invalid CLI path selection detected before writing. No requested artifact is
written when this preflight check fails.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Execution succeeded and no blocking issue was found. |
| 1 | Audit executed, but failed or critical findings were found. |
| 2 | CLI parameter, configuration, or output-path conflict error. |
| 3 | Input file or data format error. |
| 4 | Output write error. |
| 5 | Internal error. |

## Module Responsibilities

1. Schema and input format audit: validate required columns, parseability, non-finite values, empty records, unsupported formats, and configuration validity.
2. Primary key and duplicate audit: detect duplicate rows, duplicate primary keys, conflicting factor values, and identifier normalization issues.
3. Coverage and sample stability audit: compute daily coverage, sample counts, universe change, and date gaps.
4. Cross-section validity and outlier audit: compute daily cross-sectional statistics, constant sections, outlier rates, and grouping feasibility.
5. Time-series stability audit: detect stale values, missing streaks, stale securities, date order issues, and distribution shifts.
6. Label, IC, and basic grouping diagnostics: validate forward return labels, compute IC diagnostics, and summarize quantile returns when labels exist.

## Out of Scope

FactorPreflight does not:

- modify source data
- impute missing values
- winsorize or neutralize factors
- calculate transaction costs
- construct holdings
- perform full backtests
- produce investment recommendations
- verify future-return construction against upstream event metadata
- use network services or language models for core audit decisions

## Cross-Section Definition

Cross-section checks are computed independently for each parsed date using finite numeric factor values only. Non-finite values are handled by schema checks and excluded from cross-section statistics.

Constant sections have one or fewer unique finite values. Near-constant sections are non-constant sections where unique values are below `minimum_unique_values` or where the maximum identical finite value ratio is greater than `maximum_identical_value_ratio`. Group feasibility requires at least `quantile_groups` unique finite values.

Outlier rates fail only when strictly greater than `maximum_outlier_rate`. If MAD, IQR, or standard deviation is zero, the corresponding outlier method reports zero outliers and relies on constant or near-constant findings for the structural issue.

## Time-Series Definition

Time-series checks are computed per security after parsing dates and factor values. Original row order is used only to detect date-order regressions within a security; streak and gap checks are computed after sorting by security and date.

Floating-point equality uses `time_series.equality_tolerance`: values are considered unchanged when absolute difference is less than or equal to this tolerance. Missing values break stale-value streaks when `missing_breaks_streak` is true. Missing streaks and stale-value streaks fail only when their consecutive observation count is strictly greater than `maximum_stale_observations`.

Security-level stale records and global date-span gaps use calendar-day gaps strictly greater than `distribution_shift_window`. Frequency instability is reported when a security has more than one distinct positive day interval between observations. Market-level mean, standard-deviation, and distribution-shift checks compare daily cross-section metrics against the prior rolling window of `distribution_shift_window` observations and fail when the configured shift score is strictly greater than `distribution_shift_threshold`.

## Label Analysis Definition

Label checks run only when `label_analysis.enabled` is true and the configured `forward_return` column exists. The module validates numeric conversion, missing and infinite labels, one-to-one primary-key alignment, mixed `horizon` values, and excessive forward-return outlier rates. Forward-return outlier rates use the configured `outlier.method`, `outlier.threshold`, and `thresholds.maximum_outlier_rate`; values exactly equal to the maximum rate pass.

Daily IC uses finite factor and forward-return pairs after schema parsing. Each IC
slice is ordered with a stable sort by normalized date, normalized horizon when
the configured column is present, normalized `security_id`, factor value, and
forward-return value; the source DataFrame index and physical row order are not
inputs to the calculation. Pearson IC uses a two-pass, scale-normalized
calculation with `math.fsum` for the mean, covariance, and variance reductions.
Spearman rank IC uses deterministic average ranks for ties and the same Pearson
calculation, avoiding an optional SciPy dependency. A date/horizon slice is
reported as not computable when it has fewer than two valid pairs, a constant
factor, a constant forward-return label, or a numerically zero variance. Mixed
horizons retain the existing date-level IC scope and emit `LABEL_MIXED_HORIZON`;
the horizon is nevertheless part of the stable sort used before calculation.
`thresholds.minimum_ic_observations` controls the warning threshold for daily
pair counts; IC may still be computed for slices with at least two non-constant
pairs.

IC values exposed in `LABEL_IC_SUMMARY` are quantized once to 12 decimal places
after the deterministic calculation, which preserves materially useful research
precision while providing a stable serialized contract. `-0.0` is serialized as
`0.0`. Uncomputable IC values are represented as JSON `null`; JSON output never
contains `NaN` or either infinity.

Quantile return diagnostics operate independently per date on finite factor-return
pairs. Factor values use average ranks: observations with equal factor values
receive the same rank and are never split across quantile groups. Quantile cuts
are applied to those average ranks, so assignment does not depend on physical
input row order or on `security_id` as an undocumented economic tie-breaker.

A date is eligible only when it has at least `thresholds.quantile_groups` valid
pairs and unique factor values. After quantile cuts, the effective group count
must still equal `thresholds.quantile_groups`; otherwise the entire date is
skipped with reason `insufficient_effective_quantile_groups`. Dates failing the
initial pair or unique-value requirements are skipped with distinct reasons.
Skipped dates are always reported in `LABEL_QUANTILE_RETURNS` evidence. If every
date is skipped, the rule is emitted as `warning/warning` with zero assigned
observations and empty group returns rather than being silently omitted.

Before group-return aggregation, assigned observations are sorted by stable data
keys so floating-point reduction order is independent of input order. The
monotonicity score is the larger share of adjacent group-return differences that
are nonnegative or nonpositive.

This module is not a backtest. It does not calculate transaction costs, build holdings, issue investment advice, or prove that `forward_return` was constructed without future leakage. Timing validity that depends on upstream event metadata can only be flagged for external validation.

## Golden Evaluation Definition

Each golden case declares the complete expected findings multiset. A finding
instance is classified by `(case_id, rule_id, status, severity)`. An actual
instance matching an expected instance is a true positive (TP); an unexpected
actual instance is a false positive (FP); and a missing expected instance is a
false negative (FN). Duplicate instances are counted with multiset semantics.

Precision, Recall, and F1 use micro-aggregated finding instances across all
cases. True negatives are undefined because the possible finding-label universe
is open, so they are not invented or used in these metrics. Full finding-set
Exact Match is the share of cases whose complete finding multiset matches.

Overall case-contract accuracy additionally requires all declared evidence
predicates, the complete structured error-code multiset, the process exit code,
and the top-level output schema to match. Golden expectations are static review
artifacts and must never be generated from the runtime output being evaluated.

## Default Configuration

```yaml
columns:
  date: date
  security: security_id
  factor: factor_value
  forward_return: forward_return
  industry: industry
  market_cap: market_cap
  universe_member: universe_member
  horizon: horizon

thresholds:
  minimum_daily_observations: 50
  minimum_coverage_rate: 0.90
  minimum_unique_values: 10
  maximum_missing_rate: 0.05
  maximum_outlier_rate: 0.02
  maximum_identical_value_ratio: 0.20
  maximum_universe_change_rate: 0.30
  minimum_ic_observations: 30
  quantile_groups: 5

outlier:
  method: mad
  threshold: 5.0

time_series:
  maximum_stale_observations: 20
  equality_tolerance: 1.0e-12
  missing_breaks_streak: true
  distribution_shift_window: 20
  distribution_shift_threshold: 5.0

label_analysis:
  enabled: true
  calculate_pearson_ic: true
  calculate_rank_ic: true
  calculate_quantile_returns: true

runtime:
  strict: false
  max_examples_per_finding: 20
```
