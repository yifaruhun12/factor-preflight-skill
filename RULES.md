# FactorPreflight Rule Catalog

This catalog lists the stable rule identifiers implemented by FactorPreflight and exposed by `factor-preflight rules`.

## Status Values

- `passed`
- `warning`
- `failed`
- `skipped`

## Severity Values

- `info`
- `warning`
- `error`
- `critical`

## Rule Namespaces

| Namespace | Module |
| --- | --- |
| `SCHEMA_xxx` | Schema and input format audit |
| `KEY_xxx` | Primary key and duplicate audit |
| `COVERAGE_xxx` | Coverage and sample stability audit |
| `CROSS_SECTION_xxx` | Cross-section validity and outlier audit |
| `TIME_SERIES_xxx` | Time-series stability audit |
| `LABEL_xxx` | Return label, IC, and grouping diagnostics |

## Rule Definitions

## Physical-order sensitivity

The CLI `rules` JSON exposes `order_sensitive` for every rule. All rules default to `false`.
`TIME_SERIES_DATE_ORDER` is `true` because it intentionally audits the source record order;
all coverage, cross-section, stale, outlier, IC, and quantile rules are `false`.

## Physical-order sensitivity

The CLI `rules` JSON exposes `order_sensitive` for every rule. All rules default to `false`.
`TIME_SERIES_DATE_ORDER` is `true` because it intentionally audits the source record order;
all coverage, cross-section, stale, outlier, IC, and quantile rules are `false`.

The following rule IDs are implemented:

- `SCHEMA_REQUIRED_COLUMNS`
- `SCHEMA_DUPLICATE_COLUMNS` (paired with structured input error `INPUT_DUPLICATE_COLUMNS` and exit code 3)
- `SCHEMA_DATE_PARSE`
- `SCHEMA_SECURITY_EMPTY`
- `SCHEMA_FACTOR_NUMERIC`
- `SCHEMA_FACTOR_MISSING`
- `SCHEMA_FACTOR_INFINITE`
- `SCHEMA_EMPTY_INPUT`
- `SCHEMA_UNSUPPORTED_FORMAT`
- `SCHEMA_INPUT_NOT_FOUND`
- `SCHEMA_UNIVERSE_MEMBER_INVALID`
- `SCHEMA_INVALID_CONFIG`
- `KEY_FULL_DUPLICATE_ROWS`
- `KEY_DUPLICATE_SAME_VALUE`
- `KEY_DUPLICATE_CONFLICT`
- `KEY_SECURITY_WHITESPACE`
- `KEY_SECURITY_EMPTY`
- `KEY_SECURITY_FORMAT_INCONSISTENT`
- `COVERAGE_LOW_DAILY_COVERAGE`
- `COVERAGE_LOW_SAMPLE_COUNT`
- `COVERAGE_UNIVERSE_CHANGE`
- `COVERAGE_DATE_GAP`
- `COVERAGE_IMPLIED_DENOMINATOR`
- `CROSS_SECTION_CONSTANT`
- `CROSS_SECTION_NEAR_CONSTANT`
- `CROSS_SECTION_OUTLIER_RATE`
- `CROSS_SECTION_INSUFFICIENT_GROUPS`
- `TIME_SERIES_STALE_FACTOR`
- `TIME_SERIES_MISSING_STREAK`
- `TIME_SERIES_SECURITY_STALE`
- `TIME_SERIES_DATE_ORDER`
- `TIME_SERIES_FREQUENCY_UNSTABLE`
- `TIME_SERIES_MEAN_SHIFT`
- `TIME_SERIES_STD_SHIFT`
- `TIME_SERIES_DISTRIBUTION_SHIFT`
- `TIME_SERIES_DATE_SPAN`
- `LABEL_RETURN_NUMERIC`
- `LABEL_RETURN_NONFINITE`
- `LABEL_INSUFFICIENT_IC_PAIRS`
- `LABEL_MIXED_HORIZON`
- `LABEL_IC_NOT_COMPUTABLE`
- `LABEL_KEY_ALIGNMENT`
- `LABEL_RETURN_DISTRIBUTION`
- `LABEL_IC_SUMMARY`
- `LABEL_QUANTILE_RETURNS`

`LABEL_IC_SUMMARY` reports deterministic Pearson and Spearman rank IC values.
The calculation uses stable date/horizon/security ordering and average ranks for
ties; source row order and DataFrame index do not alter the reported daily or
aggregate IC metrics. Uncomputable values are reported as JSON `null`.

Schema boundary behavior:

- `SCHEMA_DATE_PARSE` covers blank, null, and unparseable dates.
- `SCHEMA_FACTOR_MISSING` is `failed/error` only when the observed missing rate is
  strictly greater than `maximum_missing_rate`; at or below the threshold it is
  retained as a non-blocking `warning/warning` finding when missing values exist.
- `SCHEMA_UNIVERSE_MEMBER_INVALID` rejects nulls and values outside the documented
  boolean representations.
- A missing path maps to `SCHEMA_INPUT_NOT_FOUND`; an existing file with an
  unsupported extension maps to `SCHEMA_UNSUPPORTED_FORMAT`.

## Evidence Requirements

Each finding must include:

- stable `rule_id`
- `status`
- `severity`
- concise message
- threshold values used by the rule
- observed values
- affected count or ratio when applicable
- date and security examples when applicable
