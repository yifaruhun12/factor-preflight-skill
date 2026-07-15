# Input Schema

FactorPreflight accepts CSV and JSONL files. Default logical columns are configurable through YAML.

| Logical field | Default column | Required | Purpose |
| --- | --- | --- | --- |
| date | `date` | yes | Non-blank, parseable observation date. |
| security | `security_id` | yes | Security identifier. |
| factor | `factor_value` | yes | Factor value used by audit modules. |
| forward_return | `forward_return` | no | Label used for IC and quantile-return diagnostics. |
| industry | `industry` | no | Optional metadata. |
| market_cap | `market_cap` | no | Optional metadata. |
| universe_member | `universe_member` | no | Validated coverage denominator flag. |
| horizon | `horizon` | no | Forward-return horizon label. |

Default primary key:

- `date`
- `security_id`

Coverage denominator:

1. Use `universe_member` per date when present.
2. Otherwise use the unique securities observed that date and emit an informational basis finding.

Accepted `universe_member` values are booleans, numeric `0` or `1`, and the
case-insensitive strings `0`, `1`, `false`, `f`, `no`, `n`, `true`, `t`, `yes`,
and `y`, with surrounding whitespace ignored. Nulls, blanks, non-binary numbers,
and other strings produce `SCHEMA_UNIVERSE_MEMBER_INVALID` and are not silently
treated as `false`.

Boundary rule:

- Minimum thresholds fail only when observed value is strictly less than the threshold.
- Maximum thresholds fail only when observed value is strictly greater than the threshold.
- Equality passes.
- Missing factor values remain visible as a warning at or below
  `maximum_missing_rate`; the finding fails only when the rate is strictly greater.

Blank, null, and unparseable dates produce `SCHEMA_DATE_PARSE`. A nonexistent
input path produces `SCHEMA_INPUT_NOT_FOUND`; only an existing file with an
unsupported extension produces `SCHEMA_UNSUPPORTED_FORMAT`.

JSON output never contains `NaN`, `Infinity`, or `-Infinity`.
