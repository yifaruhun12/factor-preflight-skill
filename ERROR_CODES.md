# FactorPreflight Error Codes

Stable error codes are used for structured failures outside ordinary audit findings.

| Error code | Exit code | Meaning |
| --- | --- | --- |
| `CLI_USAGE_ERROR` | 2 | Invalid CLI arguments or unsupported command usage. |
| `CONFIG_PARSE_ERROR` | 2 | Configuration file cannot be parsed. |
| `CONFIG_VALIDATION_ERROR` | 2 | Configuration values fail validation. |
| `OUTPUT_PATH_CONFLICT` | 2 | An output aliases an input/config file or another output. |
| `INPUT_NOT_FOUND` | 3 | Input path does not exist. |
| `INPUT_EMPTY` | 3 | Input exists but contains no records or no usable header. |
| `INPUT_UNSUPPORTED_FORMAT` | 3 | File extension or requested format is unsupported. |
| `INPUT_PARSE_ERROR` | 3 | Input cannot be parsed as the selected format. |
| `INPUT_DUPLICATE_COLUMNS` | 3 | Input contains duplicate physical field names and is rejected before Pandas can rename them. |
| `SCHEMA_DATE_PARSE` finding | 1 in strict mode | A row-level date is blank, null, or not ISO-8601 parseable. This is a structured audit finding, not an internal error. |
| `OUTPUT_WRITE_ERROR` | 4 | Requested output artifact cannot be written. |
| `INTERNAL_ERROR` | 5 | Unexpected internal failure. |

Rules that inspect data quality use finding `rule_id`s rather than these structured error codes.
