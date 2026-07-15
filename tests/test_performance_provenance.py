from __future__ import annotations

from pathlib import Path

from evaluation.performance import (
    read_raw_records,
    run_performance_benchmark,
    sha256_file,
    summarize_records,
)

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_FIELDS = {
    "run_id", "timestamp", "tool_version", "git_commit", "dataset_rows", "input_sha256",
    "config_sha256", "iteration", "elapsed_ms", "peak_memory_mb", "rows_per_second",
    "python_version", "pandas_version", "platform", "machine", "processor",
}


def test_performance_raw_records_are_complete_and_recomputable(tmp_path: Path) -> None:
    raw_path, summary = run_performance_benchmark(ROOT, tmp_path, dataset_rows=(100,), repeats=2)
    records = read_raw_records(raw_path)

    assert len(records) == 2
    assert all(REQUIRED_FIELDS <= set(record) for record in records)
    assert summary == summarize_records(records)
    assert summary[0]["p50_seconds"] <= summary[0]["p95_seconds"]
    assert len({record["input_sha256"] for record in records}) == 1
    assert len({record["config_sha256"] for record in records}) == 1
    assert sha256_file(tmp_path / "perf_100.csv") == records[0]["input_sha256"]
    assert sha256_file(tmp_path / "perf_config.yaml") == records[0]["config_sha256"]
