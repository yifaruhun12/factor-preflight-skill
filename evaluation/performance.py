"""Reproducible performance measurement with persisted per-iteration evidence."""

from __future__ import annotations

import hashlib
import json
import platform
import statistics
import subprocess
import time
import tracemalloc
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd

from evaluation.golden_cases import base_config
from factor_preflight import __version__
from factor_preflight.cli import _run_full_audit
from factor_preflight.config import load_config


def sha256_file(path: Path) -> str:
    """Return the content hash used to identify a benchmark input or configuration."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def percentile(values: list[float], quantile: float) -> float:
    """Use the documented nearest-rank implementation for persisted samples."""
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * quantile)))
    return ordered[index]


def git_commit(root: Path) -> str | None:
    """Return the current commit where git is available, without making it required."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    return completed.stdout.strip() if completed.returncode == 0 else None


def generate_perf_csv(path: Path, rows: int) -> None:
    """Create a deterministic benchmark panel without relying on external data."""
    securities = min(1000, max(10, rows // 20))
    days = max(1, rows // securities)
    written = 0
    with path.open("w", encoding="utf-8") as handle:
        handle.write("date,security_id,factor_value,forward_return,universe_member,horizon\n")
        for day in range(days):
            date = f"2026-01-{day % 28 + 1:02d}"
            for security_index in range(securities):
                if written >= rows:
                    break
                factor = security_index * 0.01 + day * 0.001
                forward_return = security_index * 0.0001 + day * 0.00001
                handle.write(
                    f"{date},S{security_index:05d},{factor:.8f},{forward_return:.8f},true,1D\n"
                )
                written += 1
            if written >= rows:
                break


def write_raw_records(path: Path, records: Iterable[dict[str, Any]]) -> None:
    """Persist one complete JSON object per measured iteration."""
    path.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )


def read_raw_records(path: Path) -> list[dict[str, Any]]:
    """Load raw JSONL evidence for independent summary recomputation."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def summarize_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recompute published aggregates solely from persisted per-run records."""
    grouped: dict[int, list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(int(record["dataset_rows"]), []).append(record)
    summaries: list[dict[str, Any]] = []
    for rows, group in sorted(grouped.items()):
        elapsed_ms = [float(item["elapsed_ms"]) for item in group]
        peak_memory_mb = [float(item["peak_memory_mb"]) for item in group]
        mean_ms = statistics.mean(elapsed_ms)
        summaries.append(
            {
                "rows": rows,
                "repeats": len(group),
                "average_seconds": mean_ms / 1000,
                "p50_seconds": percentile(elapsed_ms, 0.50) / 1000,
                "p95_seconds": percentile(elapsed_ms, 0.95) / 1000,
                "rows_per_second": rows / (mean_ms / 1000) if mean_ms else 0.0,
                "peak_memory_mb": max(peak_memory_mb),
            }
        )
    return summaries


def run_performance_benchmark(
    root: Path,
    output_dir: Path,
    dataset_rows: tuple[int, ...] = (1_000, 10_000, 100_000),
    repeats: int = 5,
) -> tuple[Path, list[dict[str, Any]]]:
    """Run deterministic benchmarks and return the raw artifact plus its recomputed summary."""
    output_dir.mkdir(parents=True, exist_ok=True)
    config_path = output_dir / "perf_config.yaml"
    config_path.write_text(
        base_config(
            min_obs=1,
            min_coverage=0.0,
            min_unique=1,
            max_outlier=1.0,
            max_identical=1.0,
            max_universe_change=1.0,
            min_ic=2,
            groups=2,
            stale=1000,
            window=200,
            shift=999.0,
        ),
        encoding="utf-8",
    )
    config = load_config(config_path)
    config_hash = sha256_file(config_path)
    run_id = str(uuid.uuid4())
    environment = {
        "python_version": platform.python_version(),
        "pandas_version": pd.__version__,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "git_commit": git_commit(root),
    }
    records: list[dict[str, Any]] = []
    for rows in dataset_rows:
        input_path = output_dir / f"perf_{rows}.csv"
        generate_perf_csv(input_path, rows)
        input_hash = sha256_file(input_path)
        for iteration in range(1, repeats + 1):
            tracemalloc.start()
            started = time.perf_counter()
            result = _run_full_audit(input_path, config, None)
            elapsed_ms = (time.perf_counter() - started) * 1000
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            if result.summary.row_count != rows:
                raise RuntimeError(f"benchmark row count mismatch: expected {rows}")
            records.append(
                {
                    "run_id": run_id,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "tool_version": __version__,
                    "git_commit": environment["git_commit"],
                    "dataset_rows": rows,
                    "input_sha256": input_hash,
                    "config_sha256": config_hash,
                    "iteration": iteration,
                    "elapsed_ms": elapsed_ms,
                    "peak_memory_mb": peak / (1024 * 1024),
                    "rows_per_second": rows / (elapsed_ms / 1000) if elapsed_ms else 0.0,
                    "python_version": environment["python_version"],
                    "pandas_version": environment["pandas_version"],
                    "platform": environment["platform"],
                    "machine": environment["machine"],
                    "processor": environment["processor"],
                }
            )
    raw_path = output_dir / "performance_records.jsonl"
    write_raw_records(raw_path, records)
    return raw_path, summarize_records(read_raw_records(raw_path))
