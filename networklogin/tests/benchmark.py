"""Performance benchmark for the three processing modes.

Runs the same CSV files through the sequential, threading and multiprocessing
engines, measures the wall-clock time with ``time.perf_counter()`` (inside the
processor), verifies that all modes produce identical alert counts, prints a
comparison table and writes ``output/performance_report.csv``.

Usage::

    python tests/benchmark.py                          # every CSV in data/
    python tests/benchmark.py data\\network_logs_50k.csv  # specific files
"""

from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import processor, reporter  # noqa: E402

DATA_DIR = ROOT / "data"

MODES = [
    ("Sequential", processor.run_sequential),
    ("Threading", processor.run_threaded),
    ("Multiprocessing", processor.run_multiprocessing),
]


def _resolve_files(argv) -> list[Path]:
    if argv:
        return [Path(token) for token in argv]
    return sorted(DATA_DIR.glob("*.csv"))


def run_benchmark(files) -> list[dict]:
    dataset_size = sum(path.stat().st_size for path in files if path.exists())
    rows: list[dict] = []
    sequential_time: float | None = None

    print("\n" + "=" * 78)
    print(f"Benchmark - {len(files)} file(s), {dataset_size:,} bytes")
    print("=" * 78)
    print(f"{'Mode':<18}{'Time (s)':>12}{'Speedup':>10}{'Alerts':>10}{'Rows':>12}")
    print("-" * 78)

    for mode, runner in MODES:
        result = runner(files, export_report=(mode == "Sequential"))
        elapsed = round(result.elapsed_seconds, 4)
        alert_count = len(result.alerts)
        row_count = len(result.valid_records)

        if mode == "Sequential":
            sequential_time = elapsed
        speedup = round(sequential_time / elapsed, 4) if elapsed else 0.0

        rows.append(
            {
                "dataset_size": dataset_size,
                "mode": mode,
                "execution_time_seconds": elapsed,
                "alert_count": alert_count,
                "row_count": row_count,
                "speedup_vs_sequential": speedup,
            }
        )
        print(f"{mode:<18}{elapsed:>12.4f}{speedup:>10.2f}{alert_count:>10}{row_count:>12,}")

    print("-" * 78)
    distinct_counts = {row["alert_count"] for row in rows}
    consistent = len(distinct_counts) == 1
    print(f"Consistent alert counts across modes: {consistent} ({rows[0]['alert_count']} alerts)")
    print("=" * 78 + "\n")

    reporter.write_performance_report(reporter.PERFORMANCE_REPORT, rows)
    print(f"Performance report written to {reporter.PERFORMANCE_REPORT}")
    return rows


def main(argv=None) -> int:
    reporter.setup_logging()
    argv = list(sys.argv[1:] if argv is None else argv)
    files = _resolve_files(argv)
    if not files:
        print(f"No CSV files found. Generate datasets first (python generate_data.py).")
        return 1
    run_benchmark(files)
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
