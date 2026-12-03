"""Sequential / threaded / multiprocessing processing engine.

The same per-file work (``_process_single_file``) is executed through three
strategies so their performance can be compared experimentally:

* :func:`run_sequential`       - one file after another in a single process.
* :func:`run_threaded`         - ``ThreadPoolExecutor`` (shares the GIL).
* :func:`run_multiprocessing`  - ``ProcessPoolExecutor`` (separate interpreters).

Windows compatibility: ``_process_single_file`` is defined at module level and
returns only picklable data (dicts/lists), no GUI objects are passed to workers,
and the entry point is guarded with ``if __name__ == "__main__":``.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from . import detectors, reporter, scoring, validator

logger = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    """Aggregated result of analysing one or more CSV files."""

    files: list = field(default_factory=list)
    valid_records: list = field(default_factory=list)
    invalid_records: list = field(default_factory=list)
    duplicate_records: list = field(default_factory=list)
    incomplete_records: list = field(default_factory=list)
    url_alerts: list = field(default_factory=list)
    brute_alerts: list = field(default_factory=list)
    login_stats: dict = field(default_factory=dict)
    risk_scores: dict = field(default_factory=dict)
    file_errors: list = field(default_factory=list)
    mode: str = ""
    elapsed_seconds: float = 0.0

    @property
    def alerts(self) -> list:
        return self.url_alerts + self.brute_alerts

    def merge(self, other: "AnalysisResult") -> "AnalysisResult":
        """Combine another result into this one (used when merging workers)."""

        self.files.extend(other.files)
        self.valid_records.extend(other.valid_records)
        self.invalid_records.extend(other.invalid_records)
        self.duplicate_records.extend(other.duplicate_records)
        self.incomplete_records.extend(other.incomplete_records)
        self.url_alerts.extend(other.url_alerts)
        self.brute_alerts.extend(other.brute_alerts)
        self.file_errors.extend(other.file_errors)
        return self


# ---------------------------------------------------------------------------
# Module-level, picklable worker
# ---------------------------------------------------------------------------
def _process_single_file(path) -> dict:
    """Read, validate and detect over one CSV file (runs in any worker)."""

    started = time.perf_counter()
    path = Path(path)

    valid, invalid, duplicate, incomplete = validator.read_csv_records(path)

    url_detector = detectors.URLPatternDetector()
    brute_detector = detectors.BruteForceDetector()

    url_alerts = url_detector.detect(valid)
    brute_alerts = brute_detector.detect(valid)

    elapsed = time.perf_counter() - started
    logger.info(
        "_process_single_file: '%s' -> %d valid, %d alerts in %.3fs",
        path.name,
        len(valid),
        len(url_alerts) + len(brute_alerts),
        elapsed,
    )
    return {
        "file": str(path),
        "valid": valid,
        "invalid": invalid,
        "duplicate": duplicate,
        "incomplete": incomplete,
        "url_alerts": url_alerts,
        "brute_alerts": brute_alerts,
    }


# ---------------------------------------------------------------------------
# Finalisation / export
# ---------------------------------------------------------------------------
def _finalize(results, mode: str, elapsed: float) -> AnalysisResult:
    """Merge per-file results and compute global statistics + risk scores."""

    result = AnalysisResult(mode=mode, elapsed_seconds=elapsed)
    for item in results:
        result.files.append(item["file"])
        result.valid_records.extend(item["valid"])
        result.invalid_records.extend(item["invalid"])
        result.duplicate_records.extend(item["duplicate"])
        result.incomplete_records.extend(item["incomplete"])
        result.url_alerts.extend(item["url_alerts"])
        result.brute_alerts.extend(item["brute_alerts"])

    result.login_stats = scoring.compute_login_stats(result.valid_records)
    result.risk_scores = scoring.compute_risk_scores(
        result.valid_records, result.url_alerts, result.brute_alerts
    )
    result.login_stats["suspicious_source_ips"] = sum(
        1 for details in result.risk_scores.values() if details.get("alert_count", 0) > 0
    )

    logger.info(
        "Analysis complete (%s): %d records, %d alerts in %.3fs",
        mode,
        len(result.valid_records),
        len(result.alerts),
        elapsed,
    )
    return result


def _export_reports(result: AnalysisResult) -> None:
    """Persist the alerts + validation reports to ``output/``."""

    reporter.write_alerts_report(reporter.ALERTS_REPORT, result.alerts)
    rejected = result.invalid_records + result.duplicate_records + result.incomplete_records
    validator.export_validation_report(reporter.VALIDATION_REPORT, rejected)
    reporter.log_activity(
        f"Analysis ({result.mode}) finished: {len(result.alerts)} alerts, "
        f"{result.login_stats.get('suspicious_source_ips', 0)} suspicious IPs"
    )


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------
def run_sequential(paths, export_report: bool = True, progress_cb=None) -> AnalysisResult:
    """Process files one after another and measure the total time."""

    paths = [Path(p) for p in paths]
    started = time.perf_counter()
    results = []
    total = len(paths)
    for index, path in enumerate(paths, start=1):
        try:
            results.append(_process_single_file(path))
        except Exception as exc:  # isolate a failing file
            logger.error("Sequential worker failed for '%s': %s", path, exc)
        if progress_cb:
            progress_cb(index, total, path.name)
    elapsed = time.perf_counter() - started
    result = _finalize(results, "Sequential", elapsed)
    if export_report:
        _export_reports(result)
    return result


def run_threaded(paths, max_workers: int | None = None, export_report: bool = True, progress_cb=None) -> AnalysisResult:
    """Process files concurrently with a thread pool and measure the time."""

    paths = [Path(p) for p in paths]
    started = time.perf_counter()
    results = []
    total = len(paths)
    done = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_process_single_file, path): path for path in paths}
        for future in as_completed(futures):
            path = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                logger.error("Threaded worker failed for '%s': %s", path, exc)
            done += 1
            if progress_cb:
                progress_cb(done, total, path.name)
    elapsed = time.perf_counter() - started
    result = _finalize(results, "Threading", elapsed)
    if export_report:
        _export_reports(result)
    return result


def run_multiprocessing(paths, max_workers: int | None = None, export_report: bool = True, progress_cb=None) -> AnalysisResult:
    """Process files in separate processes and measure the time."""

    paths = [Path(p) for p in paths]
    started = time.perf_counter()
    results = []
    total = len(paths)
    done = 0
    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_process_single_file, path): path for path in paths}
        for future in as_completed(futures):
            path = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                logger.error("Multiprocessing worker failed for '%s': %s", path, exc)
            done += 1
            if progress_cb:
                progress_cb(done, total, path.name)
    elapsed = time.perf_counter() - started
    result = _finalize(results, "Multiprocessing", elapsed)
    if export_report:
        _export_reports(result)
    return result


RUNNERS = {
    "Sequential": run_sequential,
    "Threading": run_threaded,
    "Multiprocessing": run_multiprocessing,
}
