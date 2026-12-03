"""Logging, alert management and CSV report export.

This module owns everything that touches the ``output/`` folder: the rotating
activity log, the in-memory :class:`AlertManager` and the CSV writers for the
alerts / validation / performance reports.
"""

from __future__ import annotations

import csv
import logging
from collections import Counter
from logging.handlers import RotatingFileHandler
from pathlib import Path

# ---------------------------------------------------------------------------
# Project paths (pathlib keeps everything portable across Windows/Linux)
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "output"

ALERTS_REPORT = OUTPUT_DIR / "alerts_report.csv"
VALIDATION_REPORT = OUTPUT_DIR / "validation_report.csv"
PERFORMANCE_REPORT = OUTPUT_DIR / "performance_report.csv"
ACTIVITY_LOG = OUTPUT_DIR / "activity.log"

# Exact CSV column layout of the exported reports.
ALERTS_REPORT_COLUMNS = [
    "detection_id",
    "timestamp",
    "source_ip",
    "username",
    "url",
    "category",
    "severity",
    "risk_score",
    "description",
    "evidence",
    "recommended_action",
    "source_file",
]

PERFORMANCE_REPORT_COLUMNS = [
    "dataset_size",
    "mode",
    "execution_time_seconds",
    "alert_count",
    "row_count",
    "speedup_vs_sequential",
]

_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_CONFIGURED = False


def setup_logging(log_file: str | Path | None = None, level: int = logging.INFO) -> Path:
    """Configure the root logger with a rotating file handler + console output.

    Calling this function more than once is safe: the handlers are attached
    only on the first call (``_CONFIGURED`` guard) so we never duplicate log
    lines.
    """

    global _CONFIGURED

    path = Path(log_file) if log_file else ACTIVITY_LOG
    path.parent.mkdir(parents=True, exist_ok=True)

    root = logging.getLogger()
    root.setLevel(level)

    if not _CONFIGURED:
        formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

        file_handler = RotatingFileHandler(
            path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        root.addHandler(console_handler)

        _CONFIGURED = True

    logging.getLogger(__name__).info("Logging initialised (file: %s)", str(path))
    return path


def log_activity(message: str, level: str = "info") -> None:
    """Write one line to the activity log (used for lifecycle events)."""

    logger = logging.getLogger(__name__)
    logger.log(getattr(logging, str(level).upper(), logging.INFO), message)


class AlertManager:
    """In-memory store for security alerts with filtering helpers."""

    def __init__(self) -> None:
        self._alerts: list[dict] = []

    # -- population ---------------------------------------------------------
    def add(self, alert: dict) -> dict:
        self._alerts.append(alert)
        return alert

    def add_many(self, alerts) -> None:
        self._alerts.extend(alerts)

    def replace(self, alerts) -> None:
        """Replace the stored history with a fresh analysis run."""

        self._alerts = list(alerts)

    def clear(self) -> None:
        self._alerts = []

    # -- access -------------------------------------------------------------
    def all(self) -> list[dict]:
        return list(self._alerts)

    def __len__(self) -> int:
        return len(self._alerts)

    def filter(self, severity=None, category=None, text=None) -> list[dict]:
        """Return alerts matching the optional severity / category / text filters."""

        result = self._alerts
        if severity and severity.lower() != "all":
            result = [a for a in result if str(a.get("severity", "")).lower() == severity.lower()]
        if category and category.lower() != "all":
            result = [a for a in result if str(a.get("category", "")).lower() == category.lower()]
        if text:
            needle = text.lower()
            result = [
                a
                for a in result
                if needle in str(a.get("source_ip", "")).lower()
                or needle in str(a.get("url", "")).lower()
                or needle in str(a.get("description", "")).lower()
                or needle in str(a.get("category", "")).lower()
            ]
        return list(result)

    # -- aggregations -------------------------------------------------------
    def categories(self) -> list[str]:
        return sorted({str(a.get("category", "")) for a in self._alerts if a.get("category")})

    def severities(self) -> list[str]:
        return sorted({str(a.get("severity", "")) for a in self._alerts if a.get("severity")})

    def count_by_category(self) -> dict[str, int]:
        return dict(Counter(str(a.get("category", "")) for a in self._alerts))

    def count_by_severity(self) -> dict[str, int]:
        return dict(Counter(str(a.get("severity", "")) for a in self._alerts))


# ---------------------------------------------------------------------------
# CSV export helpers
# ---------------------------------------------------------------------------
def _write_rows(path: Path, columns: list[str], rows) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})
    return path


def write_alerts_report(path: str | Path, alerts) -> Path:
    """Write the structured alerts to ``alerts_report.csv``."""

    alerts = list(alerts)
    written = _write_rows(Path(path), ALERTS_REPORT_COLUMNS, alerts)
    log_activity(f"Alerts report generated: {written} ({len(alerts)} alerts)")
    return written


def write_performance_report(path: str | Path, rows) -> Path:
    """Write benchmark results to ``performance_report.csv``."""

    rows = list(rows)
    written = _write_rows(Path(path), PERFORMANCE_REPORT_COLUMNS, rows)
    log_activity(f"Performance report generated: {written} ({len(rows)} rows)")
    return written


def timestamped_run_summary(result) -> str:
    """Return a short human-readable summary of an analysis result."""

    alerts = getattr(result, "alerts", [])
    return (
        f"mode={getattr(result, 'mode', '?')}, "
        f"files={len(getattr(result, 'files', []))}, "
        f"valid={len(getattr(result, 'valid_records', []))}, "
        f"alerts={len(alerts)}, "
        f"elapsed={getattr(result, 'elapsed_seconds', 0.0):.3f}s"
    )
