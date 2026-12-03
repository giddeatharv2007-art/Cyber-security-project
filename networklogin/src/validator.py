"""CSV reading, validation and preprocessing.

This module deliberately uses a **procedural** style: the work is a linear
parse -> validate -> clean pipeline expressed as a sequence of plain functions
that pass data along, rather than as classes.
"""

from __future__ import annotations

import csv
import ipaddress
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Schema constants (shared with the generator and detectors)
# ---------------------------------------------------------------------------
CSV_COLUMNS = [
    "timestamp",
    "source_ip",
    "method",
    "url",
    "status_code",
    "username",
    "login_status",
]

REQUIRED_FIELDS = ("timestamp", "source_ip", "url")

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

VALID_LOGIN_STATUS = {"SUCCESS", "FAILED", "N/A"}

# Columns of the exported validation report.
VALIDATION_REPORT_COLUMNS = ["record_type", "reason", "line", "source_file"] + CSV_COLUMNS


# ---------------------------------------------------------------------------
# Field-level validation helpers
# ---------------------------------------------------------------------------
def is_valid_ip(value: str) -> bool:
    """Return True when ``value`` is a valid IPv4 or IPv6 address literal."""

    if value is None:
        return False
    text = str(value).strip()
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def is_valid_timestamp(value: str) -> bool:
    """Return True when ``value`` matches ``%Y-%m-%d %H:%M:%S``."""

    if not value:
        return False
    try:
        datetime.strptime(str(value).strip(), TIMESTAMP_FORMAT)
        return True
    except (ValueError, TypeError):
        return False


def is_valid_status_code(value) -> bool:
    """Return True for an HTTP status code in the range 100-599.

    An empty value is accepted because ``status_code`` is not a required field.
    """

    if value is None:
        return True
    text = str(value).strip()
    if text == "":
        return True
    try:
        code = int(text)
    except (ValueError, TypeError):
        return False
    return 100 <= code <= 599


def is_valid_url(value: str) -> bool:
    """Return True for a non-empty URL/endpoint without whitespace."""

    if value is None:
        return False
    text = str(value).strip()
    if not text:
        return False
    return not any(ch.isspace() for ch in text)


def is_valid_login_status(value: str) -> bool:
    """Return True for SUCCESS / FAILED / N/A (an empty value is allowed)."""

    if value is None:
        return True
    text = str(value).strip().upper()
    if text == "":
        return True
    return text in VALID_LOGIN_STATUS


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------
def _rejected(record_type: str, reason: str, line: int, source_file: str, values: dict) -> dict:
    """Build a rejected-record container carrying the reason it was rejected."""

    return {
        "record_type": record_type,
        "reason": reason,
        "line": line,
        "source_file": source_file,
        "values": values,
    }


def _row_signature(values: dict) -> tuple:
    return tuple(str(values.get(col, "")) for col in CSV_COLUMNS)


def _check_row(values: dict) -> str | None:
    """Return the first validation-failure reason for a complete row, else None."""

    if not is_valid_ip(values.get("source_ip", "")):
        return "invalid source_ip (not a valid IPv4/IPv6 address)"
    if not is_valid_timestamp(values.get("timestamp", "")):
        return "invalid timestamp format (expected 'YYYY-MM-DD HH:MM:SS')"
    if not is_valid_url(values.get("url", "")):
        return "invalid url format"
    if not is_valid_status_code(values.get("status_code", "")):
        return "invalid status_code (expected an integer between 100 and 599)"
    if not is_valid_login_status(values.get("login_status", "")):
        return "invalid login_status (expected SUCCESS, FAILED or N/A)"
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def read_csv_records(path, seen: set | None = None):
    """Read one CSV file and split its rows into four buckets.

    Returns ``(valid, invalid, duplicate, incomplete)`` where ``valid`` is a
    list of full record dictionaries (with ``_source_file`` and ``_line``
    metadata) and the other three are lists of rejected-record containers.
    Invalid records are never silently discarded; each rejected record keeps
    the exact reason it failed.

    ``seen`` may be supplied by :func:`read_multiple_csv` so that duplicates
    spread across several files are also detected.
    """

    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")
    if path.suffix.lower() != ".csv":
        raise ValueError(f"Unsupported file extension for '{path.name}' (expected .csv)")

    if seen is None:
        seen = set()

    valid: list[dict] = []
    invalid: list[dict] = []
    duplicate: list[dict] = []
    incomplete: list[dict] = []

    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []
        missing_columns = [column for column in CSV_COLUMNS if column not in fieldnames]
        if missing_columns:
            raise ValueError(
                f"Missing required column(s) in '{path.name}': {', '.join(missing_columns)}"
            )

        for line_no, row in enumerate(reader, start=2):
            values = {column: str(row.get(column, "") or "").strip() for column in CSV_COLUMNS}

            # 1. Required-field / missing-value check.
            missing_field = next(
                (field for field in REQUIRED_FIELDS if values.get(field, "") == ""), None
            )
            if missing_field:
                incomplete.append(
                    _rejected(
                        "incomplete",
                        f"missing required field '{missing_field}'",
                        line_no,
                        str(path),
                        values,
                    )
                )
                continue

            # 2. Field validation (IP, timestamp, URL, status code, login status).
            reason = _check_row(values)
            if reason:
                invalid.append(_rejected("invalid", reason, line_no, str(path), values))
                continue

            # 3. Duplicate detection.
            signature = _row_signature(values)
            if signature in seen:
                duplicate.append(
                    _rejected(
                        "duplicate",
                        "duplicate of an earlier record",
                        line_no,
                        str(path),
                        values,
                    )
                )
                continue
            seen.add(signature)

            record = dict(values)
            record["_source_file"] = str(path)
            record["_line"] = line_no
            valid.append(record)

    return valid, invalid, duplicate, incomplete


def read_multiple_csv(paths):
    """Read several CSV files, isolating per-file failures.

    Returns ``(valid, invalid, duplicate, incomplete, errors)``. If one file is
    unreadable the remaining files are still processed and the error is
    recorded in ``errors`` as ``(path, message)``.
    """

    all_valid: list[dict] = []
    all_invalid: list[dict] = []
    all_duplicate: list[dict] = []
    all_incomplete: list[dict] = []
    errors: list[tuple[str, str]] = []

    seen: set = set()
    for path in paths:
        try:
            valid, invalid, duplicate, incomplete = read_csv_records(path, seen=seen)
            all_valid.extend(valid)
            all_invalid.extend(invalid)
            all_duplicate.extend(duplicate)
            all_incomplete.extend(incomplete)
            logger.info(
                "Validated '%s': %d valid, %d invalid, %d duplicate, %d incomplete",
                Path(path).name,
                len(valid),
                len(invalid),
                len(duplicate),
                len(incomplete),
            )
        except Exception as exc:  # keep processing the other files
            errors.append((str(path), str(exc)))
            logger.error("Failed to read '%s': %s", path, exc)

    return all_valid, all_invalid, all_duplicate, all_incomplete, errors


def preprocess(records):
    """Clean a list of valid records (trim text, normalise casing/types)."""

    cleaned: list[dict] = []
    for record in records:
        new_record = dict(record)
        for column in CSV_COLUMNS:
            if isinstance(new_record.get(column), str):
                new_record[column] = new_record[column].strip()
        new_record["method"] = str(new_record.get("method", "")).upper()
        new_record["login_status"] = str(new_record.get("login_status", "")).upper()
        try:
            new_record["status_code"] = int(str(new_record.get("status_code", "")).strip())
        except (ValueError, TypeError):
            new_record["status_code"] = None
        cleaned.append(new_record)
    return cleaned


def validation_statistics(valid, invalid, duplicate, incomplete) -> dict:
    """Aggregate validation counters for the GUI dashboard."""

    def count_reason(records, needle: str) -> int:
        return sum(1 for record in records if needle in record["reason"])

    return {
        "total_records": len(valid) + len(invalid) + len(duplicate) + len(incomplete),
        "valid_records": len(valid),
        "invalid_records": len(invalid),
        "duplicate_records": len(duplicate),
        "incomplete_records": len(incomplete),
        "missing_values": len(incomplete),
        "invalid_ips": count_reason(invalid, "source_ip"),
        "invalid_timestamps": count_reason(invalid, "timestamp"),
        "validation_errors": len(invalid) + len(duplicate) + len(incomplete),
    }


def export_validation_report(path, rejected_records) -> Path:
    """Write rejected records (and the reason each failed) to a CSV report."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=VALIDATION_REPORT_COLUMNS)
        writer.writeheader()
        for rejected in rejected_records:
            row = {
                "record_type": rejected["record_type"],
                "reason": rejected["reason"],
                "line": rejected["line"],
                "source_file": rejected["source_file"],
            }
            for column in CSV_COLUMNS:
                row[column] = rejected["values"].get(column, "")
            writer.writerow(row)
    logger.info("Validation report written: %s (%d records)", path, len(rejected_records))
    return path
