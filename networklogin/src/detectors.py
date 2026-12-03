"""Object-oriented cyberattack detection engine.

Architecture
------------
``BaseDetector`` is an *abstract* class (``abc.ABC``) that defines the single
method every detector must implement: :meth:`BaseDetector.detect`. Two
concrete subclasses provide the actual behaviour:

* :class:`URLPatternDetector` - compiled regular-expression detection of SQL
  injection, directory traversal and sensitive-path probing.
* :class:`BruteForceDetector` - a sliding time-window detector for repeated
  failed logins from the same source IP.

Callers treat every detector polymorphically as a ``BaseDetector`` (abstraction
+ inheritance + polymorphism), so new detectors can be added without touching
the processing engine.

IMPORTANT: these detectors report *suspicious patterns*, not confirmed attacks.
"""

from __future__ import annotations

import logging
import re
import uuid
from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime

from .validator import TIMESTAMP_FORMAT

logger = logging.getLogger(__name__)

# Severity + recommended action for every detection category. Shared by all
# detectors so severities stay consistent across the application.
_CATEGORY_META = {
    "SQL_Injection": {
        "severity": "HIGH",
        "action": "Block source IP and review WAF SQLi rules.",
    },
    "Directory_Traversal": {
        "severity": "HIGH",
        "action": "Block source IP and audit file-access controls.",
    },
    "Sensitive_Path": {
        "severity": "MEDIUM",
        "action": "Review access logs and restrict sensitive endpoints.",
    },
    "Brute_Force": {
        "severity": "CRITICAL",
        "action": (
            "Block source IP temporarily and enforce account lockout / CAPTCHA "
            "on the login endpoint."
        ),
    },
}


def _make_alert(
    source_ip: str,
    category: str,
    description: str,
    evidence: str,
    recommended_action: str,
    timestamp: str = "",
    username: str = "",
    url: str = "",
    severity: str | None = None,
    risk_score: float = 0.0,
    source_file: str = "",
) -> dict:
    """Build the structured alert dictionary used throughout the system."""

    meta = _CATEGORY_META.get(category, {})
    return {
        "detection_id": str(uuid.uuid4())[:11],
        "timestamp": timestamp,
        "source_ip": source_ip,
        "username": username,
        "url": url,
        "category": category,
        "severity": severity or meta.get("severity", "UNKNOWN"),
        "risk_score": risk_score,
        "description": description,
        "evidence": evidence,
        "recommended_action": recommended_action or meta.get("action", ""),
        "source_file": source_file,
    }


def _parse_timestamp(value: str):
    try:
        return datetime.strptime(str(value).strip(), TIMESTAMP_FORMAT)
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------
class BaseDetector(ABC):
    """Common detection interface implemented by all detectors."""

    name = "BaseDetector"
    description = "Abstract base detector"

    @abstractmethod
    def detect(self, records) -> list[dict]:
        """Analyse ``records`` and return a list of alert dictionaries."""

        raise NotImplementedError  # pragma: no cover - abstract contract

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"<{self.__class__.__name__} name={self.name!r}>"


# ---------------------------------------------------------------------------
# URL pattern detector (regular expressions)
# ---------------------------------------------------------------------------
class URLPatternDetector(BaseDetector):
    """Detect suspicious URL patterns using compiled regular expressions."""

    name = "URLPatternDetector"
    description = "Regex detection of SQLi / traversal / sensitive-path URLs"

    # Ordered list of (compiled regex, category). The *first* pattern that
    # matches a URL wins, and the matched text is stored as evidence.
    _DEFAULT_PATTERNS = [
        # --- SQL injection ------------------------------------------------
        (re.compile(r";"), "SQL_Injection"),  # stacked-query terminator
        (re.compile(r"\bunion\b", re.IGNORECASE), "SQL_Injection"),  # UNION keyword
        (re.compile(r"\bselect\b", re.IGNORECASE), "SQL_Injection"),  # SELECT keyword
        (re.compile(r"\b(drop|insert|update|delete|exec|declare|truncate)\b", re.IGNORECASE), "SQL_Injection"),  # DML/DDL keywords
        (re.compile(r"'\s+or\s+'", re.IGNORECASE), "SQL_Injection"),  # "' OR '" tautology
        (re.compile(r"\band\s+\d+\s*=\s*\d+", re.IGNORECASE), "SQL_Injection"),  # AND 1=1
        (re.compile(r"\bor\s+\d+\s*=\s*\d+", re.IGNORECASE), "SQL_Injection"),  # OR 1=1
        (re.compile(r"--"), "SQL_Injection"),  # inline SQL comment
        (re.compile(r"%27|%22", re.IGNORECASE), "SQL_Injection"),  # encoded quotes
        (re.compile(r"\bxp_cmdshell\b", re.IGNORECASE), "SQL_Injection"),  # MSSQL command exec
        # --- Directory traversal -----------------------------------------
        (re.compile(r"\.\./"), "Directory_Traversal"),  # ../
        (re.compile(r"\.\.\\"), "Directory_Traversal"),  # ..\
        (re.compile(r"\.\.%2f", re.IGNORECASE), "Directory_Traversal"),  # ../ with encoded slash
        (re.compile(r"\.\.%5c", re.IGNORECASE), "Directory_Traversal"),  # ..\ with encoded slash
        (re.compile(r"%2e%2e%2f", re.IGNORECASE), "Directory_Traversal"),  # fully encoded ../
        (re.compile(r"%252e%252e%252f", re.IGNORECASE), "Directory_Traversal"),  # double-encoded
        # --- Sensitive path probing --------------------------------------
        (re.compile(r"/etc/passwd", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/\.env", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/\.git", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/admin", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/phpmyadmin", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/wp-admin", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/backup", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/config", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"/(shell|cmd)\.php", re.IGNORECASE), "Sensitive_Path"),
        (re.compile(r"\.(bak|sql|old|backup)(\?|$)", re.IGNORECASE), "Sensitive_Path"),
    ]

    def __init__(self, patterns=None):
        # Allow callers to inject custom rules; otherwise use the defaults.
        self.patterns = list(patterns) if patterns is not None else list(self._DEFAULT_PATTERNS)

    def detect(self, records) -> list[dict]:
        alerts: list[dict] = []
        for record in records:
            url = str(record.get("url", "") or "")
            if not url:
                continue
            for regex, category in self.patterns:
                match = regex.search(url)
                if match:
                    alerts.append(
                        _make_alert(
                            source_ip=str(record.get("source_ip", "")),
                            username=str(record.get("username", "")),
                            url=url,
                            timestamp=str(record.get("timestamp", "")),
                            category=category,
                            description=f"URL matched pattern category '{category}'",
                            evidence=f"matched substring: '{match.group(0)}'",
                            recommended_action=_CATEGORY_META[category]["action"],
                            source_file=str(record.get("_source_file", "")),
                        )
                    )
                    break  # one alert per suspicious URL
        logger.info(
            "URLPatternDetector: scanned %d records, produced %d alerts",
            len(records),
            len(alerts),
        )
        return alerts


# ---------------------------------------------------------------------------
# Brute-force detector (sliding time window)
# ---------------------------------------------------------------------------
class BruteForceDetector(BaseDetector):
    """Detect repeated failed logins from a single IP inside a time window."""

    name = "BruteForceDetector"
    description = "Sliding-window detection of repeated failed logins"

    def __init__(self, threshold: int = 5, window_seconds: int = 300):
        # Default rule: >= 5 failures within 5 minutes (both configurable).
        self.threshold = int(threshold)
        self.window_seconds = int(window_seconds)

    def detect(self, records) -> list[dict]:
        failures: dict[str, list] = defaultdict(list)
        for record in records:
            if str(record.get("login_status", "")).upper() == "FAILED":
                parsed = _parse_timestamp(record.get("timestamp", ""))
                if parsed is None:
                    continue
                failures[str(record.get("source_ip", ""))].append((parsed, record))

        alerts: list[dict] = []
        for ip, events in failures.items():
            alerts.extend(self._check_ip_events(ip, events))

        logger.info(
            "BruteForceDetector: examined %d IPs, produced %d alerts",
            len(failures),
            len(alerts),
        )
        return alerts

    def _check_ip_events(self, ip: str, events) -> list[dict]:
        """Slide a window across one IP's chronologically sorted failures."""

        events.sort(key=lambda item: item[0])
        alerts: list[dict] = []
        total = len(events)
        index = 0
        while index < total:
            end = index
            while (
                end < total
                and (events[end][0] - events[index][0]).total_seconds() <= self.window_seconds
            ):
                end += 1
            count = end - index
            if count >= self.threshold:
                first_record = events[index][1]
                last_record = events[end - 1][1]
                alerts.append(
                    _make_alert(
                        source_ip=ip,
                        username=str(first_record.get("username", "")),
                        url=str(first_record.get("url", "")),
                        timestamp=str(last_record.get("timestamp", "")),
                        category="Brute_Force",
                        description=(
                            f"{self.threshold} failed login attempts within "
                            f"{self.window_seconds}s (threshold={self.threshold})"
                        ),
                        evidence=(
                            f"first failure at {first_record.get('timestamp', '')}, "
                            f"last at {last_record.get('timestamp', '')}"
                        ),
                        recommended_action=_CATEGORY_META["Brute_Force"]["action"],
                        source_file=str(last_record.get("_source_file", "")),
                    )
                )
                index = end  # skip the consumed window to avoid duplicate alerts
            else:
                index += 1
        return alerts
