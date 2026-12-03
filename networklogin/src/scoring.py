"""NumPy statistics and the weighted per-IP risk score.

All numerical work in this module goes through :mod:`numpy` so that the
statistics scale to hundreds of thousands of records.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict

import numpy as np

logger = logging.getLogger(__name__)

# Weights of the four risk factors (must sum to 1.0). Exposed so the scoring
# model can be tuned without touching the algorithm.
WEIGHTS = {
    "failed_login": 0.35,
    "suspicious_url": 0.30,
    "request_frequency": 0.20,
    "endpoint_probing": 0.15,
}

# (low, high, label) severity bands, inclusive.
SEVERITY_BANDS = [
    (0, 24, "Low"),
    (25, 49, "Medium"),
    (50, 74, "High"),
    (75, 100, "Critical"),
]

# A URL-alert count of this many alerts saturates the suspicious-URL factor.
SUSPICIOUS_URL_SATURATION = 5
# A distinct-endpoint count of this many endpoints saturates the probing factor.
ENDPOINT_SATURATION = 20


def risk_label(score: float) -> str:
    """Map a 0-100 risk score to its severity label."""

    for low, high, label in SEVERITY_BANDS:
        if low <= score <= high:
            return label
    return "Critical" if score > 100 else "Low"


def compute_login_stats(records) -> dict:
    """Compute NumPy-based login statistics over the valid records."""

    total = len(records)
    if total:
        statuses = np.array(
            [str(record.get("login_status", "")).upper() for record in records]
        )
        successful = int(np.sum(statuses == "SUCCESS"))
        failed = int(np.sum(statuses == "FAILED"))
    else:
        successful = 0
        failed = 0

    ips = [str(record.get("source_ip", "")) for record in records]
    unique_source_ips = len(set(ips))

    # NumPy vectorised per-IP request counts.
    if ips:
        counts = np.array(list(Counter(ips).values()), dtype=float)
    else:
        counts = np.array([], dtype=float)

    failure_rate = (failed / total * 100.0) if total else 0.0

    stats = {
        "total_attempts": total,
        "successful_attempts": successful,
        "failed_attempts": failed,
        "failure_rate_pct": round(failure_rate, 2),
        "mean_attempts_per_ip": float(np.mean(counts)) if counts.size else 0.0,
        "std_attempts_per_ip": float(np.std(counts)) if counts.size else 0.0,
        "unique_source_ips": unique_source_ips,
        "suspicious_source_ips": 0,  # filled in by the caller once alerts exist
    }
    logger.info("Login stats computed: %s", stats)
    return stats


def _endpoint_of(url: str) -> str:
    """Reduce a URL to its endpoint (path portion without the query string)."""

    return str(url).split("?", 1)[0].split("#", 1)[0] or "/"


def compute_risk_scores(records, url_alerts=None, brute_alerts=None) -> dict:
    """Compute a weighted 0-100 risk score for every source IP.

    Returns a mapping ``{ip: {...}}`` where each value contains the final score,
    its severity label, the four normalised factors and the raw counters.
    """

    url_alerts = list(url_alerts or [])
    brute_alerts = list(brute_alerts or [])

    requests = Counter()
    failed = Counter()
    endpoints = defaultdict(set)
    url_alert_counts = Counter()
    brute_ips = set()

    for record in records:
        ip = str(record.get("source_ip", ""))
        if not ip:
            continue
        requests[ip] += 1
        if str(record.get("login_status", "")).upper() == "FAILED":
            failed[ip] += 1
        endpoints[ip].add(_endpoint_of(record.get("url", "")))

    for alert in url_alerts:
        url_alert_counts[str(alert.get("source_ip", ""))] += 1
    for alert in brute_alerts:
        brute_ips.add(str(alert.get("source_ip", "")))

    max_requests = max(requests.values()) if requests else 1

    results: dict[str, dict] = {}
    for ip, request_count in requests.items():
        failed_login_score = (failed[ip] / request_count * 100.0) if request_count else 0.0
        suspicious_url_score = min(
            url_alert_counts[ip] / SUSPICIOUS_URL_SATURATION * 100.0, 100.0
        )
        request_frequency_score = request_count / max_requests * 100.0
        endpoint_probing_score = min(
            len(endpoints[ip]) / ENDPOINT_SATURATION * 100.0, 100.0
        )

        score = (
            WEIGHTS["failed_login"] * failed_login_score
            + WEIGHTS["suspicious_url"] * suspicious_url_score
            + WEIGHTS["request_frequency"] * request_frequency_score
            + WEIGHTS["endpoint_probing"] * endpoint_probing_score
        )
        score = float(np.clip(score, 0.0, 100.0))

        results[ip] = {
            "source_ip": ip,
            "risk_score": round(score, 2),
            "severity": risk_label(score),
            "requests": request_count,
            "failed_logins": failed[ip],
            "url_alerts": url_alert_counts[ip],
            "brute_force": ip in brute_ips,
            "endpoints": len(endpoints[ip]),
            "alert_count": url_alert_counts[ip] + (1 if ip in brute_ips else 0),
            "failed_login_score": round(failed_login_score, 2),
            "suspicious_url_score": round(suspicious_url_score, 2),
            "request_frequency_score": round(request_frequency_score, 2),
            "endpoint_probing_score": round(endpoint_probing_score, 2),
        }

    return results


def top_risky_ips(risk_scores: dict, limit: int = 10) -> list[dict]:
    """Return the highest-risk IPs, sorted by descending risk score."""

    ordered = sorted(
        risk_scores.values(), key=lambda item: item["risk_score"], reverse=True
    )
    return ordered[:limit]
