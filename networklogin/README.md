# Intelligent Network Log Monitoring and Cyberattack Detection System

A modular, Python-based desktop application that reads network log CSVs,
validates and preprocesses the records, detects suspicious activity with
regular expressions and object-oriented detectors, computes NumPy-driven
statistics and risk scores, and presents everything through a professional
CustomTkinter dashboard.

> This is an engineering-college team project. It works entirely on
> **offline CSV datasets** — no live network monitoring or real targets are
> used, and every dataset is synthetic.

---

## 1. Project Title

**Intelligent Network Log Monitoring and Cyberattack Detection System**

## 2. Abstract

Modern web servers produce enormous volumes of access logs. Manually
inspecting them for SQL-injection attempts, directory-traversal probes,
sensitive-path scanning and brute-force login bursts is impractical. This
project builds a self-contained desktop tool that automates the whole
pipeline: it ingests one or more CSV log files, cleans and validates them,
runs several detectors over the records, scores each source IP with a
weighted risk model, raises structured security alerts, exports CSV reports,
and visualises the results on an eight-page GUI. The same analysis is
executed through three processing strategies — sequential, multithreaded and
multiprocessing — so their performance can be measured and compared
experimentally.

## 3. Problem Statement

Raw server logs are noisy: they contain malformed rows, missing fields,
duplicate entries and invalid IPs/timestamps. At the same time they hide
real attack signatures (SQLi, path traversal, sensitive-path probing,
repeated failed logins). Doing this analysis by hand is slow, error-prone
and does not scale to hundreds of thousands of rows. The project addresses
this by providing an automated, auditable and scalable analysis pipeline with
a usable operator interface.

## 4. Project Objectives

- Read and combine multiple CSV log files safely.
- Validate and preprocess records; never silently drop bad data.
- Detect suspicious URL patterns using compiled regular expressions.
- Detect repeated failed logins (brute force) with a configurable
  time-window threshold.
- Use object-oriented design (abstract base class + specialised detectors).
- Compute login statistics and per-IP risk scores with NumPy.
- Process files sequentially, with threads, and with processes, and compare.
- Generate structured alerts and persistent CSV/log reports.
- Provide a responsive, professional desktop GUI.
- Provide automated unit tests and a benchmarking harness.

## 5. Technologies Used

| Area | Technology |
| --- | --- |
| Language | Python 3.11+ (developed/verified on 3.14) |
| Numerics | NumPy |
| GUI | CustomTkinter (with Tkinter fallback) |
| Charts | Matplotlib |
| Standard library | `csv`, `re`, `ipaddress`, `datetime`, `logging`, `pathlib`, `collections`, `concurrent.futures`, `threading`, `multiprocessing`, `time`, `unittest` |
| Testing | Python `unittest` |
| Performance | `time.perf_counter()` |

## 6. Main Features

- **Multi-file CSV ingestion** with per-file error isolation.
- **Procedural validation** of IP, timestamp, URL, status code and login
  status; separation into valid / invalid / duplicate / incomplete buckets.
- **Regex URL detection** for SQL injection, directory traversal and
  sensitive-path probing (compiled once, configurable).
- **OOP detection engine** with an abstract `BaseDetector`.
- **Brute-force detection** (default: ≥ 5 failures / 5 minutes, configurable).
- **NumPy statistics** and a **weighted 0–100 risk score** per source IP.
- **Three processing modes**: sequential, threading, multiprocessing.
- **Structured alerts** and CSV export (`alerts_report.csv`,
  `validation_report.csv`, `performance_report.csv`).
- **Persistent activity logging** (`activity.log`, rotating file handler).
- **Eight-page dashboard** with background analysis, progress bar,
  stop button, charts, searchable table and report export.

## 7. System Architecture

```
                +-------------------------------+
                |   GUI (src/gui.py)            |
                |   CustomTkinter dashboard     |
                |   background worker thread    |
                +---------------+---------------+
                                | calls
                                v
        +-----------------------+-----------------------+
        |           Processing engine (src/processor.py)|
        |  sequential / threaded / multiprocessing      |
        +----+------------------+------------------+----+
             |                  |                  |
             v                  v                  v
      validator.py        detectors.py        scoring.py
   (read/validate/      (OOP regex +        (NumPy stats +
    preprocess)          brute force)        risk scores)
             \                  |                  /
              \                 v                 /
               +--------> reporter.py <----------+
                    (alerts, CSV export, logging)
```

The GUI is a pure view/controller layer; all heavy logic lives in the
backend modules, which is what keeps the interface responsive.

## 8. Folder Structure

```
networklogin/
├── data/                     # generated synthetic datasets
│   ├── sample_normal_logs.csv
│   ├── sample_attack_logs.csv
│   ├── sample_malformed_logs.csv
│   ├── network_logs_1k.csv
│   ├── network_logs_50k.csv
│   └── network_logs_200k.csv
├── output/                   # generated reports + logs
│   ├── alerts_report.csv
│   ├── validation_report.csv
│   ├── performance_report.csv
│   └── activity.log
├── src/
│   ├── __init__.py
│   ├── validator.py          # procedural CSV read + validation
│   ├── detectors.py          # OOP detection engine (ABC + subclasses)
│   ├── scoring.py            # NumPy statistics + weighted risk score
│   ├── processor.py          # sequential / threading / multiprocessing
│   ├── reporter.py           # logging, alert manager, CSV export
│   └── gui.py                # CustomTkinter dashboard
├── tests/
│   ├── __init__.py
│   ├── test_validator.py
│   ├── test_detectors.py
│   └── benchmark.py
├── generate_data.py          # synthetic dataset generator
├── requirements.txt
├── main.py                   # application entry point
└── README.md
```

## 9. Module Descriptions

| Module | Responsibility |
| --- | --- |
| `src/validator.py` | Procedural functions to read CSVs, validate fields, preprocess rows, find duplicates, expose validation statistics and export `validation_report.csv`. |
| `src/detectors.py` | `BaseDetector` (abstract) with `URLPatternDetector` (compiled regex for SQLi / traversal / sensitive paths) and `BruteForceDetector` (sliding time-window). |
| `src/scoring.py` | `compute_login_stats()` (NumPy KPIs) and `compute_risk_scores()` (weighted 0–100 per-IP score with severity label). |
| `src/processor.py` | `run_sequential()`, `run_threaded()`, `run_multiprocessing()` plus the `AnalysisResult` container. |
| `src/reporter.py` | `setup_logging()`, `AlertManager`, `write_alerts_report()`, `write_performance_report()`. |
| `src/gui.py` | The eight-page CustomTkinter dashboard and its background analysis thread. |
| `generate_data.py` | Reproducible synthetic dataset generator (fixed seed). |
| `main.py` | Logging bootstrap, output-dir creation, GUI launch, main guard. |

## 10. CSV Schema

All datasets use exactly these columns:

```
timestamp,source_ip,method,url,status_code,username,login_status
```

| Column | Notes |
| --- | --- |
| `timestamp` | `%Y-%m-%d %H:%M:%S` |
| `source_ip` | valid IPv4 or IPv6 literal |
| `method` | GET / POST / PUT / DELETE … |
| `url` | endpoint or query string |
| `status_code` | HTTP code (100–599) |
| `username` | account associated with the request |
| `login_status` | `SUCCESS`, `FAILED` or `N/A` |

Required fields: `timestamp`, `source_ip`, `url`.

## 11. Installation Instructions

Windows PowerShell, from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

`requirements.txt` contains only the necessary external packages:

```
numpy>=1.24
customtkinter>=5.2
matplotlib>=3.7
```

## 12. Execution Instructions

```powershell
# 1. Generate datasets (already committed, re-run to regenerate)
python generate_data.py

# 2. Launch the desktop application
python main.py

# 3. Run the unit tests
python -m unittest discover -s tests -v

# 4. Run the performance benchmark
python tests/benchmark.py
```

## 13. Dataset Generation Instructions

`generate_data.py` produces six files inside `data/` using a fixed random
seed (`random.seed(42)`) so results are reproducible:

- `sample_normal_logs.csv` — clean browsing traffic (500 rows).
- `sample_attack_logs.csv` — SQLi / traversal / sensitive-path URLs plus two
  brute-force bursts.
- `sample_malformed_logs.csv` — **intentionally malformed** rows (bad IPs,
  bad timestamps, empty URLs, missing fields) for validator testing.
- `network_logs_1k.csv`, `network_logs_50k.csv`, `network_logs_200k.csv` —
  mixed traffic at 1,000 / 50,000 / 200,000 rows, each containing a small
  fraction of intentionally malformed rows (~1%) and exact duplicate rows
  (~0.4%).

To regenerate only specific sizes: `python generate_data.py 1000 50000`.

## 14. Unit Testing Instructions

Tests live in `tests/` and use the standard `unittest` framework with
predictable sample data (no dependence on randomness or the system clock).

```powershell
python -m unittest discover -s tests -v
```

`test_validator.py` covers IPv4/IPv6/invalid IPs, timestamp parsing, missing
fields, duplicates, malformed rows and multi-file input.
`test_detectors.py` covers SQLi / traversal / sensitive-path detection,
clean-URL handling, brute-force thresholds, the ABC contract, NumPy stats,
risk scoring and severity classification.

**Verified result:** `Ran 42 tests … OK`.

## 15. Benchmarking Instructions

```powershell
python tests/benchmark.py            # uses every CSV in data/
python tests/benchmark.py data\network_logs_50k.csv   # specific files
```

The benchmark runs the same files through all three modes, records the
wall-clock time with `time.perf_counter()`, verifies that all modes produce
identical alert counts, prints a comparison table and writes
`output/performance_report.csv`.

## 16. GUI Explanation

The dashboard (`src/gui.py`) is a dark "cybersecurity" themed window with a
sidebar and eight pages:

1. **Home Dashboard** — project summary and KPI cards (files, records,
   valid/invalid, suspicious activities, critical alerts) plus a top-risk
   summary.
2. **File Upload** — add / remove / clear multiple CSVs, see name and size,
   choose a processing mode and start/stop the analysis.
3. **Data Validation** — validation KPIs and a button to inspect the exact
   reason each record was rejected.
4. **Threat Detection** — a table of suspicious IPs, categories, severity,
   risk score, URL and evidence.
5. **Security Analytics** — Matplotlib charts: login outcomes, attack
   categories, severity distribution and top-risk IPs.
6. **Security Alerts** — searchable / filterable alert table with refresh
   and CSV export.
7. **Performance Analysis** — execution-time KPIs and a bar chart.
8. **Reports** — open the exported alerts / validation / performance reports.

Analysis runs in a **background thread**; progress is delivered to the Tk
main loop through a `queue.Queue` polled with `after()`, so the interface
never updates widgets from a worker thread and never freezes. A Stop button
sets a cooperative cancellation event.

## 17. Detection Methodology

**A. SQL Injection** — regex matching SQL keywords (`select`, `union`,
`drop`, …), comment markers (`--`), tautologies such as `OR 1=1`, quotes and
URL-encoded equivalents (`%27`, `%22`).

**B. Directory Traversal** — `../`, `..\` and encoded variants
(`%2e%2e%2f`, `%252e%252e%252f`).

**C. Sensitive Path Probing** — access attempts to administrative and
configuration endpoints (`/admin`, `/phpmyadmin`, `/wp-admin`, `/config`,
`/.env`, `/etc/passwd`, backup/shell files, `.php`/`.bak`/`.sql`).

**D. Brute Force** — group `FAILED` login events per source IP, sort them
chronologically and slide a 300-second window; if ≥ 5 failures fall inside a
window, raise one alert for that IP (both parameters are configurable).

All detectors deliberately report *suspicious patterns*, not confirmed
attacks. Every alert records: detection id, timestamp, source IP, username,
URL, category, severity, risk score, description, evidence, recommended
action and source file.

## 18. Risk Scoring Formula

Each source IP receives a weighted score, each factor first normalised to
0–100:

```
Risk Score = 0.35 × Failed Login Score
           + 0.30 × Suspicious URL Score
           + 0.20 × Request Frequency Score
           + 0.15 × Endpoint Probing Score
```

- **Failed Login Score** = failed ÷ total requests × 100.
- **Suspicious URL Score** = URL-alert count scaled so 5+ alerts saturate at 100.
- **Request Frequency Score** = requests relative to the busiest IP.
- **Endpoint Probing Score** = distinct endpoints accessed (saturates at 20) —
  used because the CSV schema has no destination-port field.

The final score is clamped to `[0, 100]` and mapped to severity:

| Score | Severity |
| --- | --- |
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

The weights are exposed as a `WEIGHTS` dictionary and can be overridden.

## 19. Performance Evaluation

Measured with `python tests/benchmark.py` over all datasets in `data/`
(249,094 valid rows in this run):

| Mode | Time (s) | Speedup | Alerts |
| --- | --- | --- | --- |
| Sequential | 34.300 | 1.00× | 10,924 |
| Threading | 27.829 | 1.23× | 10,924 |
| Multiprocessing | 22.354 | 1.53× | 10,924 |

All three modes produced **identical alert counts (10,924)**, confirming the
processing strategy does not change detection results.

**Why the numbers differ:** CSV parsing is I/O-bound, so threads help a
little even under the GIL; the regex scanning and scoring are CPU-bound, so
true process-level parallelism (which bypasses the GIL) gives the largest
gain. Multiprocessing is *not* always faster though — its process start-up
and data pickling overhead can dominate on small inputs, so the benchmark
reports actual measurements rather than assumptions. Timings exclude GUI
rendering and file selection.

## 20. Limitations and Future Enhancements

**Limitations**

- Operates on offline CSV files only; no live packet capture.
- Signature/regex detection means novel or obfuscated attacks may be missed
  and unusual-but-benign traffic can be flagged (false positives).
- The CSV schema has no destination-port field, so endpoint probing is used
  as a proxy for port scanning.
- Detections indicate *suspicious patterns*, not confirmed compromises.

**Future enhancements**

- Add ML/anomaly-based detection alongside the regex rules.
- Stream from a live source (syslog / Elasticsearch) instead of CSV.
- Persist alert history in a database and add user authentication.
- Add email/Slack alerting and richer interactive dashboard drill-downs.

---

## Procedural vs OOP vs Threading vs Multiprocessing (as implemented)

- **Procedural programming** is used in `src/validator.py`: the work is
  expressed as a sequence of plain functions (`is_valid_ip`,
  `is_valid_timestamp`, `read_csv_records`, `preprocess`) that pass data
  along, which suits a linear parse → validate → clean pipeline.
- **Object-oriented programming** is used in `src/detectors.py`: an abstract
  `BaseDetector` defines the `detect()` contract, and `URLPatternDetector`
  and `BruteForceDetector` inherit from it and override behaviour. Callers
  treat all detectors polymorphically as `BaseDetector`, so new detectors can
  be added without changing the calling code (abstraction, inheritance,
  polymorphism, encapsulation).
- **Threading** (`ThreadPoolExecutor`) runs several files concurrently in a
  single process. Threads share memory and the GIL, which suits the I/O-bound
  part of the work (reading CSV files).
- **Multiprocessing** (`ProcessPoolExecutor`) runs files in separate Python
  interpreters, bypassing the GIL so CPU-bound regex scanning scales across
  cores. It requires module-level (picklable) workers and an
  `if __name__ == "__main__":` guard on Windows — both implemented here.
