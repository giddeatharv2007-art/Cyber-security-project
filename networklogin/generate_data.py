"""Reproducible synthetic network-log dataset generator.

Running ``python generate_data.py`` (re)creates every dataset in ``data/``:

* ``sample_normal_logs.csv``    - clean browsing traffic.
* ``sample_attack_logs.csv``    - SQLi / traversal / sensitive-path URLs and
  two brute-force login bursts.
* ``sample_malformed_logs.csv`` - intentionally malformed rows for validator
  testing.
* ``network_logs_1k.csv`` / ``network_logs_50k.csv`` / ``network_logs_200k.csv``
  - mixed traffic with a small fraction of malformed + duplicate rows.

A fixed random seed (``random.seed(42)``) makes every run reproducible. No real
personal information or real targets are used - all data is synthetic.
"""

from __future__ import annotations

import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"

HEADER = ["timestamp", "source_ip", "method", "url", "status_code", "username", "login_status"]

BASE_TIME = datetime(2026, 12, 1, 8, 0, 0)

# --- IP pools --------------------------------------------------------------
NORMAL_IPS = [f"10.20.{i // 40 + 1}.{i % 40 + 10}" for i in range(120)]
NORMAL_IPS += [f"192.168.{i // 60 + 1}.{i % 60 + 10}" for i in range(60)]
ATTACKER_IPS = [f"203.0.113.{i}" for i in range(1, 11)]
ATTACKER_IPS += [f"2001:db8::{1000 + i}" for i in range(1, 11)]

USERNAMES = ["alice", "bob", "carol", "dave", "eve", "admin", "root", "service"]
METHODS = ["GET", "GET", "GET", "POST", "PUT", "DELETE"]

NORMAL_PATHS = [
    "/", "/index.html", "/about", "/products", "/products?id=5", "/cart",
    "/api/users/me", "/api/orders", "/search?q=laptop", "/profile", "/logout",
    "/login", "/static/logo.png", "/static/app.css",
]

SQLI_URLS = [
    "/products?id=1' OR '1'='1",
    "/api/users?id=1 UNION SELECT username,password FROM users--",
    "/item?cat=1'; DROP TABLE orders;--",
    "/search?q=1' AND 1=1--",
    "/login?u=admin'--",
    "/products?id=1%27%20OR%20%271%27%3D%271",
]
TRAVERSAL_URLS = [
    "/file?name=../../../etc/passwd",
    "/download?f=..%2f..%2fconfig",
    "/static/../../../../etc/shadow",
    "/view?path=..\\..\\windows\\win.ini",
]
SENSITIVE_PATHS = [
    "/admin", "/administrator", "/phpmyadmin", "/wp-admin/config.php", "/.env",
    "/.git/config", "/etc/passwd", "/backup/db_dump.sql", "/config/settings.py",
    "/shell.php", "/data.sql",
]
ATTACK_URLS = SQLI_URLS + TRAVERSAL_URLS + SENSITIVE_PATHS


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _normal_row(timestamp: datetime, ip: str) -> list:
    url = random.choice(NORMAL_PATHS)
    username = random.choice(USERNAMES)
    if url in ("/login", "/logout"):
        status = random.choice([200, 401, 401, 403])
        login_status = "SUCCESS" if status == 200 else "FAILED"
        method = "POST"
    else:
        method = random.choice(METHODS)
        status = random.choice([200, 200, 200, 301, 404, 500])
        login_status = "N/A"
    return [_fmt(timestamp), ip, method, url, status, username, login_status]


def _attack_row(timestamp: datetime) -> list:
    ip = random.choice(ATTACKER_IPS)
    url = random.choice(ATTACK_URLS)
    status = random.choice([200, 403, 404, 500])
    return [_fmt(timestamp), ip, method_for(url), url, status, random.choice(USERNAMES), "N/A"]


def method_for(url: str) -> str:
    return "POST" if any(token in url.lower() for token in ("login", "union", "drop")) else "GET"


def _brute_force_rows(start: datetime, ip: str, count: int = 12) -> list:
    rows = []
    moment = start
    for _ in range(count):
        rows.append([_fmt(moment), ip, "POST", "/login", 401, random.choice(USERNAMES), "FAILED"])
        moment += timedelta(seconds=random.randint(3, 20))
    return rows


# --- Malformed-row helpers -------------------------------------------------
def _bad_ip() -> str:
    return random.choice(["1.2.3.4.5", "10.0.0", "not-an-ip", "999.999.1.1", "192.168.1"])


def _bad_timestamp() -> str:
    return random.choice(["2026/01/01 10:00", "not-a-date", "2026-13-45 99:99:99", "01-12-2026"])


def _malformed_row(timestamp: datetime) -> list:
    kind = random.choice(["ip", "ip", "timestamp", "url", "timestamp", "ip"])
    ip = _bad_ip() if kind == "ip" else random.choice(NORMAL_IPS)
    ts = _bad_timestamp() if kind == "timestamp" else _fmt(timestamp)
    url = "" if kind == "url" else random.choice(NORMAL_PATHS)
    return [ts, ip, random.choice(METHODS), url, random.choice([200, 404, 500]), random.choice(USERNAMES), "N/A"]


def _write(filename: str, rows: list) -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / filename
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        writer.writerows(rows)
    return path


# --- Dataset builders ------------------------------------------------------
def build_normal(path_name: str = "sample_normal_logs.csv", count: int = 500) -> Path:
    rows = []
    moment = BASE_TIME
    for index in range(count):
        rows.append(_normal_row(moment, random.choice(NORMAL_IPS)))
        moment += timedelta(seconds=30)
    return _write(path_name, rows)


def build_attack(path_name: str = "sample_attack_logs.csv") -> Path:
    rows = []
    moment = datetime(2026, 12, 1, 9, 27, 0)
    # Two brute-force bursts.
    rows.extend(_brute_force_rows(moment, "203.0.113.1", 14))
    rows.extend(_brute_force_rows(datetime(2026, 12, 1, 11, 46, 0), "203.0.113.2", 12))
    # A spread of suspicious URLs.
    moment = datetime(2026, 12, 1, 12, 0, 0)
    for _ in range(60):
        rows.append(_attack_row(moment))
        moment += timedelta(seconds=45)
    random.shuffle(rows)
    return _write(path_name, rows)


def build_malformed(path_name: str = "sample_malformed_logs.csv", count: int = 15) -> Path:
    rows = []
    moment = datetime(2026, 12, 1, 10, 0, 0)
    # A mix of valid rows and deliberately broken ones so the validator's
    # reject/accept split is easy to demonstrate.
    rows.append(_normal_row(moment, random.choice(NORMAL_IPS)))
    rows.append([_fmt(moment), "", "PUT", "/static/logo.png", 301, "alice", "N/A"])  # missing ip
    rows.append(["", random.choice(NORMAL_IPS), "GET", "/products", 200, "bob", "N/A"])  # missing timestamp
    for index in range(count - 3):
        rows.append(_malformed_row(moment + timedelta(seconds=(index + 1) * 10)))
    return _write(path_name, rows)


def build_mixed(n_rows: int, filename: str | None = None) -> Path:
    filename = filename or f"network_logs_{n_rows // 1000}k.csv"
    rows = []
    moment = BASE_TIME
    malformed_every = 100  # ~1% malformed rows
    duplicate_every = 250  # ~0.4% duplicate rows
    attack_every = 20      # ~5% suspicious URLs

    for index in range(n_rows):
        if index and index % malformed_every == 0:
            rows.append(_malformed_row(moment))
        elif index and index % attack_every == 0:
            rows.append(_attack_row(moment))
        else:
            rows.append(_normal_row(moment, random.choice(NORMAL_IPS)))
        moment += timedelta(seconds=random.randint(1, 8))
        if index and index % duplicate_every == 0:
            rows.append(list(rows[-1]))  # exact duplicate of the previous row

    # Guarantee at least one brute-force burst so the detector has something to find.
    rows.extend(_brute_force_rows(datetime(2026, 12, 2, 3, 0, 0), ATTACKER_IPS[0], 10))
    rows.extend(_brute_force_rows(datetime(2026, 12, 2, 5, 30, 0), ATTACKER_IPS[1], 10))
    return _write(filename, rows)


def generate_all() -> None:
    print("Generating datasets in", DATA_DIR)
    print(" -", build_normal())
    print(" -", build_attack())
    print(" -", build_malformed())
    print(" -", build_mixed(1000, "network_logs_1k.csv"))
    print(" -", build_mixed(50000, "network_logs_50k.csv"))
    print(" -", build_mixed(200000, "network_logs_200k.csv"))
    print("Done.")


def main(argv=None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        # Regenerate only the requested mixed sizes, e.g. "python generate_data.py 1000 50000".
        for token in argv:
            size = int(token)
            name = f"network_logs_{size // 1000}k.csv" if size % 1000 == 0 else f"network_logs_{size}.csv"
            print(" -", build_mixed(size, name))
        return
    generate_all()


if __name__ == "__main__":
    main()
