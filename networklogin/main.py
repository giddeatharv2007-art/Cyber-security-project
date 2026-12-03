"""Application entry point.

Bootstraps logging, makes sure the ``output/`` folder exists, launches the
CustomTkinter dashboard and always writes a shutdown line to the activity log.

Run with::

    python main.py
"""

from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path

# Make ``src`` importable regardless of the working directory.
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.reporter import OUTPUT_DIR, log_activity, setup_logging  # noqa: E402


def main() -> int:
    """Start the desktop application."""

    try:
        setup_logging()
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        log_activity("Application startup")

        from src.gui import launch  # imported late so logging is ready first

        launch()
        return 0
    except Exception as exc:  # surface startup failures in the log + console
        log_activity(f"Fatal startup error: {exc}", level="error")
        raise
    finally:
        log_activity("Application shutdown")


if __name__ == "__main__":
    # Required for frozen executables / spawn-based multiprocessing on Windows.
    multiprocessing.freeze_support()
    raise SystemExit(main())
