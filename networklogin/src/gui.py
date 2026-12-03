"""Professional CustomTkinter dashboard for the network log monitor.

The GUI is a pure view/controller layer: all heavy logic lives in the backend
modules. Analysis runs in a **background thread** and reports progress to the
Tk main loop through a :class:`queue.Queue` polled with ``after()`` - widgets are
never touched from a worker thread, so the interface never freezes.

If CustomTkinter is not installed the module falls back to a small Tkinter shim
so the application still starts.
"""

from __future__ import annotations

import os
import queue
import threading
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import processor, reporter, scoring
from .reporter import AlertManager

try:  # pragma: no cover - depends on the environment
    import customtkinter as ctk

    CTK_AVAILABLE = True
except Exception:  # pragma: no cover - fallback path
    ctk = None
    CTK_AVAILABLE = False


# ---------------------------------------------------------------------------
# Tkinter fallback shim (used only when CustomTkinter is unavailable)
# ---------------------------------------------------------------------------
def _build_fallback():
    import tkinter as tk
    from tkinter import ttk as _ttk
    from types import SimpleNamespace

    class CTk(tk.Tk):
        def __init__(self, fg_color=None, **kwargs):
            super().__init__(**kwargs)
            if fg_color:
                self.configure(bg=fg_color)

    class CTkFrame(tk.Frame):
        def __init__(self, master=None, fg_color=None, corner_radius=None, **kwargs):
            super().__init__(master, **{k: v for k, v in kwargs.items() if k in ("width", "height")})
            if fg_color:
                self.configure(bg=fg_color)

    class CTkLabel(tk.Label):
        def __init__(self, master=None, text="", text_color=None, wraplength=0, **kwargs):
            super().__init__(
                master,
                text=text,
                fg=text_color or "#e5e7eb",
                bg=kwargs.pop("fg_color", None) or kwargs.pop("bg", "#111111"),
                wraplength=wraplength,
                anchor=kwargs.get("anchor", "w"),
                justify=kwargs.get("justify", "left"),
                font=kwargs.get("font"),
            )

    class CTkButton(tk.Button):
        def __init__(self, master=None, text="", command=None, fg_color=None, text_color=None, **kwargs):
            super().__init__(
                master,
                text=text,
                command=command,
                bg=fg_color or "#1f6feb",
                fg=text_color or "#ffffff",
                activebackground=fg_color or "#1f6feb",
                relief="flat",
                font=kwargs.get("font"),
                width=kwargs.get("width", 12),
                cursor="hand2",
            )

    class CTkEntry(tk.Entry):
        def __init__(self, master=None, textvariable=None, placeholder_text="", **kwargs):
            super().__init__(master, textvariable=textvariable, relief="flat")

    class CTkOptionMenu(_ttk.Combobox):
        def __init__(self, master=None, values=None, variable=None, command=None, **kwargs):
            super().__init__(master, values=values or [], textvariable=variable, state="readonly")
            self._command = command
            self.bind("<<ComboboxSelected>>", lambda _e: command(self.get()) if command else None)

        def set(self, value):
            super().set(value)

        def get(self):
            return super().get()

    class CTkProgressBar(_ttk.Progressbar):
        def __init__(self, master=None, **kwargs):
            super().__init__(master, mode="determinate", maximum=1.0)

        def set(self, value):
            self["value"] = value

        def get(self):
            return self["value"]

    class CTkScrollableFrame(tk.Frame):
        def __init__(self, master=None, fg_color=None, **kwargs):
            super().__init__(master, bg=fg_color or "#111111")

    class CTkTextbox(tk.Text):
        def __init__(self, master=None, fg_color=None, text_color=None, wrap="none", **kwargs):
            super().__init__(master, bg=fg_color or "#111111", fg=text_color or "#e5e7eb", wrap=wrap)

    class CTkToplevel(tk.Toplevel):
        def __init__(self, master=None, fg_color=None, **kwargs):
            super().__init__(master, **kwargs)
            if fg_color:
                self.configure(bg=fg_color)

    return SimpleNamespace(
        CTk=CTk,
        CTkFrame=CTkFrame,
        CTkLabel=CTkLabel,
        CTkButton=CTkButton,
        CTkEntry=CTkEntry,
        CTkOptionMenu=CTkOptionMenu,
        CTkComboBox=CTkOptionMenu,
        CTkProgressBar=CTkProgressBar,
        CTkScrollableFrame=CTkScrollableFrame,
        CTkTextbox=CTkTextbox,
        CTkToplevel=CTkToplevel,
        set_appearance_mode=lambda *a, **k: None,
        set_default_color_theme=lambda *a, **k: None,
    )


if not CTK_AVAILABLE:  # pragma: no cover - fallback path
    ctk = _build_fallback()


COLORS = {
    "bg": "#0b1220",
    "panel": "#111827",
    "card": "#0f172a",
    "accent": "#1f6feb",
    "accent2": "#22d3ee",
    "text": "#e5e7eb",
    "muted": "#94a3b8",
    "danger": "#ef4444",
    "warn": "#f59e0b",
    "ok": "#22c55e",
}

PAGES = [
    ("home", "Home Dashboard"),
    ("upload", "File Upload"),
    ("validation", "Data Validation"),
    ("threat", "Threat Detection"),
    ("analytics", "Security Analytics"),
    ("alerts", "Security Alerts"),
    ("performance", "Performance Analysis"),
    ("reports", "Reports"),
]

CATEGORY_LABELS = {
    "SQL_Injection": "SQL Injection",
    "Directory_Traversal": "Directory Traversal",
    "Sensitive_Path": "Sensitive Path Probing",
    "Brute_Force": "Brute Force",
}

SEVERITY_COLORS = {
    "CRITICAL": COLORS["danger"],
    "HIGH": "#f97316",
    "MEDIUM": COLORS["warn"],
    "LOW": COLORS["ok"],
    "Low": COLORS["ok"],
    "Medium": COLORS["warn"],
    "High": "#f97316",
    "Critical": COLORS["danger"],
}


class _AnalysisCancelled(Exception):
    """Raised inside the worker when the user presses Stop."""


class DashboardApp(ctk.CTk):
    """The eight-page application window."""

    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Intelligent Network Log Monitoring and Cyberattack Detection System")
        self.geometry("1320x800")
        self.minsize(1120, 720)
        try:
            self.configure(fg_color=COLORS["bg"])
        except Exception:
            pass

        # --- state ---------------------------------------------------------
        self.selected_files: list[Path] = []
        self.result = None
        self.alert_manager = AlertManager()
        self.validation_stats: dict = {}
        self._stop_event = threading.Event()
        self._progress_queue: "queue.Queue" = queue.Queue()
        self._worker: threading.Thread | None = None
        self._page_frames: dict[str, object] = {}
        self._current_page: str | None = None
        self._stats_labels: dict[str, object] = {}
        self._trees: dict[str, object] = {}
        self._analytics_canvas = None
        self._performance_canvas = None

        self._build_layout()
        self._build_pages()
        self.show_page("home")
        self.after(100, self._poll_progress_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=250, corner_radius=0, fg_color=COLORS["panel"])
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_propagate(False)

        title = ctk.CTkLabel(
            sidebar,
            text="Cyber Log Monitor",
            font=("Segoe UI", 20, "bold"),
            text_color=COLORS["accent2"],
        )
        title.pack(padx=18, pady=(22, 4), anchor="w")
        subtitle = ctk.CTkLabel(
            sidebar,
            text="Attack Detection System",
            font=("Segoe UI", 12),
            text_color=COLORS["muted"],
        )
        subtitle.pack(padx=18, pady=(0, 18), anchor="w")

        self._nav_buttons = {}
        for key, label in PAGES:
            button = ctk.CTkButton(
                sidebar,
                text=label,
                anchor="w",
                corner_radius=8,
                height=38,
                fg_color="transparent",
                text_color=COLORS["text"],
                hover_color=COLORS["card"],
                command=lambda k=key: self.show_page(k),
            )
            button.pack(padx=12, pady=3, fill="x")
            self._nav_buttons[key] = button

        self.sidebar_status = ctk.CTkLabel(
            sidebar,
            text="Idle",
            font=("Segoe UI", 11),
            text_color=COLORS["muted"],
            wraplength=210,
            justify="left",
        )
        self.sidebar_status.pack(side="bottom", padx=18, pady=18, anchor="w")

        self.content = ctk.CTkFrame(self, corner_radius=0, fg_color=COLORS["bg"])
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

    def _build_pages(self) -> None:
        builders = {
            "home": self._build_home,
            "upload": self._build_upload,
            "validation": self._build_validation,
            "threat": self._build_threat,
            "analytics": self._build_analytics,
            "alerts": self._build_alerts,
            "performance": self._build_performance,
            "reports": self._build_reports,
        }
        for key, _label in PAGES:
            frame = ctk.CTkFrame(self.content, corner_radius=0, fg_color=COLORS["bg"])
            frame.grid(row=0, column=0, sticky="nsew")
            frame.grid_columnconfigure(0, weight=1)
            self._page_frames[key] = frame
            builders[key](frame)

    def show_page(self, key: str) -> None:
        frame = self._page_frames[key]
        frame.tkraise()
        self._current_page = key
        for nav_key, button in self._nav_buttons.items():
            active = nav_key == key
            try:
                button.configure(fg_color=COLORS["accent"] if active else "transparent")
            except Exception:
                pass
        if key == "analytics":
            self._draw_analytics()
        elif key == "performance":
            self._draw_performance()

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------
    def _page_title(self, parent, text: str, subtitle: str = "") -> None:
        ctk.CTkLabel(parent, text=text, font=("Segoe UI", 22, "bold"), text_color=COLORS["text"]).pack(
            padx=24, pady=(20, 2), anchor="w"
        )
        if subtitle:
            ctk.CTkLabel(parent, text=subtitle, font=("Segoe UI", 12), text_color=COLORS["muted"]).pack(
                padx=24, pady=(0, 12), anchor="w"
            )

    def _card(self, parent, title: str, value: str = "-", key: str | None = None):
        card = ctk.CTkFrame(parent, corner_radius=12, fg_color=COLORS["card"])
        ctk.CTkLabel(card, text=title, font=("Segoe UI", 12), text_color=COLORS["muted"]).pack(
            padx=16, pady=(14, 2), anchor="w"
        )
        value_label = ctk.CTkLabel(card, text=value, font=("Segoe UI", 24, "bold"), text_color=COLORS["accent2"])
        value_label.pack(padx=16, pady=(0, 14), anchor="w")
        if key:
            self._stats_labels[key] = value_label
        return card

    def _treeview(self, parent, name: str, columns, headings, widths=None, height=14):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "Cyber.Treeview",
            background=COLORS["card"],
            fieldbackground=COLORS["card"],
            foreground=COLORS["text"],
            rowheight=24,
            borderwidth=0,
        )
        style.configure("Cyber.Treeview.Heading", background=COLORS["panel"], foreground=COLORS["accent2"])

        container = ctk.CTkFrame(parent, corner_radius=10, fg_color=COLORS["card"])
        tree = ttk.Treeview(container, columns=columns, show="headings", height=height, style="Cyber.Treeview")
        for index, column in enumerate(columns):
            tree.heading(column, text=headings[index])
            width = widths[index] if widths else 120
            tree.column(column, width=width, anchor="w")
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        scrollbar.pack(side="right", fill="y", pady=8)
        self._trees[name] = tree
        return container, tree

    # ------------------------------------------------------------------
    # Page 1 - Home dashboard
    # ------------------------------------------------------------------
    def _build_home(self, parent) -> None:
        self._page_title(
            parent,
            "Intelligent Network Log Monitoring",
            "Analyse offline CSV network logs for SQLi, traversal, sensitive-path probing and brute force.",
        )
        grid = ctk.CTkFrame(parent, fg_color="transparent")
        grid.pack(fill="x", padx=24, pady=6)
        for column in range(3):
            grid.grid_columnconfigure(column, weight=1)

        cards = [
            ("Total Files", "total_files"),
            ("Total Records", "total_records"),
            ("Valid Records", "valid_records"),
            ("Invalid / Incomplete", "invalid_records"),
            ("Suspicious Activities", "suspicious"),
            ("Critical Alerts", "critical"),
        ]
        for index, (title, key) in enumerate(cards):
            card = self._card(grid, title, "0", key)
            card.grid(row=index // 3, column=index % 3, padx=8, pady=8, sticky="ew")

        ctk.CTkLabel(parent, text="Top Risk Summary", font=("Segoe UI", 15, "bold"), text_color=COLORS["accent2"]).pack(
            padx=24, pady=(14, 4), anchor="w"
        )
        self.home_top_risk = ctk.CTkTextbox(parent, height=180, fg_color=COLORS["card"], text_color=COLORS["text"])
        self.home_top_risk.pack(fill="both", expand=True, padx=24, pady=(0, 20))
        self.home_top_risk.insert("1.0", "No analysis run yet. Open 'File Upload' to select CSV files and start.")
        try:
            self.home_top_risk.configure(state="disabled")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Page 2 - File upload
    # ------------------------------------------------------------------
    def _build_upload(self, parent) -> None:
        self._page_title(parent, "File Upload", "Select one or more CSV log files and choose a processing mode.")

        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.pack(fill="x", padx=24, pady=4)
        ctk.CTkButton(toolbar, text="Browse CSV files", command=self._browse_files, width=150).pack(side="left", padx=4)
        ctk.CTkButton(
            toolbar, text="Remove selected", command=self._remove_selected, width=140, fg_color=COLORS["card"]
        ).pack(side="left", padx=4)
        ctk.CTkButton(toolbar, text="Clear all", command=self._clear_files, width=100, fg_color=COLORS["card"]).pack(
            side="left", padx=4
        )

        self.upload_list = ctk.CTkTextbox(parent, height=220, fg_color=COLORS["card"], text_color=COLORS["text"])
        self.upload_list.pack(fill="both", expand=True, padx=24, pady=10)

        controls = ctk.CTkFrame(parent, fg_color="transparent")
        controls.pack(fill="x", padx=24, pady=4)
        ctk.CTkLabel(controls, text="Processing mode:", text_color=COLORS["text"]).pack(side="left", padx=(0, 8))
        self.mode_var = ctk.StringVar(value="Sequential") if CTK_AVAILABLE else None
        if self.mode_var is None:
            import tkinter as tk

            self.mode_var = tk.StringVar(value="Sequential")
        self.mode_menu = ctk.CTkOptionMenu(
            controls,
            values=["Sequential", "Threading", "Multiprocessing"],
            variable=self.mode_var,
            width=170,
        )
        self.mode_menu.pack(side="left")

        ctk.CTkButton(controls, text="Start Analysis", command=self.start_analysis, width=140, fg_color=COLORS["accent2"], text_color="#04121f").pack(
            side="left", padx=16
        )
        self.stop_button = ctk.CTkButton(
            controls, text="Stop", command=self.stop_analysis, width=100, fg_color=COLORS["danger"], state="disabled"
        )
        self.stop_button.pack(side="left")

        self.progress = ctk.CTkProgressBar(parent, width=600)
        self.progress.pack(fill="x", padx=24, pady=(14, 4))
        self.progress.set(0)
        self.upload_status = ctk.CTkLabel(parent, text="Ready.", text_color=COLORS["muted"])
        self.upload_status.pack(padx=24, pady=(0, 16), anchor="w")

    # ------------------------------------------------------------------
    # Page 3 - Data validation
    # ------------------------------------------------------------------
    def _build_validation(self, parent) -> None:
        self._page_title(parent, "Data Validation", "Every malformed, duplicate or incomplete record is explained - nothing is silently dropped.")
        grid = ctk.CTkFrame(parent, fg_color="transparent")
        grid.pack(fill="x", padx=24, pady=6)
        for column in range(4):
            grid.grid_columnconfigure(column, weight=1)

        cards = [
            ("Total Records", "v_total"),
            ("Valid", "v_valid"),
            ("Invalid", "v_invalid"),
            ("Duplicate", "v_duplicate"),
            ("Incomplete", "v_incomplete"),
            ("Missing Values", "v_missing"),
            ("Invalid IPs", "v_ips"),
            ("Invalid Timestamps", "v_ts"),
        ]
        for index, (title, key) in enumerate(cards):
            card = self._card(grid, title, "0", key)
            card.grid(row=index // 4, column=index % 4, padx=8, pady=8, sticky="ew")

        ctk.CTkButton(parent, text="Inspect rejected records", command=self._show_rejected, width=200).pack(
            padx=24, pady=10, anchor="w"
        )

    # ------------------------------------------------------------------
    # Page 4 - Threat detection
    # ------------------------------------------------------------------
    def _build_threat(self, parent) -> None:
        self._page_title(parent, "Threat Detection", "Suspicious source IPs with category, severity, risk score and evidence.")
        container, _tree = self._treeview(
            parent,
            "threat",
            ("ip", "category", "severity", "risk", "url", "evidence"),
            ("Source IP", "Category", "Severity", "Risk", "URL", "Evidence"),
            widths=[140, 150, 90, 60, 260, 240],
            height=16,
        )
        container.pack(fill="both", expand=True, padx=24, pady=10)

    # ------------------------------------------------------------------
    # Page 5 - Security analytics
    # ------------------------------------------------------------------
    def _build_analytics(self, parent) -> None:
        self._page_title(parent, "Security Analytics", "Charts built from the actual processed records.")
        self.analytics_frame = ctk.CTkFrame(parent, corner_radius=10, fg_color=COLORS["card"])
        self.analytics_frame.pack(fill="both", expand=True, padx=24, pady=10)
        self.analytics_placeholder = ctk.CTkLabel(
            self.analytics_frame, text="Run an analysis to populate the charts.", text_color=COLORS["muted"]
        )
        self.analytics_placeholder.pack(padx=20, pady=20)

    # ------------------------------------------------------------------
    # Page 6 - Security alerts
    # ------------------------------------------------------------------
    def _build_alerts(self, parent) -> None:
        self._page_title(parent, "Security Alerts", "Search, filter and export the structured alert history.")
        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.pack(fill="x", padx=24, pady=4)
        ctk.CTkLabel(bar, text="Search:", text_color=COLORS["text"]).pack(side="left", padx=(0, 6))
        self.search_var = self._make_var("")
        ctk.CTkEntry(bar, textvariable=self.search_var, width=220, placeholder_text="IP / URL / text").pack(side="left", padx=4)
        ctk.CTkButton(bar, text="Apply", command=self.refresh_alerts, width=80).pack(side="left", padx=4)

        ctk.CTkLabel(bar, text="Severity:", text_color=COLORS["text"]).pack(side="left", padx=(14, 6))
        self.sev_var = self._make_var("All")
        ctk.CTkOptionMenu(bar, values=["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"], variable=self.sev_var, width=120, command=lambda _v: self.refresh_alerts()).pack(side="left")

        ctk.CTkLabel(bar, text="Category:", text_color=COLORS["text"]).pack(side="left", padx=(14, 6))
        self.cat_var = self._make_var("All")
        ctk.CTkOptionMenu(
            bar,
            values=["All", "SQL_Injection", "Directory_Traversal", "Sensitive_Path", "Brute_Force"],
            variable=self.cat_var,
            width=170,
            command=lambda _v: self.refresh_alerts(),
        ).pack(side="left")

        ctk.CTkButton(bar, text="Refresh", command=self.refresh_alerts, width=90, fg_color=COLORS["card"]).pack(
            side="left", padx=10
        )
        ctk.CTkButton(bar, text="Export CSV", command=self.export_alerts, width=110, fg_color=COLORS["accent2"], text_color="#04121f").pack(side="left")

        container, _tree = self._treeview(
            parent,
            "alerts",
            ("id", "time", "ip", "category", "severity", "risk", "description"),
            ("Alert ID", "Timestamp", "Source IP", "Category", "Severity", "Risk", "Description"),
            widths=[100, 150, 140, 150, 90, 60, 320],
            height=16,
        )
        container.pack(fill="both", expand=True, padx=24, pady=10)

    # ------------------------------------------------------------------
    # Page 7 - Performance analysis
    # ------------------------------------------------------------------
    def _build_performance(self, parent) -> None:
        self._page_title(parent, "Performance Analysis", "Actual measured execution time for the three processing modes.")
        grid = ctk.CTkFrame(parent, fg_color="transparent")
        grid.pack(fill="x", padx=24, pady=6)
        for column in range(4):
            grid.grid_columnconfigure(column, weight=1)
        cards = [
            ("Sequential (s)", "p_seq"),
            ("Threading (s)", "p_thread"),
            ("Multiprocessing (s)", "p_proc"),
            ("Records", "p_records"),
        ]
        for index, (title, key) in enumerate(cards):
            card = self._card(grid, title, "-", key)
            card.grid(row=0, column=index, padx=8, pady=8, sticky="ew")

        self.performance_frame = ctk.CTkFrame(parent, corner_radius=10, fg_color=COLORS["card"])
        self.performance_frame.pack(fill="both", expand=True, padx=24, pady=10)
        self.performance_placeholder = ctk.CTkLabel(
            self.performance_frame, text="Run the benchmark (python tests/benchmark.py) or an analysis.", text_color=COLORS["muted"]
        )
        self.performance_placeholder.pack(padx=20, pady=20)
        self._perf_times: dict[str, float] = {}

    # ------------------------------------------------------------------
    # Page 8 - Reports
    # ------------------------------------------------------------------
    def _build_reports(self, parent) -> None:
        self._page_title(parent, "Reports", "Open the CSV reports generated in the output/ folder.")
        buttons = ctk.CTkFrame(parent, fg_color="transparent")
        buttons.pack(fill="x", padx=24, pady=6)
        mapping = [
            ("Alerts report", reporter.ALERTS_REPORT),
            ("Validation report", reporter.VALIDATION_REPORT),
            ("Performance report", reporter.PERFORMANCE_REPORT),
            ("Activity log", reporter.ACTIVITY_LOG),
        ]
        for label, path in mapping:
            ctk.CTkButton(buttons, text=label, width=170, command=lambda p=path: self._open_report(p), fg_color=COLORS["card"]).pack(
                side="left", padx=6, pady=6
            )
        self.reports_view = ctk.CTkTextbox(parent, fg_color=COLORS["card"], text_color=COLORS["text"])
        self.reports_view.pack(fill="both", expand=True, padx=24, pady=10)
        self.reports_view.insert("1.0", "Select a report to preview it here.")

    def _make_var(self, value: str):
        import tkinter as tk

        return tk.StringVar(value=value)

    # ------------------------------------------------------------------
    # File selection
    # ------------------------------------------------------------------
    def _browse_files(self) -> None:
        paths = filedialog.askopenfilenames(title="Select CSV log files", filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        for path in paths:
            candidate = Path(path)
            if candidate.suffix.lower() != ".csv":
                messagebox.showwarning("Invalid file", f"'{candidate.name}' is not a .csv file and was skipped.")
                continue
            if candidate not in self.selected_files:
                self.selected_files.append(candidate)
        self._refresh_file_list()
        reporter.log_activity(f"File upload: {len(paths)} file(s) selected")

    def _remove_selected(self) -> None:
        self.selected_files = []
        self._refresh_file_list()

    def _clear_files(self) -> None:
        self.selected_files = []
        self._refresh_file_list()

    def _refresh_file_list(self) -> None:
        self.upload_list.delete("1.0", "end")
        if not self.selected_files:
            self.upload_list.insert("1.0", "No files selected.")
            return
        for path in self.selected_files:
            size = path.stat().st_size if path.exists() else 0
            self.upload_list.insert("end", f"{path.name}   ({size:,} bytes)\n")
        self.upload_status.configure(text=f"{len(self.selected_files)} file(s) ready.")

    # ------------------------------------------------------------------
    # Analysis lifecycle
    # ------------------------------------------------------------------
    def start_analysis(self) -> None:
        if not self.selected_files:
            messagebox.showinfo("No files", "Please select at least one CSV file first.")
            return
        if self._worker and self._worker.is_alive():
            messagebox.showinfo("Busy", "An analysis is already running.")
            return

        missing = [str(path) for path in self.selected_files if not path.exists()]
        if missing:
            messagebox.showerror("Missing files", "These files no longer exist:\n" + "\n".join(missing))
            return

        self._stop_event.clear()
        self.progress.set(0)
        self.upload_status.configure(text="Starting analysis...")
        self.sidebar_status.configure(text="Analysing...")
        self.stop_button.configure(state="normal")

        mode = self.mode_var.get()
        runner = processor.RUNNERS.get(mode, processor.run_sequential)
        files = list(self.selected_files)

        def work():
            try:
                result = runner(files, export_report=True, progress_cb=self._progress_callback)
                self._progress_queue.put(("done", result))
            except _AnalysisCancelled:
                self._progress_queue.put(("stopped", None))
            except Exception as exc:  # surface worker errors to the UI
                self._progress_queue.put(("error", str(exc)))

        reporter.log_activity(f"Analysis started (mode={mode}, files={len(files)})")
        self._worker = threading.Thread(target=work, daemon=True)
        self._worker.start()

    def _progress_callback(self, done: int, total: int, name: str) -> None:
        if self._stop_event.is_set():
            raise _AnalysisCancelled()
        self._progress_queue.put(("progress", done, total, name))

    def stop_analysis(self) -> None:
        self._stop_event.set()
        self.upload_status.configure(text="Stopping after the current file...")
        self.sidebar_status.configure(text="Stopping...")

    def _poll_progress_queue(self) -> None:
        try:
            while True:
                message = self._progress_queue.get_nowait()
                kind = message[0]
                if kind == "progress":
                    _, done, total, name = message
                    self.progress.set(done / total if total else 0)
                    self.upload_status.configure(text=f"Processing {done}/{total}: {name}")
                elif kind == "done":
                    self._on_analysis_done(message[1])
                elif kind == "stopped":
                    self.upload_status.configure(text="Analysis stopped by user.")
                    self.sidebar_status.configure(text="Idle")
                    self.stop_button.configure(state="disabled")
                elif kind == "error":
                    messagebox.showerror("Analysis error", message[1])
                    self.upload_status.configure(text="Analysis failed.")
                    self.sidebar_status.configure(text="Idle")
                    self.stop_button.configure(state="disabled")
        except queue.Empty:
            pass
        self.after(100, self._poll_progress_queue)

    def _on_analysis_done(self, result) -> None:
        self.result = result
        self.alert_manager.replace(result.alerts)
        self.validation_stats = {
            "total_records": len(result.valid_records) + len(result.invalid_records) + len(result.duplicate_records) + len(result.incomplete_records),
            "valid_records": len(result.valid_records),
            "invalid_records": len(result.invalid_records),
            "duplicate_records": len(result.duplicate_records),
            "incomplete_records": len(result.incomplete_records),
            "missing_values": len(result.incomplete_records),
            "invalid_ips": sum(1 for r in result.invalid_records if "source_ip" in r["reason"]),
            "invalid_timestamps": sum(1 for r in result.invalid_records if "timestamp" in r["reason"]),
        }
        self.progress.set(1.0)
        self.upload_status.configure(
            text=f"Done - {len(result.valid_records):,} valid records, {len(result.alerts):,} alerts in {result.elapsed_seconds:.2f}s."
        )
        self.sidebar_status.configure(text=f"Last run: {result.mode}\n{len(result.alerts):,} alerts")
        self.stop_button.configure(state="disabled")
        self._populate_all()
        messagebox.showinfo("Analysis complete", f"{len(result.alerts):,} alerts generated.")

    def _populate_all(self) -> None:
        result = self.result
        if not result:
            return
        by_severity = self.alert_manager.count_by_severity()
        self._set("total_files", f"{len(result.files):,}")
        self._set("total_records", f"{self.validation_stats['total_records']:,}")
        self._set("valid_records", f"{len(result.valid_records):,}")
        self._set("invalid_records", f"{len(result.invalid_records) + len(result.incomplete_records) + len(result.duplicate_records):,}")
        self._set("suspicious", f"{len(result.alerts):,}")
        self._set("critical", f"{by_severity.get('CRITICAL', 0):,}")

        self._set("v_total", f"{self.validation_stats['total_records']:,}")
        self._set("v_valid", f"{self.validation_stats['valid_records']:,}")
        self._set("v_invalid", f"{self.validation_stats['invalid_records']:,}")
        self._set("v_duplicate", f"{self.validation_stats['duplicate_records']:,}")
        self._set("v_incomplete", f"{self.validation_stats['incomplete_records']:,}")
        self._set("v_missing", f"{self.validation_stats['missing_values']:,}")
        self._set("v_ips", f"{self.validation_stats['invalid_ips']:,}")
        self._set("v_ts", f"{self.validation_stats['invalid_timestamps']:,}")

        self._perf_times = {
            "Sequential": result.elapsed_seconds,
        }
        self._set("p_seq", f"{result.elapsed_seconds:.3f}" if result.mode == "Sequential" else "-")
        self._set("p_thread", f"{result.elapsed_seconds:.3f}" if result.mode == "Threading" else "-")
        self._set("p_proc", f"{result.elapsed_seconds:.3f}" if result.mode == "Multiprocessing" else "-")
        self._set("p_records", f"{len(result.valid_records):,}")

        self._populate_threat_table()
        self.refresh_alerts()
        self._update_top_risk()
        self._draw_analytics()
        self._draw_performance()

    def _set(self, key: str, value: str) -> None:
        label = self._stats_labels.get(key)
        if label is not None:
            try:
                label.configure(text=value)
            except Exception:
                pass

    def _update_top_risk(self) -> None:
        lines = []
        for entry in scoring.top_risky_ips(self.result.risk_scores, limit=8):
            lines.append(
                f"{entry['source_ip']:<20} score={entry['risk_score']:>6.2f}  {entry['severity']:<8} "
                f"requests={entry['requests']:<6} failed={entry['failed_logins']:<5} url_alerts={entry['url_alerts']}"
            )
        text = "\n".join(lines) if lines else "No data."
        try:
            self.home_top_risk.configure(state="normal")
            self.home_top_risk.delete("1.0", "end")
            self.home_top_risk.insert("1.0", text)
            self.home_top_risk.configure(state="disabled")
        except Exception:
            pass

    def _populate_threat_table(self) -> None:
        tree = self._trees.get("threat")
        if tree is None:
            return
        for item in tree.get_children():
            tree.delete(item)
        for alert in self.alert_manager.all():
            tree.insert(
                "",
                "end",
                values=(
                    alert.get("source_ip", ""),
                    CATEGORY_LABELS.get(alert.get("category", ""), alert.get("category", "")),
                    alert.get("severity", ""),
                    alert.get("risk_score", 0),
                    alert.get("url", ""),
                    alert.get("evidence", ""),
                ),
            )

    def refresh_alerts(self) -> None:
        tree = self._trees.get("alerts")
        if tree is None:
            return
        for item in tree.get_children():
            tree.delete(item)
        alerts = self.alert_manager.filter(
            severity=self.sev_var.get() if hasattr(self, "sev_var") else None,
            category=self.cat_var.get() if hasattr(self, "cat_var") else None,
            text=self.search_var.get() if hasattr(self, "search_var") else None,
        )
        for alert in alerts:
            tree.insert(
                "",
                "end",
                values=(
                    alert.get("detection_id", ""),
                    alert.get("timestamp", ""),
                    alert.get("source_ip", ""),
                    CATEGORY_LABELS.get(alert.get("category", ""), alert.get("category", "")),
                    alert.get("severity", ""),
                    alert.get("risk_score", 0),
                    alert.get("description", ""),
                ),
            )

    def export_alerts(self) -> None:
        if not self.alert_manager.all():
            messagebox.showinfo("No alerts", "Run an analysis first.")
            return
        path = reporter.write_alerts_report(reporter.ALERTS_REPORT, self.alert_manager.all())
        messagebox.showinfo("Exported", f"Alerts exported to:\n{path}")

    def _show_rejected(self) -> None:
        if not self.result:
            messagebox.showinfo("No data", "Run an analysis first.")
            return
        window = ctk.CTkToplevel(self)
        window.title("Rejected records")
        window.geometry("900x520")
        textbox = ctk.CTkTextbox(window, fg_color=COLORS["card"], text_color=COLORS["text"])
        textbox.pack(fill="both", expand=True, padx=12, pady=12)
        rejected = self.result.invalid_records + self.result.duplicate_records + self.result.incomplete_records
        textbox.insert("1.0", f"{len(rejected)} rejected record(s)\n" + "-" * 70 + "\n")
        for record in rejected[:500]:
            values = record["values"]
            textbox.insert(
                "end",
                f"[{record['record_type']}] line {record['line']}: {record['reason']}\n"
                f"    {values.get('timestamp', '')} | {values.get('source_ip', '')} | {values.get('url', '')}\n",
            )

    # ------------------------------------------------------------------
    # Charts
    # ------------------------------------------------------------------
    def _draw_analytics(self) -> None:
        try:
            import matplotlib

            matplotlib.use("TkAgg")
            from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
            from matplotlib.figure import Figure
        except Exception:
            return
        if not self.result:
            return
        if getattr(self, "analytics_placeholder", None) is not None:
            try:
                self.analytics_placeholder.destroy()
            except Exception:
                pass
            self.analytics_placeholder = None

        stats = self.result.login_stats or {}
        categories = self.alert_manager.count_by_category()
        severities = self.alert_manager.count_by_severity()
        tops = scoring.top_risky_ips(self.result.risk_scores, limit=8)

        if self._analytics_canvas is not None:
            self._analytics_canvas.get_tk_widget().destroy()

        figure = Figure(figsize=(9, 5.2), dpi=100, facecolor=COLORS["card"])
        axes = figure.subplots(2, 2)

        axes[0][0].set_facecolor(COLORS["card"])
        axes[0][0].bar(
            ["Success", "Failed"],
            [stats.get("successful_attempts", 0), stats.get("failed_attempts", 0)],
            color=[COLORS["ok"], COLORS["danger"]],
        )
        axes[0][0].set_title("Login outcomes", color=COLORS["text"])

        axes[0][1].set_facecolor(COLORS["card"])
        if categories:
            axes[0][1].barh(
                [CATEGORY_LABELS.get(k, k) for k in categories],
                list(categories.values()),
                color=COLORS["accent2"],
            )
        axes[0][1].set_title("Attack categories", color=COLORS["text"])

        axes[1][0].set_facecolor(COLORS["card"])
        if severities:
            axes[1][0].pie(list(severities.values()), labels=list(severities.keys()), autopct="%1.0f%%")
        axes[1][0].set_title("Severity distribution", color=COLORS["text"])

        axes[1][1].set_facecolor(COLORS["card"])
        if tops:
            axes[1][1].bar(
                [entry["source_ip"] for entry in tops],
                [entry["risk_score"] for entry in tops],
                color=COLORS["warn"],
            )
            axes[1][1].tick_params(axis="x", rotation=60, labelsize=7)
        axes[1][1].set_title("Top risk IPs", color=COLORS["text"])

        for row in axes:
            for axis in row:
                axis.tick_params(colors=COLORS["muted"], labelsize=8)
        figure.tight_layout()

        canvas = FigureCanvasTkAgg(figure, master=self.analytics_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)
        self._analytics_canvas = canvas

    def _draw_performance(self) -> None:
        if not self._perf_times:
            return
        try:
            import matplotlib

            matplotlib.use("TkAgg")
            from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
            from matplotlib.figure import Figure
        except Exception:
            return
        if getattr(self, "performance_placeholder", None) is not None:
            try:
                self.performance_placeholder.destroy()
            except Exception:
                pass
            self.performance_placeholder = None
        if self._performance_canvas is not None:
            self._performance_canvas.get_tk_widget().destroy()

        figure = Figure(figsize=(8, 3.4), dpi=100, facecolor=COLORS["card"])
        axis = figure.subplots()
        axis.set_facecolor(COLORS["card"])
        axis.bar(list(self._perf_times.keys()), list(self._perf_times.values()), color=COLORS["accent"])
        axis.set_title("Execution time by processing mode (s)", color=COLORS["text"])
        axis.tick_params(colors=COLORS["muted"])
        figure.tight_layout()
        canvas = FigureCanvasTkAgg(figure, master=self.performance_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)
        self._performance_canvas = canvas

    # ------------------------------------------------------------------
    # Reports
    # ------------------------------------------------------------------
    def _open_report(self, path) -> None:
        path = Path(path)
        if not path.exists():
            messagebox.showinfo("Missing", f"Report not found yet:\n{path}")
            return
        try:
            with path.open("r", encoding="utf-8") as handle:
                preview = handle.read(4000)
            self.reports_view.delete("1.0", "end")
            self.reports_view.insert("1.0", f"{path}\n" + "-" * 70 + "\n" + preview)
        except Exception as exc:
            messagebox.showerror("Error", f"Could not read the report: {exc}")
        try:
            os.startfile(str(path))  # noqa: S606 - open with the OS default app
        except Exception:
            pass

    # ------------------------------------------------------------------
    def _on_close(self) -> None:
        self._stop_event.set()
        reporter.log_activity("Application window closed")
        self.destroy()


def launch() -> None:
    """Create and run the dashboard."""

    app = DashboardApp()
    app.mainloop()
