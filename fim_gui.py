# File Integrity Monitor - desktop GUI.
# Tkinter only. All hashing and baseline work comes from fim_core.
"""Tkinter GUI for the File Integrity Monitor.

Mac-style layout: a slim sidebar on the left, one clean panel on
the right. Scans run in a worker thread and post results back with
`after`, so the window stays responsive while files are hashed.
"""

from __future__ import annotations

import logging
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

LOGGER = logging.getLogger("fim_gui")

from fim_core import (
    VERSION,
    check_for_update,
    create_baseline,
    export_scan_results,
    find_baseline_dir,
    get_history,
    get_key_path,
    get_project_root,
    get_status,
    get_theme_colours,
    load_config,
    resolve_baseline_dir,
    rotate_baseline_key,
    save_config,
    setup_logging,
    update_baseline,
    verify_baseline,
)
from fim_tray import TrayController, tray_available

STATUS_COLOURS = {
    "OK": "green",
    "MODIFIED": "red",
    "DELETED": "red",
    "ADDED": "orange",
    "RENAMED": "orange",
    "PERMISSION_CHANGED": "orange",
    "INCOMPLETE": "red",
}

# Segoe UI is the Windows system font; on macOS Tk falls back to
# Helvetica, on Linux to DejaVu Sans. One list covers all three.
FONT_FAMILY = "Segoe UI"
TITLE_FONT = (FONT_FAMILY, 13, "bold")
BODY_FONT = (FONT_FAMILY, 10)
SMALL_FONT = (FONT_FAMILY, 9)
NAV_FONT = (FONT_FAMILY, 10)


class FimGui:
    """Main window for the File Integrity Monitor."""

    def __init__(self, root: tk.Tk) -> None:
        """Build the window, sidebar, panels and status bar."""
        self.root = root
        self.root.title(f"File Integrity Monitor v{VERSION}")
        self.root.geometry("1020x620")
        self.root.minsize(860, 520)
        self.project_root = get_project_root()
        self.config = load_config(self.project_root / "config.json")
        setup_logging(
            self.project_root / "logs", str(self.config.get("log_level", "INFO"))
        )
        self.monitored_path = tk.StringVar(value="")
        self.folders: list[str] = [
            str(item) for item in self.config.get("monitored_paths", []) if str(item)
        ]
        self.monitoring = False
        self._monitor_stop = threading.Event()
        self._results: queue.Queue = queue.Queue()
        self._pending_alerts: list[str] = []
        self._pending_update_result = None
        self._last_result = None
        self._last_root = None
        self._all_rows: list[tuple] = []
        self._cancel = threading.Event()
        self._busy = False
        self._search = tk.StringVar(value="")
        self._filter = tk.StringVar(value="All")
        self._schedule_minutes = tk.StringVar(
            value=str(int(self.config.get("scheduled_scan_interval_minutes", 0)))
        )
        self._schedule_stop = threading.Event()
        self._schedule_thread = None
        self._check_updates = tk.BooleanVar(
            value=bool(self.config.get("check_for_updates", False))
        )
        self._interval = tk.StringVar(
            value=str(int(self.config.get("scan_interval_seconds", 60)))
        )
        self._build_widgets()
        self._apply_theme(str(self.config.get("gui_theme", "light")))
        self._show_page("overview")
        self._tray = TrayController(
            on_show=lambda: self.root.after(0, self._show_window),
            on_verify=lambda: self.root.after(0, self._verify_from_tray),
            on_start_monitoring=lambda: self.root.after(0, self._start_monitoring),
            on_stop_monitoring=lambda: self.root.after(0, self._stop_monitoring),
            on_quit=lambda: self.root.after(0, self._quit_from_tray),
        )
        if self._tray.start():
            self.status_var.set(f"Ready. Tray icon is running. v{VERSION}.")
        elif not tray_available():
            self.status_var.set(
                "Ready. Select a folder, then Create Baseline. "
                "(Tray not available: install pystray and Pillow to enable it.)"
            )
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._drain_results)

    # -- layout -------------------------------------------------------

    def _build_widgets(self) -> None:
        """Sidebar on the left, one panel on the right, status bar below."""
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)

        sidebar = ttk.Frame(self.root, padding=12, style="Sidebar.TFrame")
        sidebar.grid(row=0, column=0, sticky="ns")
        self.sidebar = sidebar
        ttk.Label(sidebar, text="File Integrity", font=TITLE_FONT).pack(anchor="w")
        ttk.Label(sidebar, text="Monitor", font=TITLE_FONT).pack(anchor="w")
        ttk.Label(sidebar, text=f"v{VERSION}", font=SMALL_FONT).pack(
            anchor="w", pady=(2, 16)
        )
        self._nav_buttons: dict[str, ttk.Button] = {}
        for name in ("Overview", "Scan", "Monitor", "History", "Settings"):
            button = ttk.Button(
                sidebar,
                text=name,
                style="Nav.TButton",
                command=lambda n=name.lower(): self._show_page(n),
            )
            button.pack(fill=tk.X, pady=2)
            self._nav_buttons[name.lower()] = button
        ttk.Label(sidebar, text="").pack(expand=True, fill=tk.BOTH)
        self.theme_button = ttk.Button(
            sidebar, text="Dark Mode", command=self._toggle_theme
        )
        self.theme_button.pack(fill=tk.X, pady=2)
        ttk.Label(sidebar, text="Baseline, verify, monitor.", font=SMALL_FONT).pack(
            anchor="w", pady=(8, 0)
        )

        main = ttk.Frame(self.root, padding=16)
        main.grid(row=0, column=1, sticky="nsew")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(1, weight=1)
        self.main = main
        self._pages: dict[str, ttk.Frame] = {}
        self._build_overview_page(main)
        self._build_scan_page(main)
        self._build_monitor_page(main)
        self._build_history_page(main)
        self._build_settings_page(main)

        self.status_var = tk.StringVar(
            value="Ready. Select a folder, then Create Baseline."
        )
        status = ttk.Label(self.root, textvariable=self.status_var, anchor="w")
        status.grid(row=1, column=0, columnspan=2, sticky="ew", padx=8, pady=(0, 6))

    def _page(self, parent: ttk.Frame, name: str) -> ttk.Frame:
        """Make one panel frame, hidden until its nav button is pressed."""
        frame = ttk.Frame(parent)
        frame.grid(row=1, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        self._pages[name] = frame
        return frame

    def _show_page(self, name: str) -> None:
        """Show one panel and highlight its nav button."""
        for key, frame in self._pages.items():
            frame.grid_remove() if key != name else frame.grid()
        for key, button in self._nav_buttons.items():
            button.configure(style="NavActive.TButton" if key == name else "Nav.TButton")
        if name == "history":
            self._load_history()

    # -- pages --------------------------------------------------------

    def _build_overview_page(self, parent: ttk.Frame) -> None:
        page = self._page(parent, "overview")
        ttk.Label(page, text="Overview", font=TITLE_FONT).grid(
            row=0, column=0, sticky="w"
        )
        card = ttk.Frame(page, padding=14, style="Card.TFrame")
        card.grid(row=1, column=0, sticky="ew", pady=(10, 12))
        card.columnconfigure(1, weight=1)
        self.status_dot = ttk.Label(card, text="\u25cf", font=(FONT_FAMILY, 18))
        self.status_dot.grid(row=0, column=0, rowspan=2, padx=(0, 10))
        self.status_title = ttk.Label(card, text="No baseline yet", font=TITLE_FONT)
        self.status_title.grid(row=0, column=1, sticky="w")
        self.status_detail = ttk.Label(
            card, text="Create a baseline for a folder to start.", font=BODY_FONT
        )
        self.status_detail.grid(row=1, column=1, sticky="w")
        counts = ttk.Frame(page)
        counts.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        self._count_labels: dict[str, ttk.Label] = {}
        for i, (key, label) in enumerate(
            (("total", "Files"), ("unchanged", "Unchanged"), ("changed", "Changed"), ("errors", "Errors"))
        ):
            box = ttk.Frame(counts, padding=10, style="Card.TFrame")
            box.grid(row=0, column=i, sticky="ew", padx=(0, 8) if i < 3 else 0)
            counts.columnconfigure(i, weight=1)
            value = ttk.Label(box, text="0", font=(FONT_FAMILY, 16, "bold"))
            value.pack(anchor="w")
            ttk.Label(box, text=label, font=SMALL_FONT).pack(anchor="w")
            self._count_labels[key] = value
        ttk.Label(page, text="Folder to watch", font=BODY_FONT).grid(
            row=3, column=0, sticky="w"
        )
        row = ttk.Frame(page)
        row.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        row.columnconfigure(0, weight=1)
        ttk.Entry(row, textvariable=self.monitored_path).grid(
            row=0, column=0, sticky="ew", padx=(0, 8)
        )
        ttk.Button(row, text="Select Folder", command=self._select_folder).grid(
            row=0, column=1
        )
        ttk.Button(row, text="Add Folder", command=self._add_folder).grid(
            row=0, column=2, padx=(6, 0)
        )
        ttk.Button(
            page, text="Create Baseline", command=lambda: self._run_in_thread("init")
        ).grid(row=5, column=0, sticky="w", pady=(12, 0))
        ttk.Button(page, text="Verify Now", command=lambda: self._run_in_thread("verify")).grid(
            row=6, column=0, sticky="w", pady=(6, 0)
        )

    def _build_scan_page(self, parent: ttk.Frame) -> None:
        page = self._page(parent, "scan")
        ttk.Label(page, text="Scan", font=TITLE_FONT).grid(row=0, column=0, sticky="w")
        buttons = ttk.Frame(page)
        buttons.grid(row=1, column=0, sticky="ew", pady=(10, 8))
        for label, action in (
            ("Create Baseline", "init"),
            ("Verify Now", "verify"),
            ("Update Baseline", "update"),
            ("Rotate Key", "rotate-key"),
            ("Export Report", "export"),
        ):
            ttk.Button(
                buttons, text=label, command=lambda a=action: self._run_in_thread(a)
            ).pack(side=tk.LEFT, padx=(0, 6))
        self.progress = ttk.Progressbar(page, mode="indeterminate")
        self.progress.grid(row=2, column=0, sticky="ew", pady=(0, 6))
        self.progress_label = ttk.Label(page, text="", font=SMALL_FONT)
        self.progress_label.grid(row=3, column=0, sticky="w")
        ttk.Button(page, text="Cancel", command=self._cancel_scan).grid(
            row=4, column=0, sticky="w", pady=(0, 8)
        )
        search = ttk.Frame(page)
        search.grid(row=5, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(search, text="Search").pack(side=tk.LEFT)
        ttk.Entry(search, textvariable=self._search, width=30).pack(
            side=tk.LEFT, padx=6
        )
        self._search.trace_add("write", lambda *_: self._apply_filter())
        ttk.Label(search, text="Show").pack(side=tk.LEFT, padx=(10, 4))
        ttk.Combobox(
            search,
            textvariable=self._filter,
            values=["All", "OK", "Changed", "Errors"],
            width=10,
            state="readonly",
        ).pack(side=tk.LEFT)
        self._filter.trace_add("write", lambda *_: self._apply_filter())
        columns = ("folder", "file", "status", "size", "last_checked")
        self.tree = ttk.Treeview(page, columns=columns, show="headings")
        for column, heading in zip(
            columns, ("Folder", "File", "Status", "Size", "Last Checked")
        ):
            self.tree.heading(column, text=heading)
        self.tree.column("folder", width=130)
        self.tree.column("file", width=340)
        self.tree.column("status", width=130)
        self.tree.column("size", width=90)
        self.tree.column("last_checked", width=170)
        self.tree.grid(row=6, column=0, sticky="nsew")
        page.rowconfigure(6, weight=1)
        for name, colour in STATUS_COLOURS.items():
            self.tree.tag_configure(name, foreground=colour)
        self.tree.tag_configure("UNCHANGED", foreground="grey")

    def _build_monitor_page(self, parent: ttk.Frame) -> None:
        page = self._page(parent, "monitor")
        ttk.Label(page, text="Monitor", font=TITLE_FONT).grid(row=0, column=0, sticky="w")
        ttk.Label(
            page,
            text="Watch a folder and alert on every change. Verifying never updates the baseline.",
            font=BODY_FONT,
            wraplength=600,
        ).grid(row=1, column=0, sticky="w", pady=(10, 12))
        ttk.Button(page, text="Start Monitoring", command=self._start_monitoring).grid(
            row=2, column=0, sticky="w"
        )
        ttk.Button(page, text="Stop Monitoring", command=self._stop_monitoring).grid(
            row=3, column=0, sticky="w", pady=(6, 0)
        )
        ttk.Label(page, text="Scan every (seconds, 10-3600)", font=BODY_FONT).grid(
            row=4, column=0, sticky="w", pady=(16, 4)
        )
        ttk.Entry(page, textvariable=self._interval, width=8).grid(
            row=5, column=0, sticky="w"
        )
        ttk.Label(page, text="Scheduled scan every (minutes, 0 = off)", font=BODY_FONT).grid(
            row=6, column=0, sticky="w", pady=(16, 4)
        )
        row = ttk.Frame(page)
        row.grid(row=7, column=0, sticky="w")
        ttk.Entry(row, textvariable=self._schedule_minutes, width=8).pack(side=tk.LEFT)
        ttk.Button(row, text="Apply Schedule", command=self._apply_schedule).pack(
            side=tk.LEFT, padx=8
        )
        ttk.Button(page, text="View Report", command=self._view_report).grid(
            row=8, column=0, sticky="w", pady=(16, 0)
        )

    def _build_history_page(self, parent: ttk.Frame) -> None:
        page = self._page(parent, "history")
        ttk.Label(page, text="History", font=TITLE_FONT).grid(row=0, column=0, sticky="w")
        columns = ("date", "total", "unchanged", "added", "deleted", "modified", "renamed", "errors")
        self._history_tree = ttk.Treeview(page, columns=columns, show="headings")
        for column, heading in zip(
            columns, ("Date", "Total", "Unchanged", "Added", "Deleted", "Modified", "Renamed", "Errors")
        ):
            self._history_tree.heading(column, text=heading)
            self._history_tree.column(column, width=90)
        self._history_tree.column("date", width=210)
        self._history_tree.grid(row=1, column=0, sticky="nsew", pady=(10, 8))
        page.rowconfigure(1, weight=1)
        ttk.Button(page, text="Refresh", command=self._load_history).grid(
            row=2, column=0, sticky="w"
        )

    def _build_settings_page(self, parent: ttk.Frame) -> None:
        page = self._page(parent, "settings")
        ttk.Label(page, text="Settings", font=TITLE_FONT).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(
            page,
            text="Check for updates (off by default; no version is sent)",
            variable=self._check_updates,
            command=self._save_update_setting,
        ).grid(row=1, column=0, sticky="w", pady=(12, 6))
        ttk.Button(page, text="Check for Updates Now", command=self._check_for_updates).grid(
            row=2, column=0, sticky="w"
        )
        ttk.Label(page, text="Folders", font=BODY_FONT).grid(
            row=3, column=0, sticky="w", pady=(16, 4)
        )
        self.folder_listbox = tk.Listbox(page, height=4)
        self.folder_listbox.grid(row=4, column=0, sticky="ew")
        for folder in self.folders:
            self.folder_listbox.insert(tk.END, folder)
        ttk.Button(page, text="Remove Selected", command=self._remove_folder).grid(
            row=5, column=0, sticky="w", pady=(6, 0)
        )
        ttk.Label(
            page,
            text="The key is kept separate from the baseline. Rotate it after any suspected leak.",
            font=SMALL_FONT,
            wraplength=600,
        ).grid(row=6, column=0, sticky="w", pady=(16, 0))

    # -- theme ---------------------------------------------------------

    def _apply_theme(self, theme: str) -> None:
        """Apply the light or dark theme to the window and its widgets."""
        colours = get_theme_colours(theme)
        self.root.configure(background=colours["background"])
        try:
            style = ttk.Style(self.root)
            style.theme_use("clam")
            style.configure(".", background=colours["background"], foreground=colours["text"], font=BODY_FONT)
            style.configure("TFrame", background=colours["background"])
            style.configure("Sidebar.TFrame", background=colours.get("sidebar", colours["background"]))
            style.configure("Card.TFrame", background=colours["surface"], relief="flat", borderwidth=1)
            style.configure("TLabel", background=colours["background"], foreground=colours["text"], font=BODY_FONT)
            style.configure("Sidebar.TLabel", background=colours.get("sidebar", colours["background"]))
            style.configure("Card.TLabel", background=colours["surface"])
            style.configure("TButton", background=colours["surface"], foreground=colours["text"], font=BODY_FONT, padding=6)
            style.configure("Nav.TButton", background=colours.get("sidebar", colours["background"]), foreground=colours["text"], font=NAV_FONT, padding=6, relief="flat", anchor="w")
            style.configure("NavActive.TButton", background=colours["accent"], foreground="white", font=NAV_FONT, padding=6, relief="flat", anchor="w")
            style.configure("TEntry", fieldbackground=colours["field"], foreground=colours["text"])
            style.configure("TCheckbutton", background=colours["background"], foreground=colours["text"])
            style.configure("Treeview", background=colours["surface"], foreground=colours["text"], fieldbackground=colours["surface"], font=BODY_FONT, rowheight=24)
            style.configure("Treeview.Heading", background=colours["heading"], foreground=colours["text"], font=BODY_FONT)
            style.configure("TProgressbar", background=colours["accent"])
            style.map("Treeview", background=[("selected", colours["selected"])], foreground=[("selected", colours["text"])])
            # Sidebar labels need the sidebar background, not the main one.
            for widget in self.sidebar.winfo_children():
                if isinstance(widget, ttk.Label):
                    widget.configure(background=colours.get("sidebar", colours["background"]))
        except Exception:
            LOGGER.warning("Could not apply theme %r; keeping defaults.", theme)
        if hasattr(self, "theme_button"):
            self.theme_button.configure(text="Light Mode" if theme == "dark" else "Dark Mode")
        if hasattr(self, "status_dot"):
            self._set_status_card(getattr(self, "_status_kind", "none"))

    def _toggle_theme(self) -> None:
        """Flip light/dark and persist the choice in config.json."""
        current = str(self.config.get("gui_theme", "light") or "light")
        new_theme = "dark" if current == "light" else "light"
        self.config["gui_theme"] = new_theme
        self._apply_theme(new_theme)
        try:
            save_config(self.project_root / "config.json", self.config)
        except Exception:
            LOGGER.warning("Could not save the theme choice to config.json.")

    def _set_status_card(self, kind: str, detail: str = "") -> None:
        """Update the Overview status card: Protected / Changes / Incomplete."""
        self._status_kind = kind
        colours = get_theme_colours(str(self.config.get("gui_theme", "light")))
        mapping = {
            "protected": ("Protected", colours.get("success", "green")),
            "changes": ("Changes found", colours.get("danger", "red")),
            "incomplete": ("Incomplete scan", colours.get("warning", "orange")),
            "none": ("No baseline yet", colours.get("muted", "grey")),
        }
        title, colour = mapping.get(kind, mapping["none"])
        self.status_title.configure(text=title)
        self.status_dot.configure(foreground=colour)
        if detail:
            self.status_detail.configure(text=detail)

    def _set_counts(self, total: int, unchanged: int, changed: int, errors: int) -> None:
        self._count_labels["total"].configure(text=str(total))
        self._count_labels["unchanged"].configure(text=str(unchanged))
        self._count_labels["changed"].configure(text=str(changed))
        self._count_labels["errors"].configure(text=str(errors))

    # -- folders --------------------------------------------------------

    def _select_folder(self) -> None:
        """Let the user pick the folder to monitor."""
        chosen = filedialog.askdirectory(title="Select folder to monitor")
        if chosen:
            self.monitored_path.set(chosen)

    def _folders(self) -> list[Path]:
        """Return the monitored folders: the listbox, plus the entry."""
        folders = list(self.folders)
        entry = self.monitored_path.get().strip()
        if entry and entry not in folders:
            folders.append(entry)
        return [Path(item) for item in folders]

    def _add_folder(self) -> None:
        """Add the folder in the entry box to the monitored list."""
        folder = self.monitored_path.get().strip()
        if not folder:
            messagebox.showwarning("No folder", "Type or select a folder first.")
            return
        if folder not in self.folders:
            self.folders.append(folder)
            self.folder_listbox.insert(tk.END, folder)
            self.config["monitored_paths"] = list(self.folders)

    def _remove_folder(self) -> None:
        """Remove the selected folder from the monitored list."""
        selection = self.folder_listbox.curselection()
        if not selection:
            return
        index = selection[0]
        del self.folders[index]
        self.folder_listbox.delete(index)
        self.config["monitored_paths"] = list(self.folders)

    def _baseline_dir(self, root: Path | None = None, folders: list[Path] | None = None) -> Path:
        """Return the baseline directory for one folder (or the first).

        Callers on a worker thread must pass folders in: reading the
        folder entry (a Tk variable) off the main thread raises
        "main thread is not in main loop".
        """
        base = self.project_root / str(self.config.get("baseline_path", "baseline"))
        if folders is None:
            folders = self._folders()
        if root is None:
            if not folders:
                return base
            root = folders[0]
        if len(folders) <= 1:
            return find_baseline_dir(base, root)
        return resolve_baseline_dir(base, root, single_folder=False)

    def _save_update_setting(self) -> None:
        """Persist the update-check choice."""
        self.config["check_for_updates"] = bool(self._check_updates.get())
        try:
            save_config(self.project_root / "config.json", self.config)
        except Exception:
            LOGGER.warning("Could not save the update setting to config.json.")

    # -- work in threads -------------------------------------------------

    def _cancel_scan(self) -> None:
        """Ask the running scan to stop; the current file finishes first."""
        if self._busy:
            self._cancel.set()
            self.progress_label.configure(text="Cancelling...")

    def _run_in_thread(self, action: str) -> None:
        """Run a blocking action in a worker thread so the GUI never freezes."""
        folders = self._folders()
        if not folders:
            messagebox.showwarning("No folder", "Select a folder first.")
            return
        for folder in folders:
            if Path(folder).resolve() == self.project_root.resolve():
                messagebox.showwarning(
                    "Watching the app folder",
                    "You picked the app folder itself. Pick a different "
                    "folder to watch, for example C:\\fim-test, or the "
                    "baseline will include the app's own files.",
                )
                return
        if self._busy:
            return
        # Confirm before overwriting a baseline, in init or update.
        if action in ("init", "update"):
            for root in folders:
                if (self._baseline_dir(root) / "baseline.json").exists():
                    if not messagebox.askyesno(
                        "Overwrite baseline?",
                        f"A baseline already exists for {root.name}. "
                        "Replace it with the current files?",
                    ):
                        return
                    break
        self._cancel.clear()
        self._busy = True
        self.progress.start(12)
        self.progress_label.configure(text="Working...")
        if action in ("init", "verify", "update", "rotate-key"):
            thread = threading.Thread(
                target=self._do_multi_action, args=(action, folders), daemon=True
            )
        else:
            thread = threading.Thread(
                target=self._do_action, args=(action, folders[0], folders), daemon=True
            )
        thread.start()

    def _finish_work(self) -> None:
        self._busy = False
        self.progress.stop()
        self.progress_label.configure(text="")

    def _do_multi_action(self, action: str, roots: list[Path]) -> None:
        """Run init/verify/update/rotate-key for every folder, once."""
        all_rows: list[tuple] = []
        total_checked = 0
        total_changes = 0
        total_errors = 0
        total_left_out = 0
        mass = False
        incomplete = False
        try:
            for root in roots:
                if self._cancel.is_set():
                    break
                baseline_dir = self._baseline_dir(root, folders=roots)
                key_path = get_key_path()
                folder_name = root.name or str(root)
                if action == "init":
                    result = create_baseline(root, baseline_dir, key_path,
                                             skip_unreadable=True)
                    all_rows.extend(
                        (folder_name, r.relative_path, "OK", str(r.size), r.mtime_utc)
                        for r in result.records
                    )
                    total_checked += len(result.records)
                    if result.errors:
                        total_left_out += len(result.errors)
                        left_out = "; ".join(
                            line.rsplit(": ", 1)[-1] for line in result.errors
                        )
                        self._results.put((
                            "alert",
                            f"Baseline created without {len(result.errors)} "
                            f"file(s) that could not be read: {left_out}",
                        ))
                elif action == "verify":
                    result = verify_baseline(root, baseline_dir, key_path)
                    self._last_result = result
                    self._last_root = root
                    total_checked += int(result.counts.get("total", 0))
                    total_changes += len(result.changes)
                    total_errors += int(result.counts.get("errors", 0))
                    mass = mass or bool(result.mass_change)
                    incomplete = incomplete or bool(result.incomplete)
                    changed = {c.relative_path: c.kind for c in result.changes}
                    for record in result.records:
                        all_rows.append(
                            (
                                folder_name,
                                record.relative_path,
                                changed.get(record.relative_path, "OK"),
                                str(record.size),
                                result.scanned_at_utc,
                            )
                        )
                    for change in result.changes:
                        if change.relative_path not in {r.relative_path for r in result.records}:
                            size = change.new_record.size if change.new_record else 0
                            all_rows.append(
                                (folder_name, change.relative_path, change.kind, str(size), result.scanned_at_utc)
                            )
                    if result.changes:
                        self._results.put(("alert", f"{len(result.changes)} change(s) in {root.name}."))
                    if result.incomplete:
                        self._results.put(("alert", f"INCOMPLETE scan in {root.name}: {len(result.unreadable)} file(s) could not be read."))
                elif action == "update":
                    result = update_baseline(root, baseline_dir, key_path,
                                             skip_unreadable=True)
                    all_rows.extend(
                        (folder_name, r.relative_path, "OK", str(r.size), r.mtime_utc)
                        for r in result.records
                    )
                    total_checked += len(result.records)
                    if result.errors:
                        total_left_out += len(result.errors)
                        left_out = "; ".join(
                            line.rsplit(": ", 1)[-1] for line in result.errors
                        )
                        self._results.put((
                            "alert",
                            f"Baseline updated without {len(result.errors)} "
                            f"file(s) that could not be read: {left_out}",
                        ))
                elif action == "rotate-key":
                    count = rotate_baseline_key(baseline_dir, key_path)
                    total_checked += count
            all_rows.sort(key=lambda row: (row[0], row[1]))
            self._all_rows = all_rows
            if self._cancel.is_set():
                self._results.put(("status", "Scan cancelled."))
            elif action == "verify":
                status = f"Last scan: checked {total_checked} | changes {total_changes}"
                if mass:
                    status += " | MASS CHANGE DETECTED"
                if incomplete:
                    status += " | INCOMPLETE"
                self._results.put(("status", status))
                self._results.put(("card", ("incomplete" if incomplete else "changes" if total_changes else "protected", status)))
                self._results.put(("counts", (total_checked, total_checked - total_changes, total_changes, total_errors)))
            elif action == "rotate-key":
                self._results.put(("status", f"Key rotated: {total_checked} files re-encrypted."))
            elif action == "init":
                left = total_left_out
                note = f"Baseline created: {total_checked} files."
                if left:
                    note += f" {left} file(s) left out (could not be read)."
                self._results.put(("status", note))
                self._results.put(("card", ("protected", note)))
                self._results.put(("counts", (total_checked, total_checked, 0, left)))
            elif action == "update":
                left = total_left_out
                note = f"Baseline updated: {total_checked} files."
                if left:
                    note += f" {left} file(s) left out (could not be read)."
                self._results.put(("status", note))
                self._results.put(("card", ("protected", note)))
                self._results.put(("counts", (total_checked, total_checked, 0, left)))
            self._results.put(("rows", all_rows))
        except Exception as exc:
            LOGGER.exception("Baseline action %s failed", action)
            self._results.put(("status", f"Error: {exc}"))
            self._results.put(("alert", f"{action} failed: {exc}\nSee fim.log for the full error."))
        finally:
            self._results.put(("done", None))

    def _do_action(self, action: str, root: Path, folders: list[Path] | None = None) -> None:
        """Do the work for one button, then post the outcome to the GUI."""
        baseline_dir = self._baseline_dir(root, folders=folders)
        key_path = get_key_path()
        try:
            if action == "export":
                if self._last_result is None or self._last_root is None:
                    self._results.put(("status", "Nothing to export yet. Run Verify Now first."))
                    return
                report_dir = self.project_root / str(self.config.get("report_dir", "reports"))
                json_path, csv_path = export_scan_results(report_dir, self._last_root, self._last_result)
                self._results.put(("status", f"Exported: {json_path.name} and {csv_path.name}"))
            elif action == "history":
                rows = get_history(baseline_dir, limit=20, key_path=key_path)
                self._results.put(("history_rows", rows))
        except Exception as exc:
            self._results.put(("status", f"Error: {exc}"))
            self._results.put(("alert", str(exc)))
        finally:
            self._results.put(("done", None))

    def _apply_filter(self) -> None:
        """Filter the results table by search text and status."""
        if not hasattr(self, "tree"):
            return
        query = self._search.get().strip().lower()
        wanted = self._filter.get()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for row in self._all_rows:
            status = str(row[2])
            if query and query not in str(row[1]).lower() and query not in str(row[0]).lower():
                continue
            if wanted == "OK" and status != "OK":
                continue
            if wanted == "Changed" and status == "OK":
                continue
            if wanted == "Errors" and status not in ("INCOMPLETE",):
                continue
            tag = status if status in STATUS_COLOURS else "UNCHANGED"
            self.tree.insert("", tk.END, values=row, tags=(tag,))

    def _drain_results(self) -> None:
        """Apply results posted by worker threads, on the GUI thread."""
        try:
            while True:
                kind, payload = self._results.get_nowait()
                if kind == "status":
                    self.status_var.set(str(payload))
                elif kind == "rows":
                    self._all_rows = list(payload)
                    self._apply_filter()
                elif kind == "alert":
                    # Never open a modal dialog while draining the
                    # queue: it would block the rest of the results
                    # (rows, status, done) until someone clicks OK.
                    # Queue it and show it after this drain finishes.
                    self._pending_alerts.append(str(payload))
                    self.status_var.set(str(payload))
                elif kind == "history_rows":
                    self._populate_history(payload)
                elif kind == "update_result":
                    self._pending_update_result = payload
                elif kind == "card":
                    self._set_status_card(payload[0], payload[1])
                elif kind == "counts":
                    self._set_counts(*payload)
                elif kind == "done":
                    self._finish_work()
        except queue.Empty:
            pass
        if getattr(self, "_pending_alerts", None):
            alerts = list(self._pending_alerts)
            self._pending_alerts.clear()
            self.root.after(0, lambda: self._show_pending_alerts(alerts))
        if getattr(self, "_pending_update_result", None) is not None:
            result = self._pending_update_result
            self._pending_update_result = None
            self.root.after(0, lambda: self._show_update_result(result))
        self.root.after(100, self._drain_results)

    def _show_pending_alerts(self, alerts: list[str]) -> None:
        """Show queued alerts, one dialog, after the queue is drained."""
        if alerts:
            text = "\n".join(alerts)
            if "failed" in text.lower() or "error" in text.lower():
                messagebox.showerror("File Integrity Monitor", text)
            else:
                messagebox.showwarning("File Integrity Monitor", text)

    # -- monitor / history / updates -------------------------------------

    def _start_monitoring(self) -> None:
        """Start a background polling monitor in a worker thread."""
        if self.monitoring:
            return
        path = self.monitored_path.get().strip()
        if not path:
            messagebox.showwarning("No folder", "Select a folder first.")
            return
        try:
            interval = int(self._interval.get().strip())
        except ValueError:
            messagebox.showwarning("Monitor", "Scan interval must be a whole number of seconds.")
            return
        if not 10 <= interval <= 3600:
            messagebox.showwarning("Monitor", "Scan interval must be between 10 and 3600 seconds.")
            return
        self.config["scan_interval_seconds"] = interval
        self.monitoring = True
        self._monitor_stop.clear()
        self.status_var.set("Monitoring started.")
        thread = threading.Thread(target=self._monitor_loop, args=(Path(path), interval), daemon=True)
        thread.start()

    def _monitor_loop(self, root: Path, interval: int) -> None:
        """Poll in a worker thread until Stop Monitoring is pressed."""
        from fim_monitor import run_monitor

        run_monitor(
            root,
            self._baseline_dir(root, folders=[root]),
            get_key_path(),
            self.config,
            interval=interval,
            use_watchdog=False,
            max_cycles=None,
        )
        self._results.put(("status", "Monitoring stopped."))

    def _stop_monitoring(self) -> None:
        """Stop the background monitor."""
        from fim_monitor import stop_monitor

        self.monitoring = False
        stop_monitor()
        self.status_var.set("Stopping monitor...")

    def _show_history(self) -> None:
        """Show the History panel and load its rows."""
        self._show_page("history")

    def _load_history(self) -> None:
        """Load history rows in a worker thread (never on the GUI thread)."""
        folders = self._folders()
        if not folders:
            return
        thread = threading.Thread(target=self._do_action, args=("history", folders[0], folders), daemon=True)
        thread.start()

    def _populate_history(self, rows: list) -> None:
        """Fill the history table with rows posted by a worker thread."""
        if not hasattr(self, "_history_tree") or not self._history_tree.winfo_exists():
            return
        for item in self._history_tree.get_children():
            self._history_tree.delete(item)
        for row in rows:
            self._history_tree.insert(
                "",
                tk.END,
                values=(
                    row.get("scanned_utc", ""),
                    row.get("total", 0),
                    row.get("unchanged", 0),
                    row.get("added", 0),
                    row.get("deleted", 0),
                    row.get("modified", 0),
                    row.get("renamed", 0),
                    row.get("errors", 0),
                ),
            )

    def _check_for_updates(self) -> None:
        """Check GitHub Releases in a worker thread, never blocking the GUI."""
        if not self.config.get("check_for_updates", True):
            messagebox.showinfo(
                "Check for Updates",
                "Update checks are disabled in Settings (check_for_updates=false).",
            )
            return
        thread = threading.Thread(target=self._do_update_check, daemon=True)
        thread.start()

    def _do_update_check(self) -> None:
        """Run the update check off the GUI thread and post the result."""
        self._results.put(("update_result", check_for_update(VERSION)))

    def _show_update_result(self, result: dict) -> None:
        """Show the update-check outcome in a message box."""
        if result.get("error"):
            messagebox.showwarning(
                "Check for Updates",
                f"Could not check for updates: {result['error']}\n"
                "Check your network connection and try again later.",
            )
            return
        latest = result.get("latest_version", "")
        if result.get("is_update_available"):
            if result.get("download_url"):
                messagebox.showinfo(
                    "Check for Updates",
                    f"You are on v{VERSION}. Latest release is {latest}.\n"
                    "An update is available. Check the SHA256 in SHA256SUMS.txt before running it.",
                )
            else:
                messagebox.showinfo(
                    "Check for Updates",
                    f"You are on v{VERSION}. Latest release is {latest}.\n"
                    "An update is available, but no download link is shown: "
                    "this release has no SHA256SUMS file to check it against.",
                )
        else:
            messagebox.showinfo(
                "Check for Updates",
                f"You are on v{VERSION}. Latest release is {latest or 'unknown'}.\n"
                "You are up to date.",
            )

    def _apply_schedule(self) -> None:
        """Start or stop the in-app scheduled-scan timer."""
        try:
            minutes = int(self._schedule_minutes.get().strip())
        except ValueError:
            messagebox.showwarning("Scheduled scan", "Enter a whole number of minutes (0 = off).")
            return
        if minutes != 0 and (minutes < 5 or minutes > 1440):
            messagebox.showwarning(
                "Scheduled scan",
                "Scheduled interval must be 0 (off) or between 5 and 1440 minutes.",
            )
            return
        self.config["scheduled_scan_interval_minutes"] = minutes
        self._schedule_stop.set()
        if self._schedule_thread is not None:
            self._schedule_thread.join(timeout=1)
        if minutes == 0:
            self.status_var.set("Scheduled scans off.")
            return
        self._schedule_stop.clear()
        self._schedule_thread = threading.Thread(
            target=self._schedule_loop, args=(minutes,), daemon=True
        )
        self._schedule_thread.start()
        self.status_var.set(f"Scheduled scans every {minutes} minute(s).")

    def _schedule_loop(self, minutes: int) -> None:
        """Wait, then verify, on a timer - never on the GUI thread."""
        while not self._schedule_stop.wait(minutes * 60):
            path = self.monitored_path.get().strip()
            if path:
                self._run_in_thread("verify")

    def _show_window(self) -> None:
        """Restore the main window from the tray."""
        self.root.deiconify()
        self.root.lift()

    def _verify_from_tray(self) -> None:
        """Run Verify Now from a tray-menu click."""
        self._show_window()
        self._run_in_thread("verify")

    def _quit_from_tray(self) -> None:
        """Quit for real from the tray menu."""
        self._tray.stop()
        self.root.destroy()

    def _on_close(self) -> None:
        """Close to the tray when it is running; otherwise quit."""
        if self._tray.running:
            self.root.withdraw()
            return
        self._tray.stop()
        self.root.destroy()

    def _view_report(self) -> None:
        """Show the newest report, or the baseline status if there is none."""
        try:
            status = get_status(self._baseline_dir(), get_key_path())
            messagebox.showinfo(
                "Status",
                f"Monitored path: {status['monitored_path']}\n"
                f"Files in baseline: {status['file_count']}\n"
                f"Last scan: {status['last_scan_utc'] or 'never'}",
            )
        except Exception as exc:
            messagebox.showerror("File Integrity Monitor", str(exc))


def _enable_dpi_awareness() -> None:
    """Tell Windows this app is DPI aware, before any window exists.

    Without this, Windows bitmap-scales Tkinter at 125%/150% and
    the whole window looks blurry. Per-monitor v2 when available,
    system-aware as a fallback. No-op on other systems.
    """
    try:
        import ctypes
        shcore = ctypes.windll.shcore
        shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main() -> None:
    """Open the main window."""
    _enable_dpi_awareness()
    root = tk.Tk()
    try:
        # Scale text to the real display DPI, so it stays crisp
        # instead of being stretched by Windows. 1.0 to 2.0 only.
        scale = root.winfo_fpixels("1i") / 72.0
        root.tk.call("tk", "scaling", max(1.0, min(2.0, scale)))
    except Exception:
        pass
    FimGui(root)
    root.mainloop()


if __name__ == "__main__":
    main()
