# GUI smoke tests: only run when a display is available.
"""GUI tests: window opens, pages switch, verify fills the table."""

from __future__ import annotations

import os
import tkinter as tk

import pytest

tkinter = pytest.importorskip("tkinter")


def _display_available() -> bool:
    if os.environ.get("DISPLAY"):
        return True
    if os.name == "nt":
        return True
    return False


@pytest.mark.skipif(not _display_available(), reason="No display available.")
def test_gui_opens_and_switches_pages(tmp_path, monkeypatch):
    """The window must open, show Overview, and switch to Scan."""
    import fim_gui
    from tkinter import messagebox

    monkeypatch.setattr(messagebox, "showwarning", lambda *a, **k: None)
    monkeypatch.setattr(messagebox, "showinfo", lambda *a, **k: None)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fim_gui, "get_project_root", lambda: tmp_path)
    root = tk.Tk()
    try:
        gui = fim_gui.FimGui(root)
        root.update_idletasks()
        assert gui.root.title().startswith("File Integrity Monitor v1.2")
        gui._show_page("scan")
        root.update_idletasks()
        gui._show_page("overview")
        root.update_idletasks()
        gui._toggle_theme()
        root.update_idletasks()
        assert gui.config["gui_theme"] == "dark"
        gui._toggle_theme()
        assert gui.config["gui_theme"] == "light"
    finally:
        gui._tray.stop()
        root.destroy()


@pytest.mark.skipif(not _display_available(), reason="No display available.")
def test_gui_verify_fills_table(tmp_path, monkeypatch):
    """Verify from the GUI must fill the results table with OK rows."""
    import time

    import fim_gui
    from tkinter import messagebox

    monkeypatch.setattr(messagebox, "showwarning", lambda *a, **k: None)
    monkeypatch.setattr(messagebox, "showinfo", lambda *a, **k: None)
    from fim_core import create_baseline, get_key_path

    monitored = tmp_path / "watched"
    monitored.mkdir()
    (monitored / "a.txt").write_text("hello\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FIM_TEST_MODE", "1")
    monkeypatch.setenv("FIM_KEY_PATH", str(tmp_path / "fim.key"))
    monkeypatch.setattr(fim_gui, "get_project_root", lambda: tmp_path)
    # Baseline first, using the same key the GUI will use.
    base = tmp_path / "baseline"
    create_baseline(monitored, base, get_key_path())
    root = tk.Tk()
    try:
        gui = fim_gui.FimGui(root)
        gui.monitored_path.set(str(monitored))
        gui._run_in_thread("verify")
        deadline = time.time() + 10
        while gui._busy and time.time() < deadline:
            root.update()
            time.sleep(0.05)
        root.update()
        rows = gui.tree.get_children()
        assert len(rows) == 1
        assert gui.tree.item(rows[0], "values")[2] == "OK"
        assert "Protected" in gui.status_title.cget("text")
    finally:
        gui._tray.stop()
        root.destroy()
