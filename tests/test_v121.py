import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import fim_core
from fim_core import (
    FimError,
    create_baseline,
    resolve_baseline_dir,
    verify_baseline,
)


def _make(root, name="a.txt", text="hello"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_unreadable_file_fails_strict_by_default(tmp_path, monkeypatch):
    root = tmp_path / "watch"
    root.mkdir()
    _make(root)
    _make(root, "bad.txt", "bad")
    orig = fim_core._hash_one_file

    def bad_hash(path, base, chunk):
        if path.name == "bad.txt":
            return "ERROR (could not be hashed): bad.txt"
        return orig(path, base, chunk)

    monkeypatch.setattr(fim_core, "_hash_one_file", bad_hash)
    with pytest.raises(FimError, match="bad.txt"):
        create_baseline(root, tmp_path / "base", tmp_path / "k" / "fim.key")


def test_unreadable_file_skipped_with_skip_unreadable(tmp_path, monkeypatch):
    root = tmp_path / "watch"
    root.mkdir()
    _make(root)
    _make(root, "bad.txt", "bad")
    orig = fim_core._hash_one_file

    def bad_hash(path, base, chunk):
        if path.name == "bad.txt":
            return "ERROR (could not be hashed): bad.txt"
        return orig(path, base, chunk)

    monkeypatch.setattr(fim_core, "_hash_one_file", bad_hash)
    result = create_baseline(
        root, tmp_path / "base", tmp_path / "k" / "fim.key", skip_unreadable=True
    )
    assert [r.relative_path for r in result.records] == ["a.txt"]
    assert len(result.errors) == 1
    assert verify_baseline(root, tmp_path / "base", tmp_path / "k" / "fim.key").changes == []


def test_baseline_inside_watched_folder_is_not_scanned(tmp_path):
    root = tmp_path / "watch"
    root.mkdir()
    _make(root)
    bdir = root / "baseline"
    key = tmp_path / "k" / "fim.key"
    result = create_baseline(root, bdir, key)
    assert [r.relative_path for r in result.records] == ["a.txt"]
    found = verify_baseline(root, bdir, key)
    assert found.changes == []
    # A second verify is clean too: the baseline files never appear.
    found2 = verify_baseline(root, bdir, key)
    assert found2.changes == []


def test_logs_and_cache_inside_watched_folder_are_not_scanned(tmp_path):
    root = tmp_path / "watch"
    root.mkdir()
    _make(root)
    _make(root, "logs/fim.log", "log")
    _make(root, "__pycache__/x.pyc", "x")
    bdir = tmp_path / "base"
    result = create_baseline(root, bdir, tmp_path / "k" / "fim.key")
    assert [r.relative_path for r in result.records] == ["a.txt"]


def test_gui_dpi_helper_exists():
    import fim_gui

    assert callable(fim_gui._enable_dpi_awareness)
    # Must not raise on Linux, where there is no windll.
    fim_gui._enable_dpi_awareness()
