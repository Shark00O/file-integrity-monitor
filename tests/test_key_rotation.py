import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import fim_core
from fim_core import (
    BaselineError,
    create_baseline,
    load_baseline,
    resolve_baseline_dir,
    rotate_baseline_key,
    verify_baseline,
)


@pytest.fixture
def two_folders(tmp_path):
    key_path = tmp_path / "keys" / "fim.key"
    base = tmp_path / "baseline"
    pairs = []
    for name in ("one", "two"):
        root = tmp_path / name
        root.mkdir()
        (root / "a.txt").write_text(f"alpha {name}")
        (root / "b.txt").write_text(f"beta {name}")
        bdir = resolve_baseline_dir(base, root, single_folder=False)
        create_baseline(root, bdir, key_path)
        pairs.append((root, bdir))
    return pairs[0], pairs[1], key_path


def _assert_clean(root, bdir, key_path):
    assert len(load_baseline(bdir, key_path)) == 2
    result = verify_baseline(root, bdir, key_path)
    assert result.changes == []
    assert result.counts["unchanged"] == 2


def test_rotate_folder_one_still_verifies(two_folders):
    (root1, bdir1), (root2, bdir2), key_path = two_folders
    old_key = key_path.read_bytes()
    count = rotate_baseline_key(bdir1, key_path, other_baseline_dirs=[bdir2])
    assert count == 2
    assert key_path.read_bytes() != old_key
    _assert_clean(root1, bdir1, key_path)


def test_rotate_folder_one_does_not_break_folder_two(two_folders):
    (root1, bdir1), (root2, bdir2), key_path = two_folders
    rotate_baseline_key(bdir1, key_path, other_baseline_dirs=[bdir2])
    _assert_clean(root2, bdir2, key_path)
    assert not list(bdir1.glob("*.rotating")) and not list(bdir1.glob("*.prerotate"))


def test_crash_with_truncated_staged_file_rolls_back(two_folders, monkeypatch):
    (root1, bdir1), (root2, bdir2), key_path = two_folders
    old_key = key_path.read_bytes()
    originals = {p: p.read_bytes() for d in (bdir1, bdir2) for p in d.glob("baseline.json*")}

    real_verify = fim_core._verify_staged

    def truncate_then_verify(dirs, key):
        staged = bdir1 / f"baseline.json{fim_core.STAGED_SUFFIX}"
        staged.write_bytes(staged.read_bytes()[:20])
        real_verify(dirs, key)

    monkeypatch.setattr(fim_core, "_verify_staged", truncate_then_verify)
    with pytest.raises(BaselineError):
        rotate_baseline_key(bdir1, key_path, other_baseline_dirs=[bdir2])

    assert key_path.read_bytes() == old_key
    for path, data in originals.items():
        assert path.read_bytes() == data
    assert not list(bdir1.glob("*.rotating"))
    _assert_clean(root1, bdir1, key_path)
    _assert_clean(root2, bdir2, key_path)


def test_crash_during_commit_rolls_back(two_folders, monkeypatch):
    (root1, bdir1), (root2, bdir2), key_path = two_folders
    old_key = key_path.read_bytes()
    real_replace = os.replace
    calls = {"n": 0}

    def failing_replace(src, dst):
        if str(src).endswith(fim_core.STAGED_SUFFIX):
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("simulated crash mid-commit")
        return real_replace(src, dst)

    monkeypatch.setattr(fim_core.os, "replace", failing_replace)
    with pytest.raises(OSError):
        rotate_baseline_key(bdir1, key_path, other_baseline_dirs=[bdir2])
    monkeypatch.setattr(fim_core.os, "replace", real_replace)

    assert key_path.read_bytes() == old_key
    _assert_clean(root1, bdir1, key_path)
    _assert_clean(root2, bdir2, key_path)
    for d in (bdir1, bdir2):
        assert not list(d.glob("*.rotating")) and not list(d.glob("*.prerotate"))


def test_tampered_baseline_aborts_before_any_change(two_folders):
    (root1, bdir1), (root2, bdir2), key_path = two_folders
    old_key = key_path.read_bytes()
    (bdir2 / "baseline.json").write_text("{}")
    with pytest.raises(BaselineError):
        rotate_baseline_key(bdir1, key_path, other_baseline_dirs=[bdir2])
    assert key_path.read_bytes() == old_key
    _assert_clean(root1, bdir1, key_path)
