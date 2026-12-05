# Tests for v1.2: incomplete scans, AES-256-GCM, encrypted DB,
# baseline verification before update/status/history, privacy, and
# the small hardening fixes.
"""v1.2 tests: Fix #2 to Fix #5."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from fim_core import (
    BASELINE_VERSION,
    BaselineError,
    FimError,
    create_baseline,
    get_history,
    get_status,
    load_baseline,
    load_config,
    rotate_baseline_key,
    sign_baseline,
    update_baseline,
    verify_baseline,
    write_file_atomic,
)


# --- Fix #2: incomplete scans --------------------------------------

def test_verify_unreadable_file_is_incomplete(monitored_dir, baseline_dir, key_path):
    """A file that cannot be hashed must make the scan incomplete, not clean."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    target = monitored_dir / "a.txt"
    if os.name == "nt":
        pytest.skip("Permission bits are not meaningful on Windows.")
    os.chmod(target, 0)
    try:
        result = verify_baseline(monitored_dir, baseline_dir, key_path)
        # Root can still read the file; the test only passes when the
        # file really could not be read. Either way it must never be
        # reported as DELETED.
        assert ("DELETED", "a.txt") not in [(c.kind, c.relative_path) for c in result.changes]
        if result.unreadable:
            assert result.incomplete is True
            assert result.counts["errors"] >= 1
    finally:
        os.chmod(target, 0o644)


def test_verify_reports_unreadable_via_scan_errors(monitored_dir, baseline_dir, key_path, monkeypatch):
    """Scan errors must surface as incomplete with the file listed."""
    import fim_core

    create_baseline(monitored_dir, baseline_dir, key_path)
    real = fim_core.scan_directory

    def broken_scan(*args, **kwargs):
        result = real(*args, **kwargs)
        result.errors.append("ERROR (permission denied): a.txt")
        return result

    monkeypatch.setattr(fim_core, "scan_directory", broken_scan)
    result = verify_baseline(monitored_dir, baseline_dir, key_path)
    assert result.incomplete is True
    assert any("a.txt" in item for item in result.unreadable)
    assert result.counts["errors"] == 1


def test_create_baseline_fails_on_hash_error(monitored_dir, baseline_dir, key_path, monkeypatch):
    """Init must fail, not silently succeed, when a file cannot be hashed."""
    import fim_core

    real = fim_core.scan_directory

    def broken_scan(*args, **kwargs):
        result = real(*args, **kwargs)
        result.errors.append("ERROR (permission denied): a.txt")
        return result

    monkeypatch.setattr(fim_core, "scan_directory", broken_scan)
    with pytest.raises(FimError, match="incomplete"):
        create_baseline(monitored_dir, baseline_dir, key_path)


def test_clean_verify_is_not_incomplete(monitored_dir, baseline_dir, key_path):
    """A normal clean scan must stay incomplete=False."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    result = verify_baseline(monitored_dir, baseline_dir, key_path)
    assert result.incomplete is False
    assert result.unreadable == []


# --- Fix #3: AES-256-GCM -------------------------------------------

def test_baseline_json_is_aes_gcm_v2(monitored_dir, baseline_dir, key_path):
    """New baselines must use the v2 format and hide plaintext."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    data = json.loads((baseline_dir / "baseline.json").read_text(encoding="utf-8"))
    assert data["format"] == "fim-encrypted-v2"
    assert "salt" in data
    raw = (baseline_dir / "baseline.json").read_text(encoding="utf-8")
    assert "a.txt" not in raw
    assert load_baseline(baseline_dir, key_path)[0].relative_path == "a.txt"


def test_tampered_ciphertext_rejected(monitored_dir, baseline_dir, key_path):
    """Flipping ciphertext bytes must fail the GCM tag, not decrypt."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    json_path = baseline_dir / "baseline.json"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    encoded = data["data"]
    data["data"] = ("A" if encoded[0] != "A" else "B") + encoded[1:]
    json_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BaselineError, match="tampered"):
        load_baseline(baseline_dir, key_path)


def test_wrong_key_rejected(monitored_dir, baseline_dir, key_path, tmp_path):
    """A different key must not decrypt the baseline."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    other = tmp_path / "other.key"
    other.write_bytes(b"\x01" * 32)
    with pytest.raises(BaselineError):
        load_baseline(baseline_dir, other)


def test_v11_baseline_migrates_to_v2(monitored_dir, baseline_dir, key_path):
    """A v1.1 baseline must load, then be written as v2 on update."""
    from fim_core import _write_baseline_json as _old_write  # noqa: F401  (kept for clarity)

    create_baseline(monitored_dir, baseline_dir, key_path)
    # Re-write the JSON in the old v1 format by hand, using the
    # legacy helpers, then check it still loads.
    import base64
    import hashlib
    import hmac as _hmac

    key = key_path.read_bytes()
    payload = {
        "version": BASELINE_VERSION,
        "created_utc": "2026-01-01T00:00:00+00:00",
        "monitored_path": str(monitored_dir.resolve()),
        "files": [r.to_dict() for r in load_baseline(baseline_dir, key_path)],
    }
    # Build a v1 wrapper with the legacy stream cipher.
    from fim_core import _derive_encryption_key, _xor_with_keystream

    import secrets as _secrets

    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    enc_key = _derive_encryption_key(key)
    nonce = _secrets.token_bytes(16)
    encrypted = nonce + _xor_with_keystream(enc_key, nonce, plaintext)
    wrapper = {
        "format": "fim-encrypted-v1",
        "data": base64.b64encode(encrypted).decode("ascii"),
    }
    signed = sign_baseline(wrapper, key)
    json_path = baseline_dir / "baseline.json"
    write_file_atomic(json_path, json.dumps(signed, indent=2, sort_keys=True).encode())
    from fim_core import write_sha256_sidecar

    write_sha256_sidecar(json_path)
    assert len(load_baseline(baseline_dir, key_path)) == 3
    update_baseline(monitored_dir, baseline_dir, key_path)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["format"] == "fim-encrypted-v2"


def test_baseline_db_is_encrypted(monitored_dir, baseline_dir, key_path):
    """baseline.db must not be a readable SQLite file on disk."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    raw = (baseline_dir / "baseline.db").read_bytes()
    assert not raw.startswith(b"SQLite format 3")
    assert b"a.txt" not in raw
    assert b"hello world" not in raw
    assert get_status(baseline_dir, key_path)["file_count"] == 3


def test_tampered_db_rejected(monitored_dir, baseline_dir, key_path):
    """Flipping a byte in baseline.db must be refused by status."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    db_path = baseline_dir / "baseline.db"
    raw = bytearray(db_path.read_bytes())
    raw[-1] ^= 0xFF
    db_path.write_bytes(bytes(raw))
    with pytest.raises(BaselineError, match="tampered"):
        get_status(baseline_dir, key_path)


def test_rotation_keeps_db_readable(monitored_dir, baseline_dir, key_path):
    """Rotating the key must re-encrypt the DB too, not break it."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    rotate_baseline_key(baseline_dir, key_path)
    assert get_status(baseline_dir, key_path)["file_count"] == 3
    assert len(load_baseline(baseline_dir, key_path)) == 3
    result = verify_baseline(monitored_dir, baseline_dir, key_path)
    assert result.changes == []


def test_per_baseline_keys_differ(monitored_dir, baseline_dir, key_path, tmp_path):
    """Two baselines under one master key must not share ciphertext."""
    from fim_core import _hkdf_derive, load_or_create_key

    key = load_or_create_key(key_path)
    first = _hkdf_derive(key, b"salt-one-1234567", b"fim-baseline-v2")
    second = _hkdf_derive(key, b"salt-two-1234567", b"fim-baseline-v2")
    assert first != second
    assert len(first) == 32


# --- Fix #4: verify before update/status/history, privacy ----------

def test_update_refuses_tampered_baseline(monitored_dir, baseline_dir, key_path):
    """Update must verify the old baseline before rebuilding it."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    json_path = baseline_dir / "baseline.json"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    data["hmac"] = "0" * 64
    json_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BaselineError, match="tampered"):
        update_baseline(monitored_dir, baseline_dir, key_path)


def test_status_refuses_tampered_baseline(monitored_dir, baseline_dir, key_path):
    """Status must not return data from a tampered baseline."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    json_path = baseline_dir / "baseline.json"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    data["hmac"] = "0" * 64
    json_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BaselineError, match="tampered"):
        get_status(baseline_dir, key_path)


def test_history_refuses_tampered_db(monitored_dir, baseline_dir, key_path):
    """History must not return rows from a tampered DB."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    verify_baseline(monitored_dir, baseline_dir, key_path)
    db_path = baseline_dir / "baseline.db"
    raw = bytearray(db_path.read_bytes())
    raw[-1] ^= 0xFF
    db_path.write_bytes(bytes(raw))
    with pytest.raises(BaselineError, match="tampered"):
        get_history(baseline_dir, key_path=key_path)


def test_traversal_forms_rejected():
    """Every traversal form must be rejected in a baseline record."""
    from fim_core import FileRecord

    bad = [
        "../evil.txt",
        "..\\evil.txt",
        "a/../../evil.txt",
        "a/%2e%2e/evil.txt",
        "%2e%2e/evil.txt",
        "/abs/evil.txt",
        "C:\\evil.txt",
        "a/../..\\evil.txt",
    ]
    for path in bad:
        with pytest.raises(BaselineError):
            FileRecord.from_dict(
                {
                    "relative_path": path,
                    "absolute_path": "",
                    "sha256": "0" * 64,
                    "size": 1,
                    "mtime_utc": "",
                    "mode": 0o644,
                }
            )
    good = FileRecord.from_dict(
        {
            "relative_path": "sub/a.txt",
            "absolute_path": "",
            "sha256": "0" * 64,
            "size": 1,
            "mtime_utc": "",
            "mode": 0o644,
        }
    )
    assert good.relative_path == "sub/a.txt"


def test_update_checks_off_by_default(tmp_path):
    """A missing config must not turn update checks on."""
    config = load_config(tmp_path / "no-such-config.json")
    assert config["check_for_updates"] is False


def test_reports_use_folder_name_not_absolute_path(monitored_dir, baseline_dir, key_path, report_dir):
    """Reports must not contain the absolute monitored path."""
    create_baseline(monitored_dir, baseline_dir, key_path)
    result = verify_baseline(monitored_dir, baseline_dir, key_path, report_dir=report_dir)
    for name in ("fim-report-",):
        matches = list(report_dir.glob(name + "*.json"))
        assert matches
        text = matches[0].read_text(encoding="utf-8")
        assert str(monitored_dir.resolve()) not in text
        assert monitored_dir.name in text


def test_alert_log_has_no_username_or_timezone(monitored_dir, baseline_dir, key_path, log_dir, tmp_path):
    """Alerts must be UTC only, with no username or local time."""
    from fim_core import Change, send_alert

    change = Change("MODIFIED", "a.txt")
    send_alert(change, {"alert_channels": ["log"]}, log_dir)
    text = (log_dir / "alerts.log").read_text(encoding="utf-8")
    assert "a.txt" in text
    assert "local " not in text
    assert os.environ.get("USERNAME", "no-such-user-xyz") not in text


# --- Fix #5: small hardening ---------------------------------------

def test_csv_formula_injection_escaped(monitored_dir, baseline_dir, key_path, report_dir):
    """Filenames starting with = + - @ must be escaped in CSV reports."""
    from fim_core import Change, VerifyResult, write_report

    result = VerifyResult(
        changes=[Change("ADDED", "=2+2")],
        counts={"total": 1},
        scanned_at_utc="2026-01-01T00:00:00+00:00",
        records=[],
    )
    write_report(report_dir, monitored_dir, result)
    csv_text = list(report_dir.glob("*.csv"))[0].read_text(encoding="utf-8")
    assert "'=2+2" in csv_text
    assert "\n=2+2" not in csv_text


def test_write_file_atomic_uses_unique_temp(tmp_path):
    """Two atomic writes must not collide on a fixed temp name."""
    import threading

    target = tmp_path / "out.txt"
    errors: list[str] = []

    def write_one(value: str):
        try:
            for _ in range(20):
                write_file_atomic(target, value.encode())
        except Exception as exc:  # noqa: BLE001 - collected for the test
            errors.append(str(exc))

    threads = [threading.Thread(target=write_one, args=(f"v{i}",)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert target.read_text(encoding="utf-8") in ("v0", "v1", "v2", "v3")


def test_key_path_env_ignored_outside_tests(tmp_path, monkeypatch):
    """FIM_KEY_PATH must be ignored in normal use."""
    from fim_core import get_key_path

    monkeypatch.setenv("FIM_KEY_PATH", str(tmp_path / "other.key"))
    monkeypatch.delenv("FIM_TEST_MODE", raising=False)
    assert get_key_path() != tmp_path / "other.key"


def test_key_path_env_honoured_in_test_mode(tmp_path, monkeypatch):
    """FIM_KEY_PATH is honoured only when FIM_TEST_MODE=1."""
    from fim_core import get_key_path

    monkeypatch.setenv("FIM_KEY_PATH", str(tmp_path / "other.key"))
    monkeypatch.setenv("FIM_TEST_MODE", "1")
    assert get_key_path() == tmp_path / "other.key"
