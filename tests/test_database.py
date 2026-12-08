"""Unit tests for FileGuard's parameterized SQLite DatabaseManager."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from fileguard.baseline import create_and_save_baseline
from fileguard.database import DatabaseManager
from fileguard.scanner import scan_against_baseline_file


def _make_sample_report(tmp_path: Path):
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "secret.txt").write_text("TOP_SECRET_FILE_CONTENT_NEVER_STORE", encoding="utf-8")
    (monitored / "keep.conf").write_text("port=8080\n", encoding="utf-8")

    external = tmp_path / "external_data"
    baseline_path = external / "baselines" / "base.json"
    create_and_save_baseline(monitored, baseline_path)

    # Introduce a modification and addition
    (monitored / "secret.txt").write_text("MODIFIED_TOP_SECRET_CONTENT", encoding="utf-8")
    (monitored / "new_file.log").write_text("added log line\n", encoding="utf-8")

    report = scan_against_baseline_file(monitored, baseline_path)
    return monitored, external, report


def test_record_list_get_and_stats(tmp_path: Path) -> None:
    _monitored, external, report = _make_sample_report(tmp_path)
    db = DatabaseManager(external / "fileguard.db")

    scan_id = db.record_scan(report)
    assert scan_id >= 1

    scans = db.list_scans()
    assert len(scans) == 1
    assert scans[0]["id"] == scan_id
    assert scans[0]["status"] == "changes_detected"
    assert scans[0]["summary"]["modified_count"] == 1
    assert scans[0]["summary"]["added_count"] == 1

    loaded = db.get_scan(scan_id)
    assert loaded is not None
    assert loaded["id"] == scan_id
    assert len(loaded["report"]["modified"]) == 1
    assert len(loaded["report"]["added"]) == 1

    stats = db.get_stats()
    assert stats["total_scans"] == 1
    assert stats["alert_scans"] == 1
    assert stats["total_modified"] == 1
    assert stats["total_added"] == 1


def test_database_never_stores_file_contents(tmp_path: Path) -> None:
    _monitored, external, report = _make_sample_report(tmp_path)
    db_path = external / "fileguard.db"
    db = DatabaseManager(db_path)
    db.record_scan(report)

    raw_bytes = db_path.read_bytes()
    assert b"TOP_SECRET_FILE_CONTENT_NEVER_STORE" not in raw_bytes
    assert b"MODIFIED_TOP_SECRET_CONTENT" not in raw_bytes
    assert b"added log line" not in raw_bytes


def test_parameterized_queries_resist_sql_injection(tmp_path: Path) -> None:
    _monitored, external, report = _make_sample_report(tmp_path)
    db = DatabaseManager(external / "fileguard.db")
    db.record_scan(report)

    malicious = "'; DROP TABLE scans; --"
    results = db.list_scans(search=malicious)
    assert results == []

    # Table must still exist and hold the original scan
    assert len(db.list_scans()) == 1
    with sqlite3.connect(str(db.db_path)) as conn:
        count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        assert count == 1


def test_database_rejects_storage_inside_monitored_dir(tmp_path: Path) -> None:
    monitored, _external, report = _make_sample_report(tmp_path)
    unsafe_db = DatabaseManager(monitored / "fileguard.db")

    with pytest.raises(ValueError, match="outside the monitored directory"):
        unsafe_db.record_scan(report)


def test_delete_and_clear_history(tmp_path: Path) -> None:
    _monitored, external, report = _make_sample_report(tmp_path)
    db = DatabaseManager(external / "fileguard.db")
    first_id = db.record_scan(report)
    second_id = db.record_scan(report)

    assert db.delete_scan(first_id) is True
    assert db.delete_scan(first_id) is False
    assert len(db.list_scans()) == 1
    assert db.list_scans()[0]["id"] == second_id

    cleared = db.clear_history()
    assert cleared == 1
    assert db.list_scans() == []
