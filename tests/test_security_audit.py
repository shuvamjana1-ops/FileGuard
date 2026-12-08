"""Defensive security regression tests for FileGuard audit findings."""

from __future__ import annotations

import csv
import io
import os
import stat
from pathlib import Path

import pytest

from fileguard.baseline import (
    InvalidBaselineError,
    create_and_save_baseline,
    load_baseline,
    resolve_baseline_path,
)
from fileguard.bridge import _list_directory_entries, handle_request
from fileguard.database import DatabaseManager
from fileguard.hashing import HashStatus, hash_file
from fileguard.reporting import (
    build_csv_report,
    make_report_filename,
    resolve_report_path,
)
from fileguard.scanner import scan_against_baseline_file


def test_resolve_baseline_path_blocks_traversal_and_absolute_paths(tmp_path: Path) -> None:
    baselines_dir = tmp_path / "baselines"
    baselines_dir.mkdir()

    for bad_name in (
        "../outside",
        "../../etc/passwd",
        "/tmp/escape.json",
        "subdir/nested",
        "a..b",
        "",
        "   ",
        ".hidden",
    ):
        with pytest.raises(ValueError):
            resolve_baseline_path(baselines_dir, bad_name)

    good = resolve_baseline_path(baselines_dir, "prod-baseline")
    assert good == (baselines_dir / "prod-baseline.json").resolve()
    assert good.is_relative_to(baselines_dir.resolve())


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo not available on this platform")
def test_hash_file_does_not_block_on_named_pipe_fifo(tmp_path: Path) -> None:
    fifo_path = tmp_path / "blocking_pipe"
    os.mkfifo(fifo_path)

    result = hash_file(fifo_path, root_dir=tmp_path)
    assert not result.ok
    assert result.status is HashStatus.NOT_A_FILE


def test_hash_file_rejects_null_bytes(tmp_path: Path) -> None:
    result = hash_file(Path(f"{tmp_path}/bad\x00name.txt"), root_dir=tmp_path)
    assert not result.ok
    assert result.status is HashStatus.OUTSIDE_ROOT


def test_load_baseline_rejects_symlink_manifest(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "file.txt").write_text("hello", encoding="utf-8")

    real_manifest = tmp_path / "real.json"
    create_and_save_baseline(monitored, real_manifest)

    link_manifest = tmp_path / "link.json"
    link_manifest.symlink_to(real_manifest)

    with pytest.raises(InvalidBaselineError, match="symbolic link"):
        load_baseline(link_manifest)


def test_csv_report_neutralizes_leading_whitespace_formula_injection() -> None:
    report = {
        "scanned_at": "2026-12-06T00:00:00+00:00",
        "target_directory": "/tmp/demo",
        "baseline_path": "/tmp/baselines/demo.json",
        "status": "changes_detected",
        "modified": [
            {
                "change_type": "modified",
                "relative_path": " =SUM(1,1)",
                "baseline_sha256": "a" * 64,
                "current_sha256": "b" * 64,
                "baseline_size_bytes": 10,
                "current_size_bytes": 12,
                "baseline_modified_at": "2026-12-06T00:00:00+00:00",
                "current_modified_at": "2026-12-06T00:01:00+00:00",
                "reason": "\n+cmd|' /C calc'!A0",
            }
        ],
        "added": [],
        "deleted": [],
        "unreadable_or_skipped": [],
    }

    csv_text = build_csv_report(report)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 1
    assert rows[0]["relative_path"].startswith("'")
    assert rows[0]["reason"].startswith("'")


def test_report_filename_and_path_confinement(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()

    safe_name = make_report_filename({"scanned_at": "../../etc/passwd"}, "json")
    assert "/" not in safe_name
    assert ".." not in safe_name
    assert safe_name.startswith("fileguard-report-")
    assert safe_name.endswith(".json")

    with pytest.raises(ValueError):
        resolve_report_path(reports_dir, "../escape.json")


def test_database_like_search_escapes_wildcards(tmp_path: Path) -> None:
    monitored_a = tmp_path / "dir_alpha"
    monitored_b = tmp_path / "dirXalpha"
    monitored_a.mkdir()
    monitored_b.mkdir()
    (monitored_a / "a.txt").write_text("a", encoding="utf-8")
    (monitored_b / "b.txt").write_text("b", encoding="utf-8")

    b_a = tmp_path / "data" / "baselines" / "a.json"
    b_b = tmp_path / "data" / "baselines" / "b.json"
    create_and_save_baseline(monitored_a, b_a)
    create_and_save_baseline(monitored_b, b_b)

    db = DatabaseManager(tmp_path / "data" / "fileguard.db")
    db.record_scan(scan_against_baseline_file(monitored_a, b_a))
    db.record_scan(scan_against_baseline_file(monitored_b, b_b))

    # Underscore '_' must match literally, not as a single-character SQL wildcard.
    matched = db.list_scans(search="dir_alpha")
    assert len(matched) == 1
    assert matched[0]["target_directory"].endswith("dir_alpha")

    # Percent '%' must match literally, not match every record.
    percent_matches = db.list_scans(search="%")
    assert len(percent_matches) == 0


def test_bridge_list_entries_does_not_follow_symlink_dirs(tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "secret.txt").write_text("do-not-traverse", encoding="utf-8")

    root = tmp_path / "monitored"
    root.mkdir()
    (root / "normal.txt").write_text("ok", encoding="utf-8")
    (root / "escape_dir").symlink_to(outside)

    entries = _list_directory_entries(root)
    rel_paths = [e["relative_path"] for e in entries]
    assert "normal.txt" in rel_paths
    assert "escape_dir" in rel_paths
    assert "escape_dir/secret.txt" not in rel_paths


def test_bridge_export_report_prefers_authoritative_sqlite_record(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "file.txt").write_text("real", encoding="utf-8")

    data_dir = tmp_path / "fg_data"
    created = handle_request(
        {
            "action": "create_baseline",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "trusted",
        }
    )
    assert created["ok"]

    scanned = handle_request(
        {
            "action": "run_scan",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "trusted",
        }
    )
    assert scanned["ok"]
    scan_id = scanned["data"]["scan_id"]

    # Attempt to supply a forged client report alongside a real scan_id.
    exported = handle_request(
        {
            "action": "export_report",
            "data_dir": str(data_dir),
            "format": "json",
            "scan_id": scan_id,
            "report": {
                "scanned_at": "1999-01-01T00:00:00+00:00",
                "target_directory": "/forged/path",
                "status": "clean",
            },
            "save_to_disk": False,
        }
    )
    assert exported["ok"]
    assert "/forged/path" not in exported["data"]["content"]
    assert str(monitored.resolve()) in exported["data"]["content"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode check")
def test_saved_baseline_has_owner_only_permissions(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "a.txt").write_text("data", encoding="utf-8")
    out = tmp_path / "baselines" / "strict.json"
    create_and_save_baseline(monitored, out)
    mode = stat.S_IMODE(out.stat().st_mode)
    assert mode == 0o600
