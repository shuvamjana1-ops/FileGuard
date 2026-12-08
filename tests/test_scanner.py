"""Phase 4 pytest suite for the FileGuard Integrity Scanner."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path

import pytest

from fileguard.baseline import InvalidBaselineError, create_and_save_baseline, create_baseline
from fileguard.scanner import (
    CHANGE_ADVISORY_NOTE,
    ChangeType,
    ScanStatus,
    scan_against_baseline_file,
    scan_directory,
)


def test_clean_scan_reports_no_changes(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "a.txt").write_bytes(b"stable-a")
    sub = monitored / "sub"
    sub.mkdir()
    (sub / "b.txt").write_bytes(b"stable-b")

    baseline_file = tmp_path / "baselines" / "clean.json"
    create_and_save_baseline(monitored, baseline_file)

    report = scan_against_baseline_file(monitored, baseline_file)

    assert report.status is ScanStatus.CLEAN
    assert report.summary.total_baseline_files == 2
    assert report.summary.total_scanned_files == 2
    assert report.summary.unchanged_count == 2
    assert report.summary.added_count == 0
    assert report.summary.modified_count == 0
    assert report.summary.deleted_count == 0
    assert report.summary.unreadable_count == 0
    assert report.summary.skipped_symlink_count == 0
    assert report.all_findings == ()
    assert report.advisory_note == CHANGE_ADVISORY_NOTE


def test_detects_added_modified_and_deleted_files(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()

    keep_file = monitored / "unchanged.txt"
    mod_file = monitored / "config.ini"
    del_file = monitored / "legacy.txt"

    keep_file.write_bytes(b"keep-same")
    mod_file.write_bytes(b"version=1\n")
    del_file.write_bytes(b"to-be-removed")

    baseline_file = tmp_path / "baselines" / "base.json"
    create_and_save_baseline(monitored, baseline_file)

    # Apply changes to monitored directory
    mod_file.write_bytes(b"version=2\n")
    del_file.unlink()
    added_file = monitored / "nested" / "new_script.py"
    added_file.parent.mkdir()
    added_file.write_bytes(b"print('added')\n")

    report = scan_against_baseline_file(monitored, baseline_file)

    assert report.status is ScanStatus.CHANGES_DETECTED
    assert report.summary.unchanged_count == 1
    assert report.summary.added_count == 1
    assert report.summary.modified_count == 1
    assert report.summary.deleted_count == 1

    assert report.added[0].relative_path == "nested/new_script.py"
    assert report.added[0].change_type is ChangeType.ADDED
    assert report.added[0].current_sha256 == hashlib.sha256(b"print('added')\n").hexdigest()
    assert report.added[0].baseline_sha256 is None

    assert report.modified[0].relative_path == "config.ini"
    assert report.modified[0].change_type is ChangeType.MODIFIED
    assert report.modified[0].baseline_sha256 == hashlib.sha256(b"version=1\n").hexdigest()
    assert report.modified[0].current_sha256 == hashlib.sha256(b"version=2\n").hexdigest()

    assert report.deleted[0].relative_path == "legacy.txt"
    assert report.deleted[0].change_type is ChangeType.DELETED
    assert report.deleted[0].baseline_sha256 == hashlib.sha256(b"to-be-removed").hexdigest()
    assert report.deleted[0].current_sha256 is None


def test_empty_directory_scan_is_clean_and_detects_new_file(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    baseline = create_baseline(empty_dir)
    clean_report = scan_directory(empty_dir, baseline)
    assert clean_report.status is ScanStatus.CLEAN
    assert clean_report.summary.total_baseline_files == 0
    assert clean_report.summary.total_scanned_files == 0

    (empty_dir / "first.txt").write_bytes(b"")
    changed_report = scan_directory(empty_dir, baseline)
    assert changed_report.status is ScanStatus.CHANGES_DETECTED
    assert changed_report.summary.added_count == 1
    assert changed_report.added[0].current_size_bytes == 0


def test_unreadable_baseline_file_is_reported_separately_not_as_deleted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    ok_file = monitored / "ok.txt"
    locked_file = monitored / "locked.txt"
    ok_file.write_bytes(b"ok")
    locked_file.write_bytes(b"sensitive")

    baseline = create_baseline(monitored)

    real_open = os.open

    def deny_locked(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if os.fspath(path).endswith("locked.txt"):
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny_locked)

    report = scan_directory(monitored, baseline)

    assert report.status is ScanStatus.COMPLETED_WITH_WARNINGS
    assert report.summary.unchanged_count == 1
    assert report.summary.deleted_count == 0
    assert report.summary.unreadable_count == 1
    assert len(report.unreadable_or_skipped) == 1
    finding = report.unreadable_or_skipped[0]
    assert finding.relative_path == "locked.txt"
    assert finding.change_type is ChangeType.UNREADABLE
    assert finding.baseline_sha256 == hashlib.sha256(b"sensitive").hexdigest()


def test_symlinks_are_skipped_by_default_and_reported_separately(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()

    real_file = monitored / "app.txt"
    real_file.write_bytes(b"app")
    baseline = create_baseline(monitored)

    # Introduce both a file symlink and a directory symlink pointing outside
    (monitored / "file_link.txt").symlink_to(real_file)
    outside_sub = outside / "external"
    outside_sub.mkdir()
    (outside_sub / "secret.txt").write_bytes(b"external-data")
    (monitored / "dir_link").symlink_to(outside_sub)

    report = scan_directory(monitored, baseline)

    assert report.status is ScanStatus.COMPLETED_WITH_WARNINGS
    assert report.summary.unchanged_count == 1
    assert report.summary.added_count == 0
    assert report.summary.skipped_symlink_count == 2
    skipped_paths = {item.relative_path for item in report.unreadable_or_skipped}
    assert skipped_paths == {"dir_link", "file_link.txt"}
    assert all(
        item.change_type is ChangeType.SKIPPED_SYMLINK
        for item in report.unreadable_or_skipped
    )


def test_scan_against_invalid_baseline_file_raises_error(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('{"schema_version": 999}', encoding="utf-8")

    with pytest.raises(InvalidBaselineError):
        scan_against_baseline_file(monitored, bad_manifest)


def test_scan_does_not_modify_monitored_files(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    target = monitored / "integrity.dat"
    target.write_bytes(b"immutable")
    before = target.stat()

    baseline = create_baseline(monitored)
    report = scan_directory(monitored, baseline)

    after = target.stat()
    assert report.status is ScanStatus.CLEAN
    assert target.read_bytes() == b"immutable"
    assert after.st_mtime_ns == before.st_mtime_ns
