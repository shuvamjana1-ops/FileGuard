"""Tests for the FileGuard JSON bridge module."""

from __future__ import annotations

import json
from pathlib import Path

from fileguard.bridge import (
    _list_directory_entries_bounded,
    ensure_demo_workspace,
    handle_request,
)


def test_bridge_create_load_validate_and_hash_flow(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    data_dir = tmp_path / "fg_data"
    monitored.mkdir()
    (monitored / "config.ini").write_bytes(b"mode=strict\n")

    # 1. Create baseline
    created = handle_request(
        {
            "action": "create_baseline",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "initial",
            "overwrite": False,
        }
    )
    assert created["ok"] is True
    assert created["data"]["manifest"]["file_count"] == 1

    # 2. Second create without overwrite fails with BASELINE_EXISTS
    duplicate = handle_request(
        {
            "action": "create_baseline",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "initial",
            "overwrite": False,
        }
    )
    assert duplicate["ok"] is False
    assert duplicate["code"] == "BASELINE_EXISTS"

    # 3. Load saved baseline
    loaded = handle_request(
        {
            "action": "load_baseline",
            "data_dir": str(data_dir),
            "name": "initial.json",
        }
    )
    assert loaded["ok"] is True
    assert "config.ini" in loaded["data"]["manifest"]["files"]

    # 4. Reject path traversal in baseline name
    traversal = handle_request(
        {
            "action": "load_baseline",
            "data_dir": str(data_dir),
            "name": "../../etc/passwd",
        }
    )
    assert traversal["ok"] is False
    assert traversal["code"] == "INVALID_BASELINE"

    # 5. Validate manifest JSON (valid and invalid)
    valid_check = handle_request(
        {
            "action": "validate_manifest",
            "raw_json": json.dumps(created["data"]["manifest"]),
        }
    )
    assert valid_check["ok"] is True
    assert valid_check["data"]["valid"] is True

    invalid_check = handle_request(
        {
            "action": "validate_manifest",
            "raw_json": json.dumps({"schema_version": 99}),
        }
    )
    assert invalid_check["ok"] is True
    assert invalid_check["data"]["valid"] is False

    # 6. Hash file through bridge
    hashed = handle_request(
        {
            "action": "hash_file",
            "root_directory": str(monitored),
            "relative_path": "config.ini",
        }
    )
    assert hashed["ok"] is True
    assert hashed["data"]["ok"] is True
    assert len(hashed["data"]["sha256"]) == 64

    # 7. Run integrity scan through bridge (clean then changed)
    clean_scan = handle_request(
        {
            "action": "run_scan",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "initial.json",
        }
    )
    assert clean_scan["ok"] is True
    assert clean_scan["data"]["report"]["status"] == "clean"

    (monitored / "config.ini").write_bytes(b"mode=relaxed\n")
    (monitored / "extra.txt").write_bytes(b"new")
    changed_scan = handle_request(
        {
            "action": "run_scan",
            "data_dir": str(data_dir),
            "directory": str(monitored),
            "baseline_name": "initial.json",
        }
    )
    assert changed_scan["ok"] is True
    assert changed_scan["data"]["report"]["status"] == "changes_detected"
    assert changed_scan["data"]["report"]["summary"]["modified_count"] == 1
    assert changed_scan["data"]["report"]["summary"]["added_count"] == 1

    # 8. List scans exposes pagination/truncation metadata and rejects invalid status
    listed = handle_request(
        {
            "action": "list_scans",
            "data_dir": str(data_dir),
            "limit": 1,
        }
    )
    assert listed["ok"] is True
    assert len(listed["data"]["scans"]) == 1
    assert listed["data"]["limit"] == 1
    assert listed["data"]["total_matching"] == 2
    assert listed["data"]["has_more"] is True

    invalid_status = handle_request(
        {
            "action": "list_scans",
            "data_dir": str(data_dir),
            "status": "not_a_real_status",
        }
    )
    assert invalid_status["ok"] is False
    assert invalid_status["code"] == "VALIDATION_ERROR"

    # 9. Export report requires explicit 'json' or 'csv' format
    empty_fmt = handle_request(
        {
            "action": "export_report",
            "data_dir": str(data_dir),
            "scan_id": clean_scan["data"]["scan_id"],
            "format": "",
        }
    )
    assert empty_fmt["ok"] is False
    assert empty_fmt["code"] == "VALIDATION_ERROR"


def test_ensure_demo_workspace_handles_symlink_oserror(tmp_path: Path, monkeypatch) -> None:
    def fail_symlink(self: Path, target: Path, target_is_directory: bool = False) -> None:
        raise OSError("SeCreateSymbolicLinkPrivilege not held")

    monkeypatch.setattr(Path, "symlink_to", fail_symlink)
    demo_dir = ensure_demo_workspace(base_dir=tmp_path)
    assert (demo_dir / "config" / "service.conf").is_file()


def test_list_directory_entries_bounded_reports_truncation(tmp_path: Path) -> None:
    for idx in range(5):
        (tmp_path / f"file_{idx}.txt").write_text("x", encoding="utf-8")
    entries, truncated = _list_directory_entries_bounded(tmp_path, max_entries=3)
    assert len(entries) == 3
    assert truncated is True

