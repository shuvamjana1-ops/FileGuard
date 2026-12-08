"""Unit tests for FileGuard JSON and CSV reporting."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from fileguard.baseline import create_and_save_baseline
from fileguard.reporting import (
    build_csv_report,
    build_json_report,
    export_report_csv,
    export_report_json,
)
from fileguard.scanner import scan_against_baseline_file


def test_json_and_csv_export_with_changes_and_formula_guard(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "app.conf").write_text("v1\n", encoding="utf-8")
    (monitored / "gone.txt").write_text("delete me\n", encoding="utf-8")

    external = tmp_path / "external"
    baseline_path = external / "baselines" / "b1.json"
    create_and_save_baseline(monitored, baseline_path)

    (monitored / "app.conf").write_text("v2\n", encoding="utf-8")
    (monitored / "gone.txt").unlink()
    (monitored / "=cmd_inject.txt").write_text("new\n", encoding="utf-8")

    report = scan_against_baseline_file(monitored, baseline_path)

    json_text = build_json_report(report)
    parsed = json.loads(json_text)
    assert parsed["status"] == "changes_detected"
    assert parsed["target_directory"] == str(monitored.resolve())
    assert len(parsed["changes"]["modified"]) == 1
    assert len(parsed["changes"]["added"]) == 1
    assert len(parsed["changes"]["deleted"]) == 1

    csv_text = build_csv_report(report)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 3
    by_type = {row["change_type"]: row for row in rows}
    assert by_type["added"]["relative_path"] == "'=cmd_inject.txt"
    assert by_type["modified"]["relative_path"] == "app.conf"
    assert by_type["deleted"]["relative_path"] == "gone.txt"

    json_file = export_report_json(report, external / "reports" / "scan.json")
    csv_file = export_report_csv(report, external / "reports" / "scan.csv")
    assert json_file.exists()
    assert csv_file.exists()


def test_csv_export_for_clean_scan_writes_summary_row(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "steady.txt").write_text("ok\n", encoding="utf-8")

    external = tmp_path / "external"
    baseline_path = external / "baselines" / "clean.json"
    create_and_save_baseline(monitored, baseline_path)
    report = scan_against_baseline_file(monitored, baseline_path)

    rows = list(csv.DictReader(io.StringIO(build_csv_report(report))))
    assert len(rows) == 1
    assert rows[0]["scan_status"] == "clean"
    assert rows[0]["change_type"] == "no_changes"


def test_export_rejects_output_inside_monitored_dir(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "a.txt").write_text("data", encoding="utf-8")

    external = tmp_path / "external"
    baseline_path = external / "baselines" / "b.json"
    create_and_save_baseline(monitored, baseline_path)
    report = scan_against_baseline_file(monitored, baseline_path)

    with pytest.raises(ValueError, match="outside the monitored directory"):
        export_report_json(report, monitored / "report.json")
    with pytest.raises(ValueError, match="outside the monitored directory"):
        export_report_csv(report, monitored / "report.csv")
