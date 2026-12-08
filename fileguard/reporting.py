"""JSON and CSV report formatting and external export for FileGuard scans."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fileguard.config import APP_NAME, APP_VERSION, ensure_external_data_dir
from fileguard.scanner import ScanReport

CSV_COLUMNS = [
    "scanned_at",
    "target_directory",
    "baseline_path",
    "scan_status",
    "change_type",
    "relative_path",
    "baseline_sha256",
    "current_sha256",
    "baseline_size_bytes",
    "current_size_bytes",
    "baseline_modified_at",
    "current_modified_at",
    "reason",
]

_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9_-]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_CSV_FORMULA_STARTERS = ("=", "+", "-", "@")
_CSV_LEADING_WS = " \t\r\n\x0b\x0c"


def _sanitize_csv_cell(value: Any) -> str:
    """Guard against CSV spreadsheet formula injection including leading-whitespace bypasses."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return text
    stripped = text.lstrip(_CSV_LEADING_WS)
    if text[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in _CSV_FORMULA_STARTERS):
        return f"'{text}"
    return text


def _normalize_report_dict(report: ScanReport | dict[str, Any]) -> dict[str, Any]:
    if isinstance(report, ScanReport):
        return report.to_dict()
    if isinstance(report, dict):
        return report
    raise TypeError("report must be a ScanReport instance or report dictionary.")


def _collect_findings(report_dict: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for key in ("modified", "added", "deleted", "unreadable_or_skipped"):
        items = report_dict.get(key) or []
        if isinstance(items, list):
            findings.extend(items)
    return findings


def build_json_report(report: ScanReport | dict[str, Any]) -> str:
    """Serialize a scan report into a structured, human-readable JSON document."""
    data = _normalize_report_dict(report)
    payload = {
        "generator": f"{APP_NAME} {APP_VERSION}",
        "exported_at": datetime.now(tz=timezone.utc).isoformat(),
        "scanned_at": data.get("scanned_at"),
        "duration_ms": data.get("duration_ms"),
        "target_directory": data.get("target_directory"),
        "baseline_path": data.get("baseline_path"),
        "baseline_created_at": data.get("baseline_created_at"),
        "follow_symlinks": data.get("follow_symlinks"),
        "status": data.get("status"),
        "advisory_note": data.get("advisory_note"),
        "summary": data.get("summary"),
        "changes": {
            "added": data.get("added", []),
            "modified": data.get("modified", []),
            "deleted": data.get("deleted", []),
            "unreadable_or_skipped": data.get("unreadable_or_skipped", []),
        },
    }
    return json.dumps(payload, indent=2, sort_keys=False) + "\n"


def build_csv_report(report: ScanReport | dict[str, Any]) -> str:
    """Serialize a scan report and its detected changes into a CSV string."""
    data = _normalize_report_dict(report)
    findings = _collect_findings(data)

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()

    base_meta = {
        "scanned_at": _sanitize_csv_cell(data.get("scanned_at")),
        "target_directory": _sanitize_csv_cell(data.get("target_directory")),
        "baseline_path": _sanitize_csv_cell(data.get("baseline_path")),
        "scan_status": _sanitize_csv_cell(data.get("status")),
    }

    if not findings:
        writer.writerow(
            {
                **base_meta,
                "change_type": "no_changes",
                "relative_path": "",
                "baseline_sha256": "",
                "current_sha256": "",
                "baseline_size_bytes": "",
                "current_size_bytes": "",
                "baseline_modified_at": "",
                "current_modified_at": "",
                "reason": "All tracked files matched their baseline SHA-256 hashes.",
            }
        )
    else:
        for finding in findings:
            writer.writerow(
                {
                    **base_meta,
                    "change_type": _sanitize_csv_cell(finding.get("change_type")),
                    "relative_path": _sanitize_csv_cell(finding.get("relative_path")),
                    "baseline_sha256": _sanitize_csv_cell(finding.get("baseline_sha256")),
                    "current_sha256": _sanitize_csv_cell(finding.get("current_sha256")),
                    "baseline_size_bytes": _sanitize_csv_cell(finding.get("baseline_size_bytes")),
                    "current_size_bytes": _sanitize_csv_cell(finding.get("current_size_bytes")),
                    "baseline_modified_at": _sanitize_csv_cell(finding.get("baseline_modified_at")),
                    "current_modified_at": _sanitize_csv_cell(finding.get("current_modified_at")),
                    "reason": _sanitize_csv_cell(finding.get("reason")),
                }
            )

    return buffer.getvalue()


def _atomic_write_text(output_path: Path, content: str) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".fg_report_", suffix=".tmp", dir=str(output_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return output_path


def make_report_filename(report: ScanReport | dict[str, Any], fmt: str) -> str:
    """Create a deterministic, filesystem-safe report filename with no path characters."""
    data = _normalize_report_dict(report)
    scanned_at = str(data.get("scanned_at") or datetime.now(tz=timezone.utc).isoformat())
    compact_ts = _SAFE_STEM_RE.sub("-", scanned_at.split(".")[0]).strip("-")[:32]
    if not compact_ts:
        compact_ts = "scan"
    ext = "json" if fmt.lower() == "json" else "csv"
    return f"fileguard-report-{compact_ts}.{ext}"


def resolve_report_path(reports_dir: Path | str, filename: str) -> Path:
    """Resolve an export report filename strictly inside ``reports_dir``."""
    if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError("Invalid report filename.")
    resolved_dir = Path(reports_dir).expanduser().resolve()
    candidate = (resolved_dir / filename).resolve()
    if not candidate.is_relative_to(resolved_dir):
        raise ValueError("Report output path must remain inside the FileGuard reports directory.")
    return candidate


def export_report_json(
    report: ScanReport | dict[str, Any],
    output_path: Path | str,
) -> Path:
    """Write a JSON scan report atomically outside the monitored directory."""
    data = _normalize_report_dict(report)
    destination = Path(output_path).expanduser().resolve()
    target_dir = data.get("target_directory")
    if isinstance(target_dir, str) and target_dir:
        ensure_external_data_dir(destination.parent, Path(target_dir))
    return _atomic_write_text(destination, build_json_report(data))


def export_report_csv(
    report: ScanReport | dict[str, Any],
    output_path: Path | str,
) -> Path:
    """Write a CSV scan report atomically outside the monitored directory."""
    data = _normalize_report_dict(report)
    destination = Path(output_path).expanduser().resolve()
    target_dir = data.get("target_directory")
    if isinstance(target_dir, str) and target_dir:
        ensure_external_data_dir(destination.parent, Path(target_dir))
    return _atomic_write_text(destination, build_csv_report(data))
