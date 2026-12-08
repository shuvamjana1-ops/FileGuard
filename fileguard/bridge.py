"""JSON stdin/stdout CLI bridge exposing FileGuard Python modules safely."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from fileguard import APP_NAME, APP_SUBTITLE, APP_VERSION
from fileguard.baseline import (
    LOCAL_BASELINE_SECURITY_NOTICE,
    BaselineExistsError,
    InvalidBaselineError,
    create_and_save_baseline,
    list_baselines,
    load_baseline,
    resolve_baseline_path,
    validate_manifest_data,
)
from fileguard.config import (
    DEFAULT_CHUNK_SIZE,
    FOLLOW_SYMLINKS_DEFAULT,
    HASH_ALGORITHM,
    get_app_paths,
)
from fileguard.database import DatabaseManager
from fileguard.hashing import hash_file
from fileguard.reporting import (
    build_csv_report,
    build_json_report,
    export_report_csv,
    export_report_json,
    make_report_filename,
    resolve_report_path,
)
from fileguard.scanner import scan_against_baseline_file

MAX_VALIDATE_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB upper bound for pasted manifest validation
ALLOWED_SCAN_STATUS_FILTERS = {"all", "clean", "changes_detected", "completed_with_warnings"}


def ensure_demo_workspace(base_dir: Path | None = None) -> Path:
    """Create an isolated sample monitored directory outside FileGuard app data."""
    demo_dir = (base_dir or Path(tempfile.gettempdir())) / "fileguard_demo_workspace"
    if not demo_dir.exists():
        (demo_dir / "config").mkdir(parents=True, exist_ok=True)
        (demo_dir / "policies").mkdir(parents=True, exist_ok=True)
        (demo_dir / "scripts").mkdir(parents=True, exist_ok=True)

        (demo_dir / "config" / "service.conf").write_text(
            "# Sample monitored configuration\nlisten_port=8443\ntls_min_version=1.3\naudit_logging=enabled\n",
            encoding="utf-8",
        )
        (demo_dir / "config" / "allowlist.json").write_text(
            json.dumps({"allowed_hosts": ["127.0.0.1", "internal.local"]}, indent=2) + "\n",
            encoding="utf-8",
        )
        (demo_dir / "policies" / "integrity_policy.txt").write_text(
            "FileGuard Demo Policy\nAll monitored directories are scanned read-only using SHA-256.\n",
            encoding="utf-8",
        )
        (demo_dir / "scripts" / "healthcheck.sh").write_text(
            "#!/bin/sh\necho \"service healthy\"\n",
            encoding="utf-8",
        )
        (demo_dir / "empty_placeholder.log").write_bytes(b"")

        # Create a sample symlink so users can observe symlink skipping by default.
        symlink_path = demo_dir / "policies" / "latest_config_link.conf"
        if not symlink_path.exists() and not symlink_path.is_symlink():
            try:
                symlink_path.symlink_to(demo_dir / "config" / "service.conf")
            except OSError:
                # Windows hosts without Developer Mode / symlink privilege cannot create symlinks.
                pass

    return demo_dir.resolve()


def _list_directory_entries(root_dir: Path, max_entries: int = 200) -> list[dict[str, Any]]:
    """Return a bounded, read-only list of relative entries inside ``root_dir`` without following symlink dirs."""
    entries: list[dict[str, Any]] = []
    if not root_dir.exists() or not root_dir.is_dir():
        return entries

    resolved_root = root_dir.resolve()
    for current_dir, dirnames, filenames in os.walk(resolved_root, topdown=True, followlinks=False):
        current_path = Path(current_dir)
        dirnames.sort()
        filenames.sort()

        safe_dirnames: list[str] = []
        for dirname in dirnames:
            subdir = current_path / dirname
            if subdir.is_symlink():
                if len(entries) < max_entries:
                    entries.append(
                        {
                            "relative_path": subdir.relative_to(resolved_root).as_posix(),
                            "kind": "symlink",
                            "size_bytes": None,
                        }
                    )
            else:
                safe_dirnames.append(dirname)
        dirnames[:] = safe_dirnames

        for filename in filenames:
            if len(entries) >= max_entries:
                return entries
            item = current_path / filename
            rel = item.relative_to(resolved_root).as_posix()
            if item.is_symlink():
                entries.append({"relative_path": rel, "kind": "symlink", "size_bytes": None})
            elif item.is_file():
                try:
                    size = item.stat().st_size
                except OSError:
                    size = None
                entries.append({"relative_path": rel, "kind": "file", "size_bytes": size})

        if len(entries) >= max_entries:
            break

    return entries


def _list_directory_entries_bounded(
    root_dir: Path,
    max_entries: int = 200,
) -> tuple[list[dict[str, Any]], bool]:
    """Return bounded directory entries along with a flag indicating truncation."""
    collected = _list_directory_entries(root_dir, max_entries=max_entries + 1)
    truncated = len(collected) > max_entries
    return collected[:max_entries], truncated


def _count_matching_scans(
    db_path: Path,
    *,
    status: str | None = None,
    search: str | None = None,
) -> int:
    """Count total scan records matching the given status and search filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if status and status != "all":
        clauses.append("status = ?")
        params.append(status)

    if search and search.strip():
        raw_search = search.strip()[:256]
        escaped = (
            raw_search.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        clauses.append(
            "(target_directory LIKE ? ESCAPE '\\' OR COALESCE(baseline_path, '') LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(f"SELECT COUNT(*) FROM scans {where_sql}", params).fetchone()
    return int(row[0]) if row else 0


def handle_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a structured JSON bridge request to FileGuard Python modules."""
    action = payload.get("action")
    raw_data_dir = payload.get("data_dir")
    if raw_data_dir is not None and (not isinstance(raw_data_dir, str) or not raw_data_dir.strip()):
        return {"ok": False, "code": "VALIDATION_ERROR", "error": "Invalid data_dir override."}
    app_paths = get_app_paths(raw_data_dir)

    if action == "workspace_info":
        demo_dir = ensure_demo_workspace()
        demo_entries, demo_entries_truncated = _list_directory_entries_bounded(demo_dir)
        baselines = list_baselines(app_paths.baselines_dir)
        db = DatabaseManager(app_paths.database_path)
        return {
            "ok": True,
            "data": {
                "app": {
                    "name": APP_NAME,
                    "subtitle": APP_SUBTITLE,
                    "version": APP_VERSION,
                    "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                    "hash_algorithm": HASH_ALGORITHM.upper(),
                    "chunk_size_bytes": DEFAULT_CHUNK_SIZE,
                    "follow_symlinks_default": FOLLOW_SYMLINKS_DEFAULT,
                },
                "paths": {
                    "data_dir": str(app_paths.data_dir),
                    "baselines_dir": str(app_paths.baselines_dir),
                    "reports_dir": str(app_paths.reports_dir),
                    "database_path": str(app_paths.database_path),
                    "demo_monitored_dir": str(demo_dir),
                },
                "security_notice": LOCAL_BASELINE_SECURITY_NOTICE,
                "demo_entries": demo_entries,
                "demo_entries_truncated": demo_entries_truncated,
                "baselines": baselines,
                "history_stats": db.get_stats(),
                "recent_scans": db.list_scans(limit=10),
            },
        }

    if action == "create_baseline":
        directory = payload.get("directory")
        baseline_name = payload.get("baseline_name")
        overwrite = bool(payload.get("overwrite", False))
        follow_symlinks = bool(payload.get("follow_symlinks", FOLLOW_SYMLINKS_DEFAULT))

        if not isinstance(directory, str) or not directory.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Target directory is required."}
        if not isinstance(baseline_name, str) or not baseline_name.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Baseline name is required."}

        try:
            output_path = resolve_baseline_path(app_paths.baselines_dir, baseline_name)
            manifest = create_and_save_baseline(
                directory.strip(),
                output_path,
                overwrite=overwrite,
                follow_symlinks=follow_symlinks,
            )
            return {
                "ok": True,
                "data": {
                    "name": output_path.name,
                    "path": str(output_path),
                    "manifest": manifest.to_dict(),
                },
            }
        except BaselineExistsError as exc:
            return {"ok": False, "code": "BASELINE_EXISTS", "error": str(exc)}
        except (FileNotFoundError, NotADirectoryError) as exc:
            return {"ok": False, "code": "NOT_FOUND", "error": str(exc)}
        except ValueError as exc:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "code": "IO_ERROR", "error": str(exc)}

    if action == "load_baseline":
        name = payload.get("name")
        if not isinstance(name, str) or not name.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Baseline name is required."}
        try:
            manifest_path = resolve_baseline_path(app_paths.baselines_dir, name)
            manifest = load_baseline(manifest_path)
            return {
                "ok": True,
                "data": {
                    "name": manifest_path.name,
                    "path": str(manifest_path),
                    "manifest": manifest.to_dict(),
                },
            }
        except FileNotFoundError as exc:
            return {"ok": False, "code": "NOT_FOUND", "error": str(exc)}
        except (InvalidBaselineError, ValueError) as exc:
            return {"ok": False, "code": "INVALID_BASELINE", "error": str(exc)}

    if action == "validate_manifest":
        raw_json = payload.get("raw_json")
        if not isinstance(raw_json, str) or not raw_json.strip():
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "error": "Paste a JSON baseline manifest to validate.",
            }
        if len(raw_json.encode("utf-8")) > MAX_VALIDATE_JSON_BYTES:
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "error": "Manifest JSON exceeds the maximum validation size limit (2 MiB).",
            }
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            return {
                "ok": True,
                "data": {
                    "valid": False,
                    "error": f"Malformed JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                    "summary": None,
                },
            }

        try:
            manifest = validate_manifest_data(parsed)
            return {
                "ok": True,
                "data": {
                    "valid": True,
                    "error": None,
                    "summary": {
                        "schema_version": manifest.schema_version,
                        "hash_algorithm": manifest.hash_algorithm,
                        "created_at": manifest.created_at,
                        "root_directory": manifest.root_directory,
                        "file_count": manifest.file_count,
                        "skipped_count": manifest.skipped_count,
                        "total_size_bytes": manifest.total_size_bytes,
                    },
                },
            }
        except InvalidBaselineError as exc:
            return {
                "ok": True,
                "data": {
                    "valid": False,
                    "error": str(exc),
                    "summary": None,
                },
            }

    if action == "hash_file":
        root_directory = payload.get("root_directory")
        relative_path = payload.get("relative_path")
        follow_symlinks = bool(payload.get("follow_symlinks", FOLLOW_SYMLINKS_DEFAULT))

        if not isinstance(root_directory, str) or not root_directory.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Authorized root directory is required."}
        if not isinstance(relative_path, str) or not relative_path.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Relative file path is required."}

        root = Path(root_directory.strip()).expanduser()
        if not root.exists() or not root.is_dir():
            return {"ok": False, "code": "NOT_FOUND", "error": f"Directory not found: {root}"}

        target = root / relative_path.strip()
        result = hash_file(target, follow_symlinks=follow_symlinks, root_dir=root)
        return {
            "ok": True,
            "data": {
                "path": str(result.path),
                "relative_path": relative_path.strip(),
                "ok": result.ok,
                "status": result.status.value,
                "sha256": result.sha256,
                "size_bytes": result.size_bytes,
                "modified_time": result.modified_time,
                "error": result.error,
            },
        }

    if action == "run_scan":
        directory = payload.get("directory")
        baseline_name = payload.get("baseline_name")
        raw_follow = payload.get("follow_symlinks")
        follow_symlinks = None if raw_follow is None else bool(raw_follow)

        if not isinstance(directory, str) or not directory.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Target directory is required."}
        if not isinstance(baseline_name, str) or not baseline_name.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Select a baseline manifest to compare against."}

        try:
            manifest_path = resolve_baseline_path(app_paths.baselines_dir, baseline_name)
            report = scan_against_baseline_file(
                directory.strip(),
                manifest_path,
                follow_symlinks=follow_symlinks,
            )
            db = DatabaseManager(app_paths.database_path)
            scan_id = db.record_scan(report)
            return {
                "ok": True,
                "data": {
                    "scan_id": scan_id,
                    "baseline_name": manifest_path.name,
                    "report": report.to_dict(),
                },
            }
        except (FileNotFoundError, NotADirectoryError) as exc:
            return {"ok": False, "code": "NOT_FOUND", "error": str(exc)}
        except InvalidBaselineError as exc:
            return {"ok": False, "code": "INVALID_BASELINE", "error": str(exc)}
        except ValueError as exc:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "code": "IO_ERROR", "error": str(exc)}

    if action == "list_scans":
        status = payload.get("status")
        if status is not None and (not isinstance(status, str) or status not in ALLOWED_SCAN_STATUS_FILTERS):
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "error": "Status filter must be one of: all, clean, changes_detected, completed_with_warnings.",
            }
        raw_limit = payload.get("limit", 100)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, (int, float)):
            limit = 100
        else:
            limit = max(1, min(int(raw_limit), 500))
        search = payload.get("search")
        db = DatabaseManager(app_paths.database_path)
        scans = db.list_scans(limit=limit, status=status, search=search)
        total_matching = _count_matching_scans(db.db_path, status=status, search=search)
        return {
            "ok": True,
            "data": {
                "scans": scans,
                "stats": db.get_stats(),
                "limit": limit,
                "total_matching": total_matching,
                "has_more": total_matching > len(scans),
            },
        }

    if action == "get_scan":
        scan_id = payload.get("scan_id")
        if not isinstance(scan_id, int) or scan_id <= 0:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "A positive scan_id is required."}
        db = DatabaseManager(app_paths.database_path)
        record = db.get_scan(scan_id)
        if record is None:
            return {"ok": False, "code": "NOT_FOUND", "error": f"Scan #{scan_id} was not found."}
        return {"ok": True, "data": record}

    if action == "delete_scan":
        scan_id = payload.get("scan_id")
        if not isinstance(scan_id, int) or scan_id <= 0:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "A positive scan_id is required."}
        db = DatabaseManager(app_paths.database_path)
        deleted = db.delete_scan(scan_id)
        if not deleted:
            return {"ok": False, "code": "NOT_FOUND", "error": f"Scan #{scan_id} was not found."}
        return {"ok": True, "data": {"deleted": True, "scan_id": scan_id}}

    if action == "clear_history":
        if not bool(payload.get("confirm", False)):
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "error": "Explicit confirmation is required before clearing scan history.",
            }
        db = DatabaseManager(app_paths.database_path)
        removed_count = db.clear_history()
        return {"ok": True, "data": {"removed_count": removed_count}}

    if action == "export_report":
        raw_fmt = payload.get("format")
        if not isinstance(raw_fmt, str) or not raw_fmt.strip():
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Export format must be 'json' or 'csv'."}
        fmt = raw_fmt.strip().lower()
        if fmt not in ("json", "csv"):
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "Export format must be 'json' or 'csv'."}

        report_data = payload.get("report")
        scan_id = payload.get("scan_id")
        if isinstance(scan_id, int) and not isinstance(scan_id, bool) and scan_id > 0:
            db = DatabaseManager(app_paths.database_path)
            record = db.get_scan(scan_id)
            if record is None:
                return {"ok": False, "code": "NOT_FOUND", "error": f"Scan #{scan_id} was not found."}
            # Always prefer the authoritative persisted SQLite record when scan_id is supplied.
            report_data = record["report"]
        elif scan_id is not None:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": "scan_id must be a positive integer."}

        if not isinstance(report_data, dict):
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "error": "Provide either a valid scan_id or a scan report object to export.",
            }

        try:
            filename = make_report_filename(report_data, fmt)
            content = build_json_report(report_data) if fmt == "json" else build_csv_report(report_data)
            mime_type = "application/json" if fmt == "json" else "text/csv;charset=utf-8"
            saved_path: str | None = None
            if bool(payload.get("save_to_disk", False)):
                target_file = resolve_report_path(app_paths.reports_dir, filename)
                exported = (
                    export_report_json(report_data, target_file)
                    if fmt == "json"
                    else export_report_csv(report_data, target_file)
                )
                saved_path = str(exported)

            return {
                "ok": True,
                "data": {
                    "filename": filename,
                    "mime_type": mime_type,
                    "content": content,
                    "saved_path": saved_path,
                },
            }
        except ValueError as exc:
            return {"ok": False, "code": "VALIDATION_ERROR", "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "code": "IO_ERROR", "error": str(exc)}

    return {"ok": False, "code": "UNKNOWN_ACTION", "error": f"Unsupported action: {action!r}"}


def main() -> int:
    try:
        raw_input = sys.stdin.read()
        payload = json.loads(raw_input) if raw_input.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("Bridge request must be a JSON object.")
        response = handle_request(payload)
    except Exception as exc:
        response = {"ok": False, "code": "BRIDGE_ERROR", "error": str(exc)}

    sys.stdout.write(json.dumps(response))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
