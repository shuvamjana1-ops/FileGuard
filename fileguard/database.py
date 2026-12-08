"""Parameterized SQLite persistence for FileGuard scan history.

Stores scan timestamps, summary counts, and finding metadata (relative paths,
cryptographic digests, sizes, and reasons). Never stores monitored file contents.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from fileguard.config import ensure_external_data_dir
from fileguard.scanner import ScanReport

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    target_directory TEXT NOT NULL,
    baseline_path TEXT,
    baseline_created_at TEXT NOT NULL,
    follow_symlinks INTEGER NOT NULL,
    status TEXT NOT NULL,
    advisory_note TEXT NOT NULL,
    total_baseline_files INTEGER NOT NULL,
    total_scanned_files INTEGER NOT NULL,
    unchanged_count INTEGER NOT NULL,
    added_count INTEGER NOT NULL,
    modified_count INTEGER NOT NULL,
    deleted_count INTEGER NOT NULL,
    unreadable_count INTEGER NOT NULL,
    skipped_symlink_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    relative_path TEXT NOT NULL,
    change_type TEXT NOT NULL,
    baseline_sha256 TEXT,
    current_sha256 TEXT,
    baseline_size_bytes INTEGER,
    current_size_bytes INTEGER,
    baseline_modified_at TEXT,
    current_modified_at TEXT,
    reason TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON scan_findings(scan_id);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


class DatabaseManager:
    """Manages FileGuard's external SQLite scan history database."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.init_db()

    def init_db(self) -> None:
        """Create tables and indexes idempotently."""
        with _connect(self.db_path) as conn:
            conn.executescript(SCHEMA_SQL)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def record_scan(self, report: ScanReport) -> int:
        """Persist a ``ScanReport`` summary and metadata findings using parameterized SQL.

        Validates that the SQLite database sits outside the monitored directory.
        """
        ensure_external_data_dir(self.db_path.parent, Path(report.target_directory))
        summary = report.summary

        with _connect(self.db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    scanned_at,
                    duration_ms,
                    target_directory,
                    baseline_path,
                    baseline_created_at,
                    follow_symlinks,
                    status,
                    advisory_note,
                    total_baseline_files,
                    total_scanned_files,
                    unchanged_count,
                    added_count,
                    modified_count,
                    deleted_count,
                    unreadable_count,
                    skipped_symlink_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scanned_at,
                    report.duration_ms,
                    report.target_directory,
                    report.baseline_path,
                    report.baseline_created_at,
                    1 if report.follow_symlinks else 0,
                    report.status.value,
                    report.advisory_note,
                    summary.total_baseline_files,
                    summary.total_scanned_files,
                    summary.unchanged_count,
                    summary.added_count,
                    summary.modified_count,
                    summary.deleted_count,
                    summary.unreadable_count,
                    summary.skipped_symlink_count,
                ),
            )
            scan_id = int(cursor.lastrowid)

            finding_rows = [
                (
                    scan_id,
                    item.relative_path,
                    item.change_type.value,
                    item.baseline_sha256,
                    item.current_sha256,
                    item.baseline_size_bytes,
                    item.current_size_bytes,
                    item.baseline_modified_at,
                    item.current_modified_at,
                    item.reason,
                )
                for item in report.all_findings
            ]
            if finding_rows:
                conn.executemany(
                    """
                    INSERT INTO scan_findings (
                        scan_id,
                        relative_path,
                        change_type,
                        baseline_sha256,
                        current_sha256,
                        baseline_size_bytes,
                        current_size_bytes,
                        baseline_modified_at,
                        current_modified_at,
                        reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    finding_rows,
                )

        return scan_id

    def list_scans(
        self,
        *,
        limit: int = 100,
        status: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return persisted scan summaries ordered newest-first."""
        safe_limit = max(1, min(int(limit), 500))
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
        params.append(safe_limit)

        query = f"""
            SELECT
                id,
                scanned_at,
                duration_ms,
                target_directory,
                baseline_path,
                baseline_created_at,
                follow_symlinks,
                status,
                advisory_note,
                total_baseline_files,
                total_scanned_files,
                unchanged_count,
                added_count,
                modified_count,
                deleted_count,
                unreadable_count,
                skipped_symlink_count
            FROM scans
            {where_sql}
            ORDER BY scanned_at DESC, id DESC
            LIMIT ?
        """

        with _connect(self.db_path) as conn:
            rows = conn.execute(query, params).fetchall()

        return [self._row_to_summary(row) for row in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        """Load a complete persisted scan record including structured findings."""
        with _connect(self.db_path) as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
            if row is None:
                return None

            finding_rows = conn.execute(
                """
                SELECT
                    relative_path,
                    change_type,
                    baseline_sha256,
                    current_sha256,
                    baseline_size_bytes,
                    current_size_bytes,
                    baseline_modified_at,
                    current_modified_at,
                    reason
                FROM scan_findings
                WHERE scan_id = ?
                ORDER BY relative_path ASC
                """,
                (int(scan_id),),
            ).fetchall()

        added: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        unreadable_or_skipped: list[dict[str, Any]] = []

        for f in finding_rows:
            entry = {
                "relative_path": f["relative_path"],
                "change_type": f["change_type"],
                "baseline_sha256": f["baseline_sha256"],
                "current_sha256": f["current_sha256"],
                "baseline_size_bytes": f["baseline_size_bytes"],
                "current_size_bytes": f["current_size_bytes"],
                "baseline_modified_at": f["baseline_modified_at"],
                "current_modified_at": f["current_modified_at"],
                "reason": f["reason"],
            }
            ctype = f["change_type"]
            if ctype == "added":
                added.append(entry)
            elif ctype == "modified":
                modified.append(entry)
            elif ctype == "deleted":
                deleted.append(entry)
            else:
                unreadable_or_skipped.append(entry)

        return {
            "id": row["id"],
            "baseline_name": Path(row["baseline_path"]).name if row["baseline_path"] else None,
            "report": {
                "scanned_at": row["scanned_at"],
                "duration_ms": row["duration_ms"],
                "target_directory": row["target_directory"],
                "baseline_path": row["baseline_path"],
                "baseline_created_at": row["baseline_created_at"],
                "follow_symlinks": bool(row["follow_symlinks"]),
                "status": row["status"],
                "advisory_note": row["advisory_note"],
                "summary": {
                    "total_baseline_files": row["total_baseline_files"],
                    "total_scanned_files": row["total_scanned_files"],
                    "unchanged_count": row["unchanged_count"],
                    "added_count": row["added_count"],
                    "modified_count": row["modified_count"],
                    "deleted_count": row["deleted_count"],
                    "unreadable_count": row["unreadable_count"],
                    "skipped_symlink_count": row["skipped_symlink_count"],
                },
                "added": added,
                "modified": modified,
                "deleted": deleted,
                "unreadable_or_skipped": unreadable_or_skipped,
            },
        }

    def get_stats(self) -> dict[str, Any]:
        """Compute aggregate statistics from real persisted scans."""
        with _connect(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN status = 'clean' THEN 1 ELSE 0 END), 0) AS clean_scans,
                    COALESCE(SUM(CASE WHEN status = 'changes_detected' THEN 1 ELSE 0 END), 0) AS alert_scans,
                    COALESCE(SUM(CASE WHEN status = 'completed_with_warnings' THEN 1 ELSE 0 END), 0) AS warning_scans,
                    COALESCE(SUM(added_count), 0) AS total_added,
                    COALESCE(SUM(modified_count), 0) AS total_modified,
                    COALESCE(SUM(deleted_count), 0) AS total_deleted,
                    COALESCE(SUM(unreadable_count), 0) AS total_unreadable,
                    MAX(scanned_at) AS last_scanned_at
                FROM scans
                """
            ).fetchone()

        return {
            "total_scans": int(row["total_scans"]),
            "clean_scans": int(row["clean_scans"]),
            "alert_scans": int(row["alert_scans"]),
            "warning_scans": int(row["warning_scans"]),
            "total_added": int(row["total_added"]),
            "total_modified": int(row["total_modified"]),
            "total_deleted": int(row["total_deleted"]),
            "total_unreadable": int(row["total_unreadable"]),
            "last_scanned_at": row["last_scanned_at"],
        }

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a single scan record and its cascading finding rows."""
        with _connect(self.db_path) as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (int(scan_id),))
            return cursor.rowcount > 0

    def clear_history(self) -> int:
        """Delete all recorded scan history rows and return how many scans were removed."""
        with _connect(self.db_path) as conn:
            cursor = conn.execute("DELETE FROM scans")
            return int(cursor.rowcount)

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
        baseline_path = row["baseline_path"]
        return {
            "id": row["id"],
            "scanned_at": row["scanned_at"],
            "duration_ms": row["duration_ms"],
            "target_directory": row["target_directory"],
            "baseline_path": baseline_path,
            "baseline_name": Path(baseline_path).name if baseline_path else None,
            "baseline_created_at": row["baseline_created_at"],
            "follow_symlinks": bool(row["follow_symlinks"]),
            "status": row["status"],
            "summary": {
                "total_baseline_files": row["total_baseline_files"],
                "total_scanned_files": row["total_scanned_files"],
                "unchanged_count": row["unchanged_count"],
                "added_count": row["added_count"],
                "modified_count": row["modified_count"],
                "deleted_count": row["deleted_count"],
                "unreadable_count": row["unreadable_count"],
                "skipped_symlink_count": row["skipped_symlink_count"],
            },
        }
