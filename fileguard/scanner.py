"""Integrity scanning and change detection against a validated FileGuard baseline.

FileGuard operates strictly read-only on monitored directories. Detected file changes
indicate cryptographic hash or structural differences relative to a baseline and do
not automatically prove malicious activity.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from fileguard.baseline import BaselineManifest, load_baseline
from fileguard.config import DEFAULT_CHUNK_SIZE, FOLLOW_SYMLINKS_DEFAULT
from fileguard.hashing import HashStatus, hash_file

CHANGE_ADVISORY_NOTE = (
    "Detected file changes indicate content or structural differences from the trusted "
    "baseline and are not automatically evidence of malware. Always verify whether changes "
    "correspond to expected updates, configuration edits, or routine system activity."
)


class ChangeType(str, Enum):
    """Category of integrity finding detected during a directory scan."""

    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    UNREADABLE = "unreadable"
    SKIPPED_SYMLINK = "skipped_symlink"


class ScanStatus(str, Enum):
    """High-level outcome of an integrity scan."""

    CLEAN = "clean"
    CHANGES_DETECTED = "changes_detected"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"


@dataclass(frozen=True)
class ScanFinding:
    """Single detected integrity difference or skipped/unreadable filesystem entry."""

    relative_path: str
    change_type: ChangeType
    baseline_sha256: str | None = None
    current_sha256: str | None = None
    baseline_size_bytes: int | None = None
    current_size_bytes: int | None = None
    baseline_modified_at: str | None = None
    current_modified_at: str | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "change_type": self.change_type.value,
            "baseline_sha256": self.baseline_sha256,
            "current_sha256": self.current_sha256,
            "baseline_size_bytes": self.baseline_size_bytes,
            "current_size_bytes": self.current_size_bytes,
            "baseline_modified_at": self.baseline_modified_at,
            "current_modified_at": self.current_modified_at,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ScanSummary:
    """Aggregate counts from an integrity scan."""

    total_baseline_files: int
    total_scanned_files: int
    unchanged_count: int
    added_count: int
    modified_count: int
    deleted_count: int
    unreadable_count: int
    skipped_symlink_count: int

    def to_dict(self) -> dict[str, int]:
        return {
            "total_baseline_files": self.total_baseline_files,
            "total_scanned_files": self.total_scanned_files,
            "unchanged_count": self.unchanged_count,
            "added_count": self.added_count,
            "modified_count": self.modified_count,
            "deleted_count": self.deleted_count,
            "unreadable_count": self.unreadable_count,
            "skipped_symlink_count": self.skipped_symlink_count,
        }


@dataclass(frozen=True)
class ScanReport:
    """Complete structured output from comparing a directory against a baseline."""

    scanned_at: str
    duration_ms: float
    target_directory: str
    baseline_path: str | None
    baseline_created_at: str
    follow_symlinks: bool
    status: ScanStatus
    advisory_note: str
    summary: ScanSummary
    added: tuple[ScanFinding, ...]
    modified: tuple[ScanFinding, ...]
    deleted: tuple[ScanFinding, ...]
    unreadable_or_skipped: tuple[ScanFinding, ...]

    @property
    def all_findings(self) -> tuple[ScanFinding, ...]:
        """Return all non-unchanged findings ordered by category then relative path."""
        return self.modified + self.added + self.deleted + self.unreadable_or_skipped

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_at": self.scanned_at,
            "duration_ms": self.duration_ms,
            "target_directory": self.target_directory,
            "baseline_path": self.baseline_path,
            "baseline_created_at": self.baseline_created_at,
            "follow_symlinks": self.follow_symlinks,
            "status": self.status.value,
            "advisory_note": self.advisory_note,
            "summary": self.summary.to_dict(),
            "added": [item.to_dict() for item in self.added],
            "modified": [item.to_dict() for item in self.modified],
            "deleted": [item.to_dict() for item in self.deleted],
            "unreadable_or_skipped": [item.to_dict() for item in self.unreadable_or_skipped],
        }


def _utc_iso_from_timestamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def scan_directory(
    directory: Path | str,
    baseline: BaselineManifest,
    *,
    baseline_path: Path | str | None = None,
    follow_symlinks: bool | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ScanReport:
    """Compare the current state of ``directory`` against ``baseline`` strictly read-only.

    Detects:
      - Added files (present now, absent from baseline)
      - Modified files (present in both, SHA-256 digest changed)
      - Deleted files (present in baseline, absent from current directory)
      - Unreadable or skipped entries (permission errors, I/O errors, symlinks) separately
        without falsely misclassifying unreadable baseline files as deleted.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    effective_follow = (
        baseline.follow_symlinks if follow_symlinks is None else bool(follow_symlinks)
    )
    if follow_symlinks is None and effective_follow is None:
        effective_follow = FOLLOW_SYMLINKS_DEFAULT

    raw_root = Path(directory).expanduser()
    if not raw_root.exists():
        raise FileNotFoundError(f"Monitored directory does not exist: {raw_root}")
    if not raw_root.is_dir():
        raise NotADirectoryError(f"Monitored path is not a directory: {raw_root}")
    if not effective_follow and raw_root.is_symlink():
        raise ValueError(
            f"Monitored root '{raw_root}' is a symbolic link and symlink following is disabled."
        )

    started = time.perf_counter()
    resolved_root = raw_root.resolve()

    added: list[ScanFinding] = []
    modified: list[ScanFinding] = []
    deleted: list[ScanFinding] = []
    unreadable_or_skipped: list[ScanFinding] = []

    seen_paths: set[str] = set()
    unreadable_dir_prefixes: set[str] = set()
    unchanged_count = 0
    total_scanned_files = 0
    unreadable_count = 0
    skipped_symlink_count = 0

    def _on_walk_error(exc: OSError) -> None:
        nonlocal unreadable_count
        raw_err_path = Path(exc.filename) if exc.filename else resolved_root
        try:
            rel_str = raw_err_path.relative_to(resolved_root).as_posix()
        except ValueError:
            rel_str = raw_err_path.name or "__root__"
        normalized_rel = rel_str if rel_str != "." else "__root__"
        if normalized_rel != "__root__":
            unreadable_dir_prefixes.add(f"{normalized_rel}/")
        unreadable_count += 1
        unreadable_or_skipped.append(
            ScanFinding(
                relative_path=normalized_rel,
                change_type=ChangeType.UNREADABLE,
                reason=f"Directory could not be traversed: {exc}",
            )
        )

    for current_dir, dirnames, filenames in os.walk(
        resolved_root,
        topdown=True,
        onerror=_on_walk_error,
        followlinks=effective_follow,
    ):
        current_path = Path(current_dir)
        dirnames.sort()
        filenames.sort()

        if not effective_follow:
            safe_dirnames: list[str] = []
            for dirname in dirnames:
                subdir_path = current_path / dirname
                if subdir_path.is_symlink():
                    rel_dir = subdir_path.relative_to(resolved_root).as_posix()
                    skipped_symlink_count += 1
                    unreadable_or_skipped.append(
                        ScanFinding(
                            relative_path=rel_dir,
                            change_type=ChangeType.SKIPPED_SYMLINK,
                            reason="Symbolic link directory skipped by default.",
                        )
                    )
                else:
                    safe_dirnames.append(dirname)
            dirnames[:] = safe_dirnames

        for filename in filenames:
            entry_path = current_path / filename
            rel_path = entry_path.relative_to(resolved_root).as_posix()
            seen_paths.add(rel_path)

            baseline_entry = baseline.files.get(rel_path)
            result = hash_file(
                entry_path,
                chunk_size=chunk_size,
                follow_symlinks=effective_follow,
                root_dir=resolved_root,
            )

            if (
                result.ok
                and result.sha256 is not None
                and result.size_bytes is not None
                and result.modified_time is not None
            ):
                total_scanned_files += 1
                current_modified_at = _utc_iso_from_timestamp(result.modified_time)

                if baseline_entry is None:
                    added.append(
                        ScanFinding(
                            relative_path=rel_path,
                            change_type=ChangeType.ADDED,
                            current_sha256=result.sha256,
                            current_size_bytes=result.size_bytes,
                            current_modified_at=current_modified_at,
                            reason="File is not present in the trusted baseline.",
                        )
                    )
                elif result.sha256 != baseline_entry.sha256:
                    modified.append(
                        ScanFinding(
                            relative_path=rel_path,
                            change_type=ChangeType.MODIFIED,
                            baseline_sha256=baseline_entry.sha256,
                            current_sha256=result.sha256,
                            baseline_size_bytes=baseline_entry.size_bytes,
                            current_size_bytes=result.size_bytes,
                            baseline_modified_at=baseline_entry.modified_at,
                            current_modified_at=current_modified_at,
                            reason="SHA-256 digest differs from baseline.",
                        )
                    )
                else:
                    unchanged_count += 1
            else:
                if result.status is HashStatus.SKIPPED_SYMLINK:
                    change_type = ChangeType.SKIPPED_SYMLINK
                    skipped_symlink_count += 1
                else:
                    change_type = ChangeType.UNREADABLE
                    unreadable_count += 1

                unreadable_or_skipped.append(
                    ScanFinding(
                        relative_path=rel_path,
                        change_type=change_type,
                        baseline_sha256=baseline_entry.sha256 if baseline_entry else None,
                        baseline_size_bytes=baseline_entry.size_bytes if baseline_entry else None,
                        baseline_modified_at=baseline_entry.modified_at if baseline_entry else None,
                        reason=result.error or f"Entry could not be hashed ({result.status.value}).",
                    )
                )

    for rel_path, baseline_entry in sorted(baseline.files.items()):
        if rel_path in seen_paths:
            continue
        if any(rel_path.startswith(prefix) for prefix in unreadable_dir_prefixes):
            unreadable_count += 1
            unreadable_or_skipped.append(
                ScanFinding(
                    relative_path=rel_path,
                    change_type=ChangeType.UNREADABLE,
                    baseline_sha256=baseline_entry.sha256,
                    baseline_size_bytes=baseline_entry.size_bytes,
                    baseline_modified_at=baseline_entry.modified_at,
                    reason="Parent directory was unreadable during scan; file status could not be verified.",
                )
            )
            continue

        deleted.append(
            ScanFinding(
                relative_path=rel_path,
                change_type=ChangeType.DELETED,
                baseline_sha256=baseline_entry.sha256,
                baseline_size_bytes=baseline_entry.size_bytes,
                baseline_modified_at=baseline_entry.modified_at,
                reason="File present in baseline was not found in directory.",
            )
        )

    added.sort(key=lambda item: item.relative_path)
    modified.sort(key=lambda item: item.relative_path)
    deleted.sort(key=lambda item: item.relative_path)
    unreadable_or_skipped.sort(key=lambda item: item.relative_path)

    if added or modified or deleted:
        status = ScanStatus.CHANGES_DETECTED
    elif unreadable_count > 0 or skipped_symlink_count > 0:
        status = ScanStatus.COMPLETED_WITH_WARNINGS
    else:
        status = ScanStatus.CLEAN

    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

    summary = ScanSummary(
        total_baseline_files=baseline.file_count,
        total_scanned_files=total_scanned_files,
        unchanged_count=unchanged_count,
        added_count=len(added),
        modified_count=len(modified),
        deleted_count=len(deleted),
        unreadable_count=unreadable_count,
        skipped_symlink_count=skipped_symlink_count,
    )

    return ScanReport(
        scanned_at=_utc_now_iso(),
        duration_ms=duration_ms,
        target_directory=str(resolved_root),
        baseline_path=str(Path(baseline_path).expanduser().resolve()) if baseline_path else None,
        baseline_created_at=baseline.created_at,
        follow_symlinks=effective_follow,
        status=status,
        advisory_note=CHANGE_ADVISORY_NOTE,
        summary=summary,
        added=tuple(added),
        modified=tuple(modified),
        deleted=tuple(deleted),
        unreadable_or_skipped=tuple(unreadable_or_skipped),
    )


def scan_against_baseline_file(
    directory: Path | str,
    baseline_path: Path | str,
    *,
    follow_symlinks: bool | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ScanReport:
    """Load and validate a baseline JSON file, then scan ``directory`` against it."""
    manifest = load_baseline(baseline_path)
    return scan_directory(
        directory,
        manifest,
        baseline_path=baseline_path,
        follow_symlinks=follow_symlinks,
        chunk_size=chunk_size,
    )
